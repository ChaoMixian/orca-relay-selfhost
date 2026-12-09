package main

// Port of cloud/apps/push/src/delivery/durable-push-store.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"strings"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

var deliveryTTLMs = contract.PUSH_LIMITS.NotificationTTLSeconds * 1000

const (
	retentionMs = int64(24 * 60 * 60_000)
	// One winner plus every other drain holding a device head, so a full set of
	// peers cannot exhaust it.
	claimCandidateAttempts = WorkerDrains
	// PruneBatchRows is the per-statement prune bound.
	PruneBatchRows = 2_000
	// PruneMaxBatches bounds one prune sweep.
	PruneMaxBatches = 50
	// DeliveryLeaseMs is how long a claim holds a batch.
	DeliveryLeaseMs = int64(30_000)
)

// PushPruneSweep reports how much prune removed and whether rows remain.
type PushPruneSweep struct {
	Deleted   int64
	Saturated bool
}

// QueuedPushDelivery is one claimed batch.
type QueuedPushDelivery struct {
	ID              string
	RegistrationID  string
	HostFingerprint string
	Notification    *contract.PushNotification
	ExpiresAt       int64
	Lease           string
	Attempts        int64
}

// DurablePushStore owns the event-recipient and delivery-batch rows.
type DurablePushStore struct {
	database   clouddatabase.CloudDatabase
	now        func() int64
	background clouddatabase.CloudDatabase
	claims     clouddatabase.CloudDatabase
}

// NewDurablePushStore builds a store. The background database carries claim,
// finish and prune traffic; accept() and renew() stay on the request-path
// database.
func NewDurablePushStore(database clouddatabase.CloudDatabase, now func() int64, background clouddatabase.CloudDatabase) *DurablePushStore {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	if background == nil {
		background = database
	}
	return &DurablePushStore{
		database:   database,
		now:        now,
		background: background,
		// Wait outside the background pool so competing claims leave room for
		// lease completion.
		claims: LimitPushDatabaseConcurrency(background, 3),
	}
}

func sha256Hex(value []byte) string {
	sum := sha256.Sum256(value)
	return hex.EncodeToString(sum[:])
}

// Accept enqueues one delivery per event, deduping by event and recipient.
func (s *DurablePushStore) Accept(ctx context.Context, host, registrationID string, notification *contract.PushNotification) (string, error) {
	now := s.now()
	kind := string(notification.EffectiveKind())
	eventID := sha256Hex(marshalJSONNoEscape([]any{
		host, kind, notification.NotificationEpoch, notification.NotificationSeq,
	}))
	fingerprint := sha256Hex(notification.MarshalEventFingerprintInput(kind))
	payload := notificationJSON(notification)
	status := ""
	err := s.database.Transaction(ctx, func(tx clouddatabase.CloudDatabase) error {
		if err := tx.LockQuotaScope(ctx, "push-events:"+host); err != nil {
			return err
		}
		existing, err := tx.Query(ctx, "SELECT * FROM push_events WHERE event_id = ?", eventID)
		if err != nil {
			return err
		}
		hasExisting := len(existing) > 0
		if hasExisting && stringValue(existing[0]["fingerprint"]) != fingerprint {
			status = "error"
			return nil
		}
		var expiresAt int64
		if hasExisting {
			expiresAt = intValue(existing[0]["expires_at"])
		} else {
			expiresAt = math.MaxInt64
			if notification.ExpiresAt != nil {
				expiresAt = *notification.ExpiresAt
			}
			ttlExpiry := now + deliveryTTLMs
			if ttlExpiry < expiresAt {
				expiresAt = ttlExpiry
			}
		}
		if expiresAt <= now {
			status = "error"
			return nil
		}
		if !hasExisting {
			charged, err := chargeHostEvent(ctx, tx, hostEvent{
				EventID: eventID, Host: host, Kind: kind, Fingerprint: fingerprint,
				Now: now, ExpiresAt: expiresAt,
			})
			if err != nil {
				return err
			}
			if !charged {
				status = "rate_limited"
				return nil
			}
		}
		recipient, err := tx.Query(ctx,
			"SELECT event_id FROM push_event_recipients WHERE event_id = ? AND registration_id = ?",
			eventID, registrationID)
		if err != nil {
			return err
		}
		if len(recipient) > 0 {
			status = "queued"
			return nil
		}
		reconciled, err := ReconcileQueuedDismissal(ctx, tx, host, registrationID, notification, now)
		if err != nil {
			return err
		}
		if reconciled {
			status = "queued"
			return nil
		}
		if _, err := tx.Query(ctx,
			`INSERT INTO push_delivery_batches(batch_id, host_fingerprint, registration_id, kind, payload_json, state, due_at, expires_at, lease_until, attempts, created_at)
			VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, 0, 0, ?)`,
			randomUUID(), host, registrationID, kind, payload, now, expiresAt, now); err != nil {
			return err
		}
		if _, err := tx.Query(ctx,
			"INSERT INTO push_event_recipients(event_id, registration_id, created_at) VALUES (?, ?, ?)",
			eventID, registrationID, now); err != nil {
			return err
		}
		status = "queued"
		return nil
	})
	return status, err
}

// AdmitBadge charges a badge update to the host's event quota; badge pushes
// bypass the queue.
func (s *DurablePushStore) AdmitBadge(ctx context.Context, host string) (bool, error) {
	now := s.now()
	admitted := false
	err := s.database.Transaction(ctx, func(tx clouddatabase.CloudDatabase) error {
		if err := tx.LockQuotaScope(ctx, "push-events:"+host); err != nil {
			return err
		}
		charged, err := chargeHostEvent(ctx, tx, hostEvent{
			EventID: randomUUID(), Host: host, Kind: "badge", Fingerprint: "",
			Now: now, ExpiresAt: now,
		})
		admitted = charged
		return err
	})
	return admitted, err
}

// Claim leases the next due delivery for a device without a busy head.
func (s *DurablePushStore) Claim(ctx context.Context, canClaim func() bool) (*QueuedPushDelivery, error) {
	var claimed *QueuedPushDelivery
	err := s.claims.Transaction(ctx, func(tx clouddatabase.CloudDatabase) error {
		if canClaim != nil && !canClaim() {
			return nil
		}
		// Share the previous revision's exclusive claim key so it snapshots
		// after our leases commit.
		locked, err := tx.TryLockSharedScope(ctx, "push-worker-claim")
		if err != nil || !locked {
			return err
		}
		now := s.now()
		// SQLite already serializes the whole transaction.
		lockRow := ""
		busyOffset := ""
		if tx.Dialect() == clouddatabase.DialectPostgres {
			lockRow = " FOR UPDATE SKIP LOCKED"
			// Keep the busy-device check correlated so PostgreSQL uses the
			// existing device index.
			busyOffset = " OFFSET 0"
		}
		skipped := make([]string, 0, claimCandidateAttempts)
		for range claimCandidateAttempts {
			excluded := strings.Repeat(" AND registration_id <> ?", len(skipped))
			params := make([]any, 0, 5+len(skipped))
			params = append(params, now, now, now, now-deliveryTTLMs)
			for _, registrationID := range skipped {
				params = append(params, registrationID)
			}
			params = append(params, now)
			rows, err := tx.Query(ctx,
				`SELECT * FROM push_delivery_batches WHERE state = 'pending' AND lease_until <= ? AND expires_at > ? AND due_at <= ? AND due_at > ?`+excluded+`
				AND NOT EXISTS (SELECT 1 FROM push_delivery_batches busy WHERE busy.registration_id = push_delivery_batches.registration_id AND busy.state = 'pending' AND busy.lease_until > 0 AND busy.lease_until > ?`+busyOffset+`)
				ORDER BY due_at, created_at, batch_id LIMIT 1`+lockRow,
				params...)
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				return nil
			}
			row := rows[0]
			owns, err := s.ownsDeviceHead(ctx, tx, row, now)
			if err != nil {
				return err
			}
			if owns {
				claimed, err = s.lease(ctx, tx, row, now)
				return err
			}
			skipped = append(skipped, stringValue(row["registration_id"]))
		}
		return nil
	})
	return claimed, err
}

// ownsDeviceHead rechecks under a device lock; row locks alone would allow
// leasing behind a skipped device head.
func (s *DurablePushStore) ownsDeviceHead(ctx context.Context, tx clouddatabase.CloudDatabase, row clouddatabase.Row, now int64) (bool, error) {
	registrationID := stringValue(row["registration_id"])
	locked, err := tx.TryLockScope(ctx, "push-device:"+registrationID)
	if err != nil || !locked {
		return false, err
	}
	rows, err := tx.Query(ctx,
		`SELECT (SELECT batch_id FROM push_delivery_batches WHERE registration_id = ? AND state = 'pending' AND expires_at > ? AND due_at > ? ORDER BY due_at, created_at, batch_id LIMIT 1) AS head,
		EXISTS (SELECT 1 FROM push_delivery_batches WHERE registration_id = ? AND state = 'pending' AND lease_until > 0 AND lease_until > ?) AS busy`,
		registrationID, now, now-deliveryTTLMs, registrationID, now)
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	device := rows[0]
	return stringValue(device["head"]) == stringValue(row["batch_id"]) && !boolValue(device["busy"]), nil
}

func (s *DurablePushStore) lease(ctx context.Context, tx clouddatabase.CloudDatabase, row clouddatabase.Row, now int64) (*QueuedPushDelivery, error) {
	notification, err := ParsePushDeliveryPayload(stringValue(row["payload_json"]))
	if err != nil {
		return nil, err
	}
	dismissed, err := IsDismissedAlert(ctx, tx, stringValue(row["host_fingerprint"]), notification)
	if err != nil {
		return nil, err
	}
	if dismissed {
		if _, err := tx.Query(ctx, "DELETE FROM push_delivery_batches WHERE batch_id = ?", row["batch_id"]); err != nil {
			return nil, err
		}
		return nil, nil
	}
	lease := randomUUID()
	if _, err := tx.Query(ctx,
		"UPDATE push_delivery_batches SET lease_token = ?, lease_until = ?, attempts = attempts + 1 WHERE batch_id = ?",
		lease, now+DeliveryLeaseMs, row["batch_id"]); err != nil {
		return nil, err
	}
	return &QueuedPushDelivery{
		ID:              stringValue(row["batch_id"]),
		RegistrationID:  stringValue(row["registration_id"]),
		HostFingerprint: stringValue(row["host_fingerprint"]),
		Notification:    notification,
		ExpiresAt:       intValue(row["expires_at"]),
		Lease:           lease,
		Attempts:        intValue(row["attempts"]) + 1,
	}, nil
}

// Renew extends a live lease. Ungated: a keyed one-row write must not queue
// behind claims, or a lease can lapse mid-send.
func (s *DurablePushStore) Renew(ctx context.Context, delivery *QueuedPushDelivery) error {
	_, err := s.database.Query(ctx,
		"UPDATE push_delivery_batches SET lease_until = ? WHERE batch_id = ? AND lease_token = ? AND state = 'pending'",
		s.now()+DeliveryLeaseMs, delivery.ID, delivery.Lease)
	return err
}

// Finish deletes a finished batch or schedules a retry.
func (s *DurablePushStore) Finish(ctx context.Context, delivery *QueuedPushDelivery, retryAfterMs *int64) error {
	now := s.now()
	retryAt := int64(math.MaxInt64)
	if retryAfterMs != nil {
		delay := *retryAfterMs
		if delay < 1000 {
			delay = 1000
		}
		if delay > math.MaxInt64-now {
			retryAt = math.MaxInt64
		} else {
			retryAt = now + delay
		}
	}
	if retryAt >= delivery.ExpiresAt {
		_, err := s.background.Query(ctx,
			"DELETE FROM push_delivery_batches WHERE batch_id = ? AND lease_token = ? AND state = 'pending'",
			delivery.ID, delivery.Lease)
		return err
	}
	_, err := s.background.Query(ctx,
		`UPDATE push_delivery_batches SET payload_json = ?, due_at = ?, lease_until = 0, lease_token = NULL
		WHERE batch_id = ? AND lease_token = ? AND state = 'pending'`,
		notificationJSON(delivery.Notification), retryAt, delivery.ID, delivery.Lease)
	return err
}

// PendingCount counts pending batches for one registration.
func (s *DurablePushStore) PendingCount(ctx context.Context, registrationID string) (int64, error) {
	rows, err := s.database.Query(ctx,
		"SELECT COUNT(*) AS total FROM push_delivery_batches WHERE registration_id = ? AND state = 'pending'",
		registrationID)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return intValue(rows[0]["total"]), nil
}

// Prune deletes expired batches and old event/dismissal rows in bounded batches.
func (s *DurablePushStore) Prune(ctx context.Context) (PushPruneSweep, error) {
	now := s.now()
	// Also clears terminal rows older revisions kept, since each carries a
	// past expires_at.
	deleted, saturated, err := s.deleteInBatches(ctx,
		"push_delivery_batches",
		"batch_id",
		"expires_at <= ? AND lease_until <= ?",
		[]any{now, now},
		"")
	if err != nil {
		return PushPruneSweep{}, err
	}
	// A day, not the 15-minute quota window: a host replaying an event after
	// that must stay deduped.
	tables := []struct {
		table string
		key   string
		order string
	}{
		{"push_dismissed_events", "host_fingerprint, notification_epoch, notification_id", ""},
		{"push_event_recipients", "event_id, registration_id", ""},
		{"push_events", "event_id", "created_at"},
	}
	for _, entry := range tables {
		sweepDeleted, sweepSaturated, err := s.deleteInBatches(ctx,
			entry.table, entry.key, "created_at < ?", []any{now - retentionMs}, entry.order)
		if err != nil {
			return PushPruneSweep{}, err
		}
		deleted += sweepDeleted
		saturated = saturated || sweepSaturated
	}
	return PushPruneSweep{Deleted: deleted, Saturated: saturated}, nil
}

func (s *DurablePushStore) deleteInBatches(ctx context.Context, table, key, where string, params []any, orderBy string) (int64, bool, error) {
	lockRows := ""
	if s.background.Dialect() == clouddatabase.DialectPostgres {
		lockRows = " FOR UPDATE SKIP LOCKED"
	}
	order := ""
	if orderBy != "" {
		order = " ORDER BY " + orderBy
	}
	total := int64(0)
	for range PruneMaxBatches {
		rows, err := s.background.Query(ctx,
			`DELETE FROM `+table+` WHERE (`+key+`) IN (SELECT `+key+` FROM `+table+` WHERE `+where+order+` LIMIT `+itoa(PruneBatchRows)+lockRows+`)`,
			params...)
		if err != nil {
			return total, false, err
		}
		changes := int64(0)
		if len(rows) > 0 {
			changes = intValue(rows[0]["changes"])
		}
		total += changes
		// A short batch drained the predicate; only a full last batch leaves
		// rows behind.
		if changes < PruneBatchRows {
			return total, false, nil
		}
	}
	return total, true, nil
}

type hostEvent struct {
	EventID     string
	Host        string
	Kind        string
	Fingerprint string
	Now         int64
	ExpiresAt   int64
}

// chargeHostEvent records a host event unless the host has used its quota for
// that kind; the caller holds the quota lock.
func chargeHostEvent(ctx context.Context, tx clouddatabase.CloudDatabase, event hostEvent) (bool, error) {
	rows, err := tx.Query(ctx,
		"SELECT COUNT(*) AS total FROM push_events WHERE host_fingerprint = ? AND kind = ? AND created_at > ?",
		event.Host, event.Kind, event.Now-contract.PUSH_LIMITS.EventQuotaWindowMs)
	if err != nil {
		return false, err
	}
	count := int64(0)
	if len(rows) > 0 {
		count = intValue(rows[0]["total"])
	}
	if count >= contract.PUSH_LIMITS.HostEventsPerWindow {
		return false, nil
	}
	if _, err := tx.Query(ctx,
		"INSERT INTO push_events(event_id, host_fingerprint, kind, fingerprint, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
		event.EventID, event.Host, event.Kind, event.Fingerprint, event.Now, event.ExpiresAt); err != nil {
		return false, err
	}
	return true, nil
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}
