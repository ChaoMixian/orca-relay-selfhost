package main

// Port of cloud/apps/push/src/devices/push-badge-count-store.ts.

import (
	"context"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// Matches the push_devices_token prefix index, then the whole token.
const byTokenSQL = `substr(d.token, 1, ` + tokenIndexCharsLiteral + `) = ? AND d.token = ?`

const tokenIndexCharsLiteral = "256"

func tokenParams(token string) []any {
	prefix := token
	if len(prefix) > PushTokenIndexChars {
		prefix = prefix[:PushTokenIndexChars]
	}
	return []any{prefix, token}
}

// PushCarrier is a live registration able to carry a new total.
type PushCarrier struct {
	RegistrationID  string
	HostFingerprint string
}

// PushBadgeCountStore records each host's unread count per registration.
type PushBadgeCountStore struct {
	database clouddatabase.CloudDatabase
	now      func() int64
}

// NewPushBadgeCountStore builds a badge store.
func NewPushBadgeCountStore(database clouddatabase.CloudDatabase, now func() int64) *PushBadgeCountStore {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &PushBadgeCountStore{database: database, now: now}
}

// Record upserts one registration's count.
func (s *PushBadgeCountStore) Record(ctx context.Context, registrationID string, badge int64) error {
	_, err := s.database.Query(ctx,
		`INSERT INTO push_badge_counts(registration_id, badge, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(registration_id) DO UPDATE SET badge = excluded.badge, updated_at = excluded.updated_at`,
		registrationID, badge, s.now())
	return err
}

// Total is the phone's icon: each host's latest count over its live
// registrations. The boolean is false when no host has ever sent one.
func (s *PushBadgeCountStore) Total(ctx context.Context, token string) (int64, bool, error) {
	rows, err := s.database.Query(ctx,
		`SELECT d.host_fingerprint, d.updated_at AS renewed_at, c.badge, c.updated_at FROM push_devices d
		JOIN push_badge_counts c ON c.registration_id = d.registration_id
		WHERE `+byTokenSQL+` AND d.dead_at IS NULL`,
		tokenParams(token)...)
	if err != nil {
		return 0, false, err
	}
	if len(rows) == 0 {
		return 0, false, nil
	}
	// A host the phone stopped renewing (removed while offline, or unused past
	// the lease) drops out, and the icon still gets a number, so a lapsed
	// host's count cannot linger on it. A host holding two registrations for
	// one phone (a re-pair) counts once.
	type latestCount struct {
		badge int64
		at    int64
	}
	latest := map[string]latestCount{}
	for _, row := range rows {
		if intValue(row["renewed_at"]) <= s.leaseStart() {
			continue
		}
		host := stringValue(row["host_fingerprint"])
		at := intValue(row["updated_at"])
		if current, ok := latest[host]; !ok || current.at < at {
			latest[host] = latestCount{badge: intValue(row["badge"]), at: at}
		}
	}
	total := int64(0)
	for _, count := range latest {
		total += count.badge
	}
	if total > contract.PUSH_LIMITS.MaxBadgeCount {
		total = contract.PUSH_LIMITS.MaxBadgeCount
	}
	return total, true, nil
}

// ShareOf is one registration's recorded count.
func (s *PushBadgeCountStore) ShareOf(ctx context.Context, registrationID string) (int64, error) {
	rows, err := s.database.Query(ctx,
		"SELECT badge FROM push_badge_counts WHERE registration_id = ?", registrationID)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return intValue(rows[0]["badge"]), nil
}

// Carrier finds any live iOS registration of this phone, from any host.
func (s *PushBadgeCountStore) Carrier(ctx context.Context, token string) (*PushCarrier, error) {
	params := append(tokenParams(token), s.leaseStart())
	rows, err := s.database.Query(ctx,
		`SELECT d.registration_id, d.host_fingerprint FROM push_devices d
		WHERE `+byTokenSQL+` AND d.platform = 'ios' AND d.dead_at IS NULL AND d.updated_at > ? LIMIT 1`,
		params...)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &PushCarrier{
		RegistrationID:  stringValue(rows[0]["registration_id"]),
		HostFingerprint: stringValue(rows[0]["host_fingerprint"]),
	}, nil
}

func (s *PushBadgeCountStore) leaseStart() int64 {
	return s.now() - contract.PUSH_LIMITS.RegistrationLeaseMs
}
