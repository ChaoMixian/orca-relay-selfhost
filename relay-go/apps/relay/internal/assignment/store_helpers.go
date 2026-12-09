package assignment

// Low-level assignment helpers shared by the store's methods.

import (
	"context"
	"errors"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

func (s *RelayAssignmentStore) assignmentRow(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, failIfUnavailable bool) (*database.SqlRow, error) {
	rows, err := db.QueryLocked(ctx,
		`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID}, database.RelayLockOptions{FailIfUnavailable: failIfUnavailable})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

func (s *RelayAssignmentStore) assignmentRowOrBusy(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, waitMs *int64) (*database.SqlRow, error) {
	options := database.RelayLockOptions{FailIfUnavailable: true}
	if waitMs != nil {
		options = database.RelayLockOptions{LockTimeoutMs: waitMs}
	}
	rows, err := db.QueryLocked(ctx,
		`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID}, options)
	if err != nil {
		if isDatabaseLockUnavailable(err) || (waitMs != nil && isDatabaseLockTimeout(err)) {
			return nil, &RelayAssignmentRowBusyError{}
		}
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

func (s *RelayAssignmentStore) lockAssignmentActivities(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, failIfUnavailable bool) ([]database.SqlRow, error) {
	return db.QueryLocked(ctx,
		`SELECT * FROM relay_assignment_activity_leases
       WHERE user_id = ? AND relay_host_id = ? ORDER BY activity_id ASC`,
		[]any{identity.UserID, identity.RelayHostID}, database.RelayLockOptions{FailIfUnavailable: failIfUnavailable})
}

func (s *RelayAssignmentStore) removeActivityLease(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, lease database.SqlRow, now int64) error {
	kind, err := activityKindOf(lease)
	if err != nil {
		return err
	}
	if err := s.adjustCellReservation(ctx, db, sqlText(lease, "cell_id"), -sqlInt(lease, "request_units")); err != nil {
		return err
	}
	if _, err := db.Query(ctx,
		`DELETE FROM relay_assignment_activity_leases
       WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
		[]any{identity.UserID, identity.RelayHostID, sqlText(lease, "activity_id")}); err != nil {
		return err
	}
	return s.adjustActivityCount(ctx, db, identity, kind, -1, now, now)
}

func (s *RelayAssignmentStore) removeSupersededSameCellControls(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, leases []database.SqlRow, cellID, retainedActivityID string, now int64) (int64, error) {
	superseded := make([]database.SqlRow, 0)
	for _, lease := range leases {
		kind, err := activityKindOf(lease)
		if err != nil {
			return 0, err
		}
		if kind == ActivityControl && sqlText(lease, "cell_id") == cellID &&
			sqlText(lease, "activity_id") != retainedActivityID {
			superseded = append(superseded, lease)
		}
	}
	if len(superseded) == 0 {
		return 0, nil
	}
	for _, lease := range superseded {
		if sqlInt(lease, "request_units") != activityRequestUnits[ActivityControl] {
			return 0, errors.New("activity_lease_shape_mismatch")
		}
	}
	if _, err := db.Query(ctx,
		`DELETE FROM relay_assignment_activity_leases
       WHERE user_id = ? AND relay_host_id = ? AND activity_kind = 'control'
         AND cell_id = ? AND activity_id <> ?`,
		[]any{identity.UserID, identity.RelayHostID, cellID, retainedActivityID}); err != nil {
		return 0, err
	}
	remainingControls := int64(0)
	for _, lease := range leases {
		if kind, err := activityKindOf(lease); err == nil && kind == ActivityControl {
			remainingControls++
		}
	}
	remainingControls -= int64(len(superseded))
	if _, err := db.Query(ctx,
		`UPDATE relay_assignments SET reserved_controls = ?, last_activity_at = ?
       WHERE user_id = ? AND relay_host_id = ?`,
		[]any{remainingControls, now, identity.UserID, identity.RelayHostID}); err != nil {
		return 0, err
	}
	return int64(len(superseded)) * activityRequestUnits[ActivityControl], nil
}

func (s *RelayAssignmentStore) adjustActivityCount(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, kind AssignmentActivityKind, delta int64, leaseExpiresAt, now int64) error {
	column, present := activityColumn[kind]
	if !present {
		return errors.New("invalid_activity_kind")
	}
	_, err := db.Query(ctx,
		`UPDATE relay_assignments SET `+column+` =
         CASE WHEN `+column+` + ? < 0 THEN 0 ELSE `+column+` + ? END,
         lease_expires_at =
           CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
         last_activity_at = ?
       WHERE user_id = ? AND relay_host_id = ?`,
		[]any{delta, delta, leaseExpiresAt, leaseExpiresAt, now, identity.UserID, identity.RelayHostID})
	return err
}

func (s *RelayAssignmentStore) touchAssignment(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, leaseExpiresAt, now int64) error {
	_, err := db.Query(ctx,
		`UPDATE relay_assignments SET lease_expires_at =
         CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
         last_activity_at = ?
       WHERE user_id = ? AND relay_host_id = ?`,
		[]any{leaseExpiresAt, leaseExpiresAt, now, identity.UserID, identity.RelayHostID})
	return err
}

func (s *RelayAssignmentStore) adjustCellReservation(ctx context.Context, db database.RelayDatabase, cellID string, delta int64) error {
	rows, err := db.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return errors.New("assigned_cell_missing")
	}
	next := sqlInt(rows[0], "reserved_requests") + delta
	if next > sqlInt(rows[0], "capacity_requests") {
		return errors.New("relay_capacity_exhausted")
	}
	_, err = db.Query(ctx,
		`UPDATE relay_cells SET reserved_requests =
         CASE WHEN reserved_requests + ? < 0 THEN 0 ELSE reserved_requests + ? END,
         updated_at = ? WHERE cell_id = ?`,
		[]any{delta, delta, s.now(), cellID})
	return err
}

func (s *RelayAssignmentStore) adjustCellReservationAtomically(ctx context.Context, db database.RelayDatabase, cellID string, delta int64) error {
	rows, err := db.Query(ctx, cellReservationUpdate, []any{delta, delta, s.now(), cellID, delta, delta})
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return s.refuseCellReservation(ctx, db, cellID)
	}
	return nil
}

func (s *RelayAssignmentStore) commitCellReservationAtomically(ctx context.Context, db database.RelayDatabase, cellID string, delta int64) error {
	params := []any{delta, delta, s.now(), cellID, delta, delta}
	ok, err := database.CommitWithFinalWrite(ctx, db, cellReservationUpdate, params)
	if err != nil {
		return err
	}
	if !ok {
		return s.refuseCellReservation(ctx, db, cellID)
	}
	return nil
}

func (s *RelayAssignmentStore) refuseCellReservation(ctx context.Context, db database.RelayDatabase, cellID string) error {
	rows, err := db.Query(ctx, `SELECT cell_id FROM relay_cells WHERE cell_id = ?`, []any{cellID})
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return errors.New("assigned_cell_missing")
	}
	return errors.New("relay_capacity_exhausted")
}

func (s *RelayAssignmentStore) insertPendingControlLease(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, cellID string, assignmentEpoch, now int64) error {
	timeoutAt := now + relaycontractActivityLeaseMs
	if _, err := db.Query(ctx,
		`INSERT INTO relay_assignment_activity_leases
       (user_id, relay_host_id, activity_id, activity_kind, cell_id,
        request_units, expires_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (user_id, relay_host_id, activity_id) DO UPDATE SET
         expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
		[]any{identity.UserID, identity.RelayHostID, pendingControlActivityID(assignmentEpoch),
			"control", cellID, 1, timeoutAt, now}); err != nil {
		return err
	}
	return s.insertControlConnectionReservation(ctx, db, identity, cellID, assignmentEpoch, timeoutAt, now)
}

func (s *RelayAssignmentStore) insertControlConnectionReservation(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, cellID string, assignmentEpoch, timeoutAt, now int64) error {
	existing, err := db.QueryLocked(ctx,
		`SELECT reservation_id
       FROM relay_control_connection_reservations
       WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
         AND cell_id = ? AND state IN ('reserved', 'late-arrival-debt')
         AND claim_activity_id IS NULL
       ORDER BY created_at ASC, reservation_id ASC
       LIMIT 1`,
		[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, cellID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return nil
	}
	reservationID := newUUID()
	_, err = db.Query(ctx,
		`INSERT INTO relay_control_connection_reservations
       (reservation_id, idempotency_key, user_id, relay_host_id,
        assignment_epoch, cell_id, state, inclusion_watermark,
        claim_activity_id, created_at, timeout_at, claimed_at, released_at,
        updated_at)
       SELECT ?, ?, ?, ?, ?, ?, 'reserved', NULL, NULL, ?, ?, NULL, NULL, ?
       FROM relay_cell_connection_limits WHERE cell_id = ?`,
		[]any{reservationID, reservationID, identity.UserID, identity.RelayHostID,
			assignmentEpoch, cellID, now, timeoutAt, now, cellID})
	return err
}

func (s *RelayAssignmentStore) refreshPendingControlReservation(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, cellID string, assignmentEpoch, timeoutAt, now int64) error {
	_, err := db.Query(ctx,
		`UPDATE relay_control_connection_reservations
       SET state = 'reserved', timeout_at = ?, updated_at = ?
       WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
         AND cell_id = ? AND state IN ('reserved', 'late-arrival-debt')
         AND claim_activity_id IS NULL`,
		[]any{timeoutAt, now, identity.UserID, identity.RelayHostID, assignmentEpoch, cellID})
	return err
}

func (s *RelayAssignmentStore) claimControlConnectionReservation(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, cellID string, assignmentEpoch int64, activityID string, inclusionWatermark *int64, now int64) error {
	if _, err := db.Query(ctx,
		`UPDATE relay_control_connection_reservations
       SET claim_activity_id = ?, updated_at = ?
       WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
         AND cell_id = ? AND state = 'claimed'
         AND claim_activity_id IS NOT NULL AND claim_activity_id <> ?`,
		[]any{activityID, now, identity.UserID, identity.RelayHostID, assignmentEpoch, cellID, activityID}); err != nil {
		return err
	}
	alreadyClaimed, err := db.QueryLocked(ctx,
		`SELECT reservation_id FROM relay_control_connection_reservations
       WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
         AND cell_id = ? AND claim_activity_id = ? AND state <> 'released'
       ORDER BY created_at ASC, reservation_id ASC`,
		[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, cellID, activityID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	if len(alreadyClaimed) > 0 {
		return nil
	}
	reservations, err := db.QueryLocked(ctx,
		`SELECT * FROM relay_control_connection_reservations
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
           AND cell_id = ? AND state IN ('reserved', 'late-arrival-debt')
           AND claim_activity_id IS NULL
         ORDER BY created_at ASC, reservation_id ASC`,
		[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, cellID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	if len(reservations) == 0 {
		return nil
	}
	var watermark any
	if inclusionWatermark != nil {
		watermark = *inclusionWatermark
	}
	_, err = db.Query(ctx,
		`UPDATE relay_control_connection_reservations
       SET state = 'claimed', inclusion_watermark = ?, claim_activity_id = ?,
         claimed_at = ?, updated_at = ?
       WHERE reservation_id = ?`,
		[]any{watermark, activityID, now, now, sqlText(reservations[0], "reservation_id")})
	return err
}

func (s *RelayAssignmentStore) releaseSupersededControlConnectionReservations(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, cellID string, assignmentEpoch, now int64) error {
	_, err := db.Query(ctx,
		`UPDATE relay_control_connection_reservations
       SET state = 'released', released_at = ?, updated_at = ?
       WHERE user_id = ? AND relay_host_id = ? AND cell_id = ?
         AND assignment_epoch = ? AND state <> 'released'`,
		[]any{now, now, identity.UserID, identity.RelayHostID, cellID, assignmentEpoch})
	return err
}

func (s *RelayAssignmentStore) deadCellFenceRequirement(ctx context.Context, db database.RelayDatabase, identity AssignmentIdentity, cellID string, assignmentEpoch int64) (struct {
	capped bool
	pinned bool
}, error) {
	rows, err := db.Query(ctx,
		`SELECT
           CASE WHEN EXISTS (
             SELECT 1 FROM relay_cell_connection_limits limits
             WHERE limits.cell_id = ?
           ) THEN 1 ELSE 0 END AS capped,
           CASE WHEN EXISTS (
             SELECT 1 FROM relay_post_drain_migration_pins pin
             JOIN relay_assignment_migrations migration
               ON migration.user_id = pin.user_id
              AND migration.relay_host_id = pin.relay_host_id
              AND migration.assignment_epoch = pin.assignment_epoch
             WHERE pin.user_id = ? AND pin.relay_host_id = ?
               AND pin.assignment_epoch = ?
               AND pin.target_cell_id = ?
               AND migration.completed_at IS NULL
               AND migration.aborted_at IS NULL
           ) THEN 1 ELSE 0 END AS pinned`,
		[]any{cellID, identity.UserID, identity.RelayHostID, assignmentEpoch, cellID})
	var result struct {
		capped bool
		pinned bool
	}
	if err != nil {
		return result, err
	}
	if len(rows) == 0 {
		return result, nil
	}
	result.capped = sqlInt(rows[0], "capped") == 1
	result.pinned = sqlInt(rows[0], "pinned") == 1
	return result, nil
}

func (s *RelayAssignmentStore) homeCellUnavailableCause(ctx context.Context, db database.RelayDatabase, cellID string, now int64) (RelayHomeCellUnavailableCause, error) {
	rows, err := db.Query(ctx,
		`SELECT cell.enabled, runtime.last_heartbeat_at
         FROM relay_cells cell
         LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
         WHERE cell.cell_id = ?`, []any{cellID})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return HomeCellBooting, nil
	}
	if sqlInt(rows[0], "enabled") == 0 {
		return HomeCellDraining, nil
	}
	heartbeatAt := optionalSQLInt(rows[0], "last_heartbeat_at")
	if heartbeatAt == nil {
		return HomeCellBooting, nil
	}
	if *heartbeatAt <= now-s.heartbeatTTLMs {
		return HomeCellUnheard, nil
	}
	return HomeCellNotReady, nil
}

const relaycontractActivityLeaseMs int64 = 90 * 1000

func (s *RelayAssignmentStore) reconcileReservationAccounting(ctx context.Context, sourceCellID, targetCellID string) error {
	now := s.now()
	type correction struct {
		cellID           string
		reservedRequests int64
		leaseUnits       int64
	}
	corrected := make([]correction, 0)
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignments, err := transaction.QueryLocked(ctx,
			`SELECT assignment.* FROM relay_assignments assignment
         WHERE assignment.cell_id IN (?, ?) OR EXISTS (
           SELECT 1 FROM relay_assignment_activity_leases scoped_lease
           WHERE scoped_lease.user_id = assignment.user_id
             AND scoped_lease.relay_host_id = assignment.relay_host_id
             AND scoped_lease.cell_id IN (?, ?)
         )
         ORDER BY assignment.user_id, assignment.relay_host_id`,
			[]any{sourceCellID, targetCellID, sourceCellID, targetCellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		leases, err := transaction.QueryLocked(ctx,
			`SELECT lease.* FROM relay_assignment_activity_leases lease
         WHERE lease.cell_id IN (?, ?) OR EXISTS (
           SELECT 1 FROM relay_assignments assignment
           WHERE assignment.user_id = lease.user_id
             AND assignment.relay_host_id = lease.relay_host_id
             AND (
               assignment.cell_id IN (?, ?) OR EXISTS (
                 SELECT 1 FROM relay_assignment_activity_leases scoped_lease
                 WHERE scoped_lease.user_id = lease.user_id
                   AND scoped_lease.relay_host_id = lease.relay_host_id
                   AND scoped_lease.cell_id IN (?, ?)
               )
             )
         )
         ORDER BY lease.user_id, lease.relay_host_id, lease.activity_id`,
			[]any{sourceCellID, targetCellID, sourceCellID, targetCellID, sourceCellID, targetCellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		cellRows, err := transaction.Query(ctx, `SELECT cell_id FROM relay_cells`, nil)
		if err != nil {
			return err
		}
		cellIDs := make(map[string]bool, len(cellRows))
		for _, row := range cellRows {
			cellIDs[sqlText(row, "cell_id")] = true
		}
		cells, err := s.lockCellRows(ctx, transaction, []string{sourceCellID, targetCellID}, CellInventoryLockPoolDefault, nil)
		if err != nil {
			return err
		}
		unitRows, err := transaction.Query(ctx,
			`SELECT cell_id, SUM(request_units) AS units
             FROM relay_assignment_activity_leases
             WHERE cell_id IN (?, ?) GROUP BY cell_id`, []any{sourceCellID, targetCellID})
		if err != nil {
			return err
		}
		cellUnits := make(map[string]int64, len(unitRows))
		for _, row := range unitRows {
			cellUnits[sqlText(row, "cell_id")] = sqlInt(row, "units")
		}
		assignmentKeys := make(map[string]bool, len(assignments))
		for _, row := range assignments {
			assignmentKeys[assignmentKey(sqlText(row, "user_id"), sqlText(row, "relay_host_id"))] = true
		}
		type countsValue struct {
			counts         activityCountsValue
			leaseExpiresAt int64
		}
		assignmentCounts := make(map[string]countsValue)
		for _, lease := range leases {
			key := assignmentKey(sqlText(lease, "user_id"), sqlText(lease, "relay_host_id"))
			if !assignmentKeys[key] {
				return errors.New("activity_lease_assignment_missing")
			}
			cellID := sqlText(lease, "cell_id")
			if !cellIDs[cellID] {
				return errors.New("activity_lease_cell_missing")
			}
			current := assignmentCounts[key]
			kind, err := activityKindOf(lease)
			if err != nil {
				return err
			}
			switch kind {
			case ActivityControl:
				current.counts.Control++
			case ActivitySplice:
				current.counts.Splice++
			case ActivityInvite:
				current.counts.Invite++
			case ActivityInstall:
				current.counts.Install++
			case ActivityConfirmation:
				current.counts.Confirmation++
			case ActivityMigration:
				current.counts.Migration++
			}
			if expiry := sqlInt(lease, "expires_at"); expiry > current.leaseExpiresAt {
				current.leaseExpiresAt = expiry
			}
			assignmentCounts[key] = current
		}
		for _, row := range assignments {
			key := assignmentKey(sqlText(row, "user_id"), sqlText(row, "relay_host_id"))
			current, present := assignmentCounts[key]
			counts := current.counts
			differs := sqlInt(row, "reserved_controls") != counts.Control ||
				sqlInt(row, "reserved_splices") != counts.Splice ||
				sqlInt(row, "reserved_invites") != counts.Invite ||
				sqlInt(row, "pending_installs") != counts.Install ||
				sqlInt(row, "pending_confirmations") != counts.Confirmation ||
				sqlInt(row, "migration_leases") != counts.Migration
			expiryDiffers := present && sqlInt(row, "lease_expires_at") != current.leaseExpiresAt
			if !differs && !expiryDiffers {
				continue
			}
			leaseExpiresAt := sqlInt(row, "lease_expires_at")
			if present {
				leaseExpiresAt = current.leaseExpiresAt
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignments SET reserved_controls = ?, reserved_splices = ?,
             reserved_invites = ?, pending_installs = ?, pending_confirmations = ?,
             migration_leases = ?, lease_expires_at = ?
           WHERE user_id = ? AND relay_host_id = ?`,
				[]any{counts.Control, counts.Splice, counts.Invite, counts.Install,
					counts.Confirmation, counts.Migration, leaseExpiresAt,
					sqlText(row, "user_id"), sqlText(row, "relay_host_id")}); err != nil {
				return err
			}
		}
		for _, row := range cells {
			cellID := sqlText(row, "cell_id")
			expected := cellUnits[cellID]
			if expected > sqlInt(row, "capacity_requests") {
				return errors.New("relay_capacity_exhausted")
			}
			if sqlInt(row, "reserved_requests") == expected {
				continue
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_cells SET reserved_requests = ?, updated_at = ? WHERE cell_id = ?`,
				[]any{expected, now, cellID}); err != nil {
				return err
			}
			corrected = append(corrected, correction{cellID: cellID, reservedRequests: sqlInt(row, "reserved_requests"), leaseUnits: expected})
		}
		return nil
	}, nil)
	if err != nil {
		return err
	}
	for _, sample := range corrected {
		warnJSON(map[string]any{
			"event": "orca_relay_reservation_drift", "cellId": sample.cellID,
			"reservedRequests": sample.reservedRequests, "leaseUnits": sample.leaseUnits,
		})
	}
	return nil
}

func newUUID() string {
	return randomUUIDString()
}

var _ = strings.TrimSpace
