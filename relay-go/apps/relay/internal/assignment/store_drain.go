package assignment

// Port of the drain-attempt and drain-migration methods from assignment-store.ts.

import (
	"context"
	"errors"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// PrepareCellDrainAttempt prepares a drain attempt.
func (s *RelayAssignmentStore) PrepareCellDrainAttempt(ctx context.Context, input CellDrainPrepareInput) (CellDrainAttempt, bool, error) {
	if err := s.refuseReserveCell(ctx, input.CellID, s.database); err != nil {
		return CellDrainAttempt{}, false, err
	}
	now := s.now()
	var attempt CellDrainAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.assertDrainCellGeneration(ctx, transaction, input.CellID, input.CellIncarnation); err != nil {
			return err
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_drain_attempt_states
           WHERE cell_id = ? ORDER BY prepared_at DESC LIMIT 1`,
			[]any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) > 0 {
			existing := rows[0]
			if sqlText(existing, "attempt_id") == input.AttemptID {
				if sqlText(existing, "cell_incarnation") != input.CellIncarnation ||
					sqlText(existing, "trace_value") != input.TraceValue ||
					sqlInt(existing, "planned_grace_ms") != input.PlannedGraceMs {
					return errors.New("drain_attempt_generation_mismatch")
				}
				attempt = cellDrainAttemptFromRow(existing)
				return nil
			}
			if sqlText(existing, "state") != string(CellDrainProvenNotDelivered) ||
				sqlText(existing, "cell_incarnation") != input.CellIncarnation {
				return errors.New("drain_attempt_generation_mismatch")
			}
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_drain_attempt_states
         (attempt_id, cell_id, cell_incarnation, trace_value, planned_grace_ms,
          state, prepared_at, send_may_have_started_at, send_permit_expires_at,
          application_receipt_at, backend_success_status, backend_instance,
          receipt_cell_incarnation, retry_after, recover_forward_attempted_at,
          proven_not_delivered_at)
         VALUES (?, ?, ?, ?, ?, 'prepared', ?, NULL, NULL, NULL, NULL, NULL,
          NULL, NULL, NULL, NULL)`,
			[]any{input.AttemptID, input.CellID, input.CellIncarnation, input.TraceValue,
				input.PlannedGraceMs, now}); err != nil {
			return err
		}
		attempt = CellDrainAttempt{
			AttemptID: input.AttemptID, CellID: input.CellID, CellIncarnation: input.CellIncarnation,
			TraceValue: input.TraceValue, PlannedGraceMs: input.PlannedGraceMs,
			State: CellDrainPrepared, PreparedAt: now,
		}
		return nil
	}, nil)
	return attempt, false, err
}

// CellDrainPrepareInput is prepare's input.
type CellDrainPrepareInput struct {
	AttemptID       string
	CellID          string
	CellIncarnation string
	TraceValue      string
	PlannedGraceMs  int64
}

// BeginCellDrainSend begins a send, repairing drain accounting once.
func (s *RelayAssignmentStore) BeginCellDrainSend(ctx context.Context, input CellDrainSendInput) (CellDrainAttempt, bool, error) {
	attempt, send, err := s.beginCellDrainSendOnce(ctx, input)
	if err == nil || err.Error() != "migration_activity_accounting_mismatch" {
		return attempt, send, err
	}
	activityCells, queryErr := s.database.Query(ctx,
		`SELECT DISTINCT lease.cell_id
         FROM relay_assignment_activity_leases lease
         WHERE EXISTS (
           SELECT 1 FROM relay_assignment_migrations migration
           WHERE migration.user_id = lease.user_id
             AND migration.relay_host_id = lease.relay_host_id
             AND migration.source_cell_id = ?
             AND migration.completed_at IS NULL
             AND migration.aborted_at IS NULL
         )
         ORDER BY lease.cell_id`, []any{input.CellID})
	if queryErr != nil {
		return CellDrainAttempt{}, false, queryErr
	}
	for _, row := range activityCells {
		cellID := sqlText(row, "cell_id")
		if cellID == input.CellID {
			continue
		}
		if err := s.reconcileReservationAccounting(ctx, input.CellID, cellID); err != nil {
			return CellDrainAttempt{}, false, err
		}
	}
	if err := s.refreshDrainMigrationLeases(ctx, CellDrainRefreshInput{CellID: input.CellID, CellIncarnation: input.CellIncarnation}); err != nil {
		return CellDrainAttempt{}, false, err
	}
	return s.beginCellDrainSendOnce(ctx, input)
}

// CellDrainSendInput is begin's input.
type CellDrainSendInput struct {
	AttemptID       string
	CellID          string
	CellIncarnation string
}

type CellDrainRefreshInput struct {
	CellID          string
	CellIncarnation string
}

func (s *RelayAssignmentStore) refreshDrainMigrationLeases(ctx context.Context, input CellDrainRefreshInput) error {
	if err := s.retireObsoleteDrainMigrations(ctx, input.CellID); err != nil {
		return err
	}
	for repairAttempt := 0; ; repairAttempt++ {
		err := s.refreshDrainMigrationLeasesOnce(ctx, input)
		if err == nil {
			return nil
		}
		if err.Error() != "migration_activity_accounting_mismatch" || repairAttempt >= maxDrainAccountingRepairAttempts {
			return err
		}
		if err := s.reconcileDrainMigrationAccounting(ctx, input.CellID); err != nil {
			return err
		}
	}
}

func (s *RelayAssignmentStore) reconcileDrainMigrationAccounting(ctx context.Context, sourceCellID string) error {
	rows, err := s.database.Query(ctx,
		`SELECT DISTINCT lease.cell_id
       FROM relay_assignment_activity_leases lease
       WHERE EXISTS (
         SELECT 1 FROM relay_assignment_migrations migration
         WHERE migration.user_id = lease.user_id
           AND migration.relay_host_id = lease.relay_host_id
           AND migration.source_cell_id = ?
           AND migration.completed_at IS NULL
           AND migration.aborted_at IS NULL
       )
       ORDER BY lease.cell_id`, []any{sourceCellID})
	if err != nil {
		return err
	}
	for _, row := range rows {
		cellID := sqlText(row, "cell_id")
		if cellID == sourceCellID {
			continue
		}
		if err := s.reconcileReservationAccounting(ctx, sourceCellID, cellID); err != nil {
			return err
		}
	}
	return nil
}

func (s *RelayAssignmentStore) retireObsoleteDrainMigrations(ctx context.Context, sourceCellID string) error {
	rows, err := s.database.Query(ctx,
		`SELECT migration.user_id, migration.relay_host_id,
         migration.assignment_epoch
       FROM relay_assignment_migrations migration
       JOIN relay_assignments assignment
         ON assignment.user_id = migration.user_id
        AND assignment.relay_host_id = migration.relay_host_id
       WHERE migration.source_cell_id = ?
         AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         AND assignment.assignment_epoch > migration.assignment_epoch
       ORDER BY migration.user_id, migration.relay_host_id`, []any{sourceCellID})
	if err != nil {
		return err
	}
	for _, candidate := range rows {
		if err := s.retireObsoleteDrainMigration(ctx, sourceCellID, candidate); err != nil {
			return err
		}
	}
	return nil
}

func (s *RelayAssignmentStore) retireObsoleteDrainMigration(ctx context.Context, sourceCellID string, candidate database.SqlRow) error {
	now := s.now()
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		identity := AssignmentIdentity{UserID: sqlText(candidate, "user_id"), RelayHostID: sqlText(candidate, "relay_host_id")}
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		assignmentEpoch := sqlInt(candidate, "assignment_epoch")
		migrationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
             AND source_cell_id = ?
             AND completed_at IS NULL AND aborted_at IS NULL`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, sourceCellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(migrationRows) == 0 {
			return nil
		}
		migrationRow := migrationRows[0]
		if assignment == nil || sqlInt(*assignment, "assignment_epoch") <= assignmentEpoch {
			return errors.New("migration_assignment_mismatch")
		}
		leases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		obsolete := map[string]bool{
			pendingControlActivityID(assignmentEpoch): true,
			migrationActivityID(assignmentEpoch):      true,
		}
		for _, lease := range leases {
			if obsolete[sqlText(lease, "activity_id")] {
				return errors.New("migration_activity_topology_mismatch")
			}
		}
		if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, sqlText(migrationRow, "target_cell_id"), assignmentEpoch, now); err != nil {
			return err
		}
		_, err = transaction.Query(ctx,
			`UPDATE relay_assignment_migrations SET aborted_at = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch})
		return err
	}, nil)
}

func (s *RelayAssignmentStore) refreshDrainMigrationLeasesOnce(ctx context.Context, input CellDrainRefreshInput) error {
	now := s.now()
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.assertDrainCellGeneration(ctx, transaction, input.CellID, input.CellIncarnation); err != nil {
			return err
		}
		assignments, err := transaction.QueryLocked(ctx,
			`SELECT assignment.*
         FROM relay_assignments assignment
         WHERE EXISTS (
           SELECT 1 FROM relay_assignment_migrations migration
           WHERE migration.user_id = assignment.user_id
             AND migration.relay_host_id = assignment.relay_host_id
             AND migration.source_cell_id = ?
             AND migration.completed_at IS NULL
             AND migration.aborted_at IS NULL
         )
         ORDER BY assignment.user_id, assignment.relay_host_id`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		activityLeases, err := transaction.QueryLocked(ctx,
			`SELECT lease.*
         FROM relay_assignment_activity_leases lease
         WHERE EXISTS (
           SELECT 1 FROM relay_assignment_migrations migration
           WHERE migration.user_id = lease.user_id
             AND migration.relay_host_id = lease.relay_host_id
             AND migration.source_cell_id = ?
             AND migration.completed_at IS NULL
             AND migration.aborted_at IS NULL
         )
         ORDER BY lease.user_id, lease.relay_host_id, lease.activity_id`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		migrations, err := transaction.QueryLocked(ctx,
			`SELECT migration.*
         FROM relay_assignment_migrations migration
         WHERE migration.source_cell_id = ?
           AND migration.completed_at IS NULL
           AND migration.aborted_at IS NULL
         ORDER BY migration.user_id, migration.relay_host_id`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		cells, err := s.lockCellInventory(ctx, transaction, CellInventoryLockRequest)
		if err != nil {
			return err
		}
		assignmentRows := NewDrainMigrationRowLookup(assignments)
		leaseRows := NewDrainMigrationRowLookup(activityLeases)
		for _, migrationRow := range migrations {
			identity := AssignmentIdentity{UserID: sqlText(migrationRow, "user_id"), RelayHostID: sqlText(migrationRow, "relay_host_id")}
			assignment := assignmentRows.First(identity)
			if err := assertCurrentMigrationAssignment(assignment, migrationRow); err != nil {
				return err
			}
			leases := leaseRows.All(identity)
			migrationLeases := make([]database.SqlRow, 0)
			for _, lease := range leases {
				if sqlText(lease, "activity_kind") == "migration" {
					migrationLeases = append(migrationLeases, lease)
				}
			}
			assignmentEpoch := sqlInt(migrationRow, "assignment_epoch")
			sourceRequestUnits := sqlInt(migrationRow, "source_request_units")
			targetCellID := sqlText(migrationRow, "target_cell_id")
			expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs
			if len(migrationLeases) > 0 {
				if err := assertAssignmentActivityAccounting(*assignment, leases, migrationRow); err != nil {
					return err
				}
				if _, err := transaction.Query(ctx,
					`UPDATE relay_assignment_activity_leases SET expires_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ?
               AND activity_id IN (?, ?)`,
					[]any{expiresAt, now, identity.UserID, identity.RelayHostID,
						pendingControlActivityID(assignmentEpoch), migrationActivityID(assignmentEpoch)}); err != nil {
					return err
				}
				if _, err := transaction.Query(ctx,
					`UPDATE relay_assignments SET
               lease_expires_at = CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
               last_activity_at = ?
             WHERE user_id = ? AND relay_host_id = ?`,
					[]any{expiresAt, expiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
					return err
				}
				if _, err := transaction.Query(ctx,
					`UPDATE relay_assignment_migrations SET expires_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
					[]any{expiresAt, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
					return err
				}
				if err := s.refreshPendingControlReservation(ctx, transaction, identity, targetCellID, assignmentEpoch, expiresAt, now); err != nil {
					return err
				}
				continue
			}
			if optionalSQLInt(migrationRow, "target_registered_at") == nil ||
				sqlInt(migrationRow, "expires_at") > now ||
				sourceRequestUnits < 0 ||
				sqlInt(migrationRow, "target_reserved_units") != sourceRequestUnits+1 ||
				activityLeaseByID(leases, migrationActivityID(assignmentEpoch)) != nil ||
				!cellListContains(cells, targetCellID) {
				return errors.New("migration_activity_lease_shape_mismatch")
			}
			if err := s.adjustCellReservation(ctx, transaction, targetCellID, sourceRequestUnits); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_assignment_activity_leases
           (user_id, relay_host_id, activity_id, activity_kind, cell_id,
            request_units, expires_at, updated_at)
           VALUES (?, ?, ?, 'migration', ?, ?, ?, ?)`,
				[]any{identity.UserID, identity.RelayHostID, migrationActivityID(assignmentEpoch),
					targetCellID, sourceRequestUnits, expiresAt, now}); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignments SET migration_leases = migration_leases + 1,
             lease_expires_at = CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
             last_activity_at = ?
           WHERE user_id = ? AND relay_host_id = ?`,
				[]any{expiresAt, expiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations SET expires_at = ?, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{expiresAt, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
				return err
			}
			if err := s.refreshPendingControlReservation(ctx, transaction, identity, targetCellID, assignmentEpoch, expiresAt, now); err != nil {
				return err
			}
		}
		return nil
	}, nil)
}

func cellListContains(rows []database.SqlRow, cellID string) bool {
	for _, row := range rows {
		if sqlText(row, "cell_id") == cellID {
			return true
		}
	}
	return false
}

func (s *RelayAssignmentStore) beginCellDrainSendOnce(ctx context.Context, input CellDrainSendInput) (CellDrainAttempt, bool, error) {
	now := s.now()
	var attempt CellDrainAttempt
	shouldSend := false
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.assertDrainCellGeneration(ctx, transaction, input.CellID, input.CellIncarnation); err != nil {
			return err
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_drain_attempt_states
           WHERE attempt_id = ? AND cell_id = ?`,
			[]any{input.AttemptID, input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 || sqlText(rows[0], "cell_incarnation") != input.CellIncarnation {
			return errors.New("drain_attempt_not_found")
		}
		row := rows[0]
		if sqlText(row, "state") != string(CellDrainPrepared) {
			attempt = cellDrainAttemptFromRow(row)
			return nil
		}
		assignments, err := transaction.QueryLocked(ctx,
			`SELECT assignment.*
         FROM relay_assignments assignment
         JOIN relay_assignment_migrations migration
           ON migration.user_id = assignment.user_id
          AND migration.relay_host_id = assignment.relay_host_id
         WHERE migration.source_cell_id = ?
           AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         ORDER BY assignment.user_id, assignment.relay_host_id`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		activityLeases, err := transaction.QueryLocked(ctx,
			`SELECT lease.*
         FROM relay_assignment_activity_leases lease
         WHERE EXISTS (
           SELECT 1 FROM relay_assignment_migrations migration
           WHERE migration.user_id = lease.user_id
             AND migration.relay_host_id = lease.relay_host_id
             AND migration.source_cell_id = ?
             AND migration.completed_at IS NULL
             AND migration.aborted_at IS NULL
         )
         ORDER BY lease.user_id, lease.relay_host_id, lease.activity_id`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		migrationIncarnations, err := transaction.QueryLocked(ctx,
			`SELECT migration.*,
           (
             SELECT incarnation.source_cell_incarnation
             FROM relay_assignment_migration_incarnations incarnation
             WHERE incarnation.user_id = migration.user_id
               AND incarnation.relay_host_id = migration.relay_host_id
               AND incarnation.assignment_epoch = migration.assignment_epoch
           ) AS source_cell_incarnation,
           (
             SELECT incarnation.target_cell_incarnation
             FROM relay_assignment_migration_incarnations incarnation
             WHERE incarnation.user_id = migration.user_id
               AND incarnation.relay_host_id = migration.relay_host_id
               AND incarnation.assignment_epoch = migration.assignment_epoch
           ) AS target_cell_incarnation
         FROM relay_assignment_migrations migration
         WHERE migration.source_cell_id = ?
           AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         ORDER BY migration.user_id, migration.relay_host_id`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		for _, migrationRow := range migrationIncarnations {
			sourceIncarnation := optionalSQLText(migrationRow, "source_cell_incarnation")
			if sourceIncarnation == nil || *sourceIncarnation != input.CellIncarnation {
				return errors.New("drain_migration_source_incarnation_mismatch")
			}
		}
		assignmentRows := NewDrainMigrationRowLookup(assignments)
		leaseRows := NewDrainMigrationRowLookup(activityLeases)
		for _, migrationRow := range migrationIncarnations {
			identity := AssignmentIdentity{UserID: sqlText(migrationRow, "user_id"), RelayHostID: sqlText(migrationRow, "relay_host_id")}
			assignment := assignmentRows.First(identity)
			if err := assertCurrentMigrationAssignment(assignment, migrationRow); err != nil {
				return err
			}
			if err := assertAssignmentActivityAccounting(*assignment, leaseRows.All(identity), migrationRow); err != nil {
				return err
			}
		}
		sendPermitExpiresAt := now + cellDrainSendPermitMS
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_drain_attempt_states
         SET state = 'send-may-have-started', send_may_have_started_at = ?,
           send_permit_expires_at = ?
         WHERE attempt_id = ?`, []any{now, sendPermitExpiresAt, input.AttemptID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_post_drain_migration_pins
         (user_id, relay_host_id, assignment_epoch, drain_attempt_id,
          source_cell_id, source_cell_incarnation, target_cell_id,
          target_cell_incarnation, source_request_units, target_reserved_units,
          pinned_at)
         SELECT migration.user_id, migration.relay_host_id,
           migration.assignment_epoch, ?, migration.source_cell_id,
           incarnation.source_cell_incarnation, migration.target_cell_id,
           incarnation.target_cell_incarnation, migration.source_request_units,
           migration.target_reserved_units, ?
         FROM relay_assignment_migrations migration
         JOIN relay_assignment_migration_incarnations incarnation
           ON incarnation.user_id = migration.user_id
          AND incarnation.relay_host_id = migration.relay_host_id
          AND incarnation.assignment_epoch = migration.assignment_epoch
         WHERE migration.source_cell_id = ?
           AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         ON CONFLICT (user_id, relay_host_id, assignment_epoch) DO NOTHING`,
			[]any{input.AttemptID, now, input.CellID}); err != nil {
			return err
		}
		row["state"] = string(CellDrainSendMayHaveStarted)
		row["send_may_have_started_at"] = now
		row["send_permit_expires_at"] = sendPermitExpiresAt
		attempt = cellDrainAttemptFromRow(row)
		shouldSend = true
		return nil
	}, nil)
	return attempt, shouldSend, err
}

// RecordCellDrainApplicationReceipt records an application receipt.
func (s *RelayAssignmentStore) RecordCellDrainApplicationReceipt(ctx context.Context, input CellDrainReceiptInput) (CellDrainAttempt, error) {
	now := s.now()
	var attempt CellDrainAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.assertDrainCellGeneration(ctx, transaction, input.CellID, input.CellIncarnation); err != nil {
			return err
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_drain_attempt_states
           WHERE attempt_id = ? AND cell_id = ?`,
			[]any{input.AttemptID, input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 || sqlText(rows[0], "cell_incarnation") != input.CellIncarnation ||
			sqlText(rows[0], "trace_value") != input.TraceValue {
			return errors.New("drain_attempt_not_found")
		}
		row := rows[0]
		if sqlText(row, "state") == string(CellDrainApplicationReceipt) {
			attempt = cellDrainAttemptFromRow(row)
			return nil
		}
		if sqlText(row, "state") != string(CellDrainSendMayHaveStarted) ||
			input.BackendStatus < 200 || input.BackendStatus >= 300 {
			return errors.New("drain_application_receipt_invalid")
		}
		retryAfter := now + sqlInt(row, "planned_grace_ms") + 30_000
		var backendInstance any
		if input.BackendInstance != nil {
			backendInstance = *input.BackendInstance
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_drain_attempt_states
         SET state = 'application-receipt', application_receipt_at = ?,
           backend_success_status = ?, backend_instance = ?,
           receipt_cell_incarnation = ?, retry_after = ?
         WHERE attempt_id = ?`,
			[]any{now, input.BackendStatus, backendInstance, input.CellIncarnation, retryAfter, input.AttemptID}); err != nil {
			return err
		}
		row["state"] = string(CellDrainApplicationReceipt)
		row["application_receipt_at"] = now
		row["backend_success_status"] = input.BackendStatus
		row["backend_instance"] = backendInstance
		row["receipt_cell_incarnation"] = input.CellIncarnation
		row["retry_after"] = retryAfter
		attempt = cellDrainAttemptFromRow(row)
		return nil
	}, nil)
	return attempt, err
}

// CellDrainReceiptInput is receipt's input.
type CellDrainReceiptInput struct {
	AttemptID       string
	CellID          string
	CellIncarnation string
	TraceValue      string
	BackendStatus   int64
	BackendInstance *string
}

// ProveCellDrainNotDelivered records a delivery-failure proof.
func (s *RelayAssignmentStore) ProveCellDrainNotDelivered(ctx context.Context, input CellDrainSendInput) (CellDrainAttempt, error) {
	now := s.now()
	var attempt CellDrainAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_drain_attempt_states
           WHERE attempt_id = ? AND cell_id = ?`,
			[]any{input.AttemptID, input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 || sqlText(rows[0], "cell_incarnation") != input.CellIncarnation {
			return errors.New("drain_attempt_not_found")
		}
		row := rows[0]
		if sqlText(row, "state") == string(CellDrainProvenNotDelivered) {
			attempt = cellDrainAttemptFromRow(row)
			return nil
		}
		if sqlText(row, "state") != string(CellDrainSendMayHaveStarted) {
			return errors.New("drain_delivery_proof_invalid")
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_drain_attempt_states
         SET state = 'proven-not-delivered', proven_not_delivered_at = ?
         WHERE attempt_id = ?`, []any{now, input.AttemptID}); err != nil {
			return err
		}
		row["state"] = string(CellDrainProvenNotDelivered)
		row["proven_not_delivered_at"] = now
		attempt = cellDrainAttemptFromRow(row)
		return nil
	}, nil)
	return attempt, err
}

// CellDrainRecoveryInput is recovery's input.
type CellDrainRecoveryInput struct {
	AttemptID       *string
	CellID          string
	CellIncarnation string
}

// CellDrainRecoveryResult is recovery's result.
type CellDrainRecoveryResult struct {
	ShouldSend      bool
	RetryAfter      int64
	PreparedAttempt *CellDrainAttempt
}

// PrepareCellDrainRecovery prepares drain recovery.
func (s *RelayAssignmentStore) PrepareCellDrainRecovery(ctx context.Context, input CellDrainRecoveryInput) (CellDrainRecoveryResult, error) {
	if err := s.refreshDrainMigrationLeases(ctx, CellDrainRefreshInput{CellID: input.CellID, CellIncarnation: input.CellIncarnation}); err != nil {
		return CellDrainRecoveryResult{}, err
	}
	now := s.now()
	var result CellDrainRecoveryResult
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.assertDrainCellGeneration(ctx, transaction, input.CellID, input.CellIncarnation); err != nil {
			return err
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_drain_attempt_states
           WHERE cell_id = ?
           ORDER BY prepared_at DESC LIMIT 1`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return errors.New("drain_application_receipt_missing")
		}
		attempt := rows[0]
		if input.AttemptID != nil && sqlText(attempt, "attempt_id") != *input.AttemptID {
			return errors.New("drain_application_receipt_missing")
		}
		if sqlText(attempt, "state") == string(CellDrainPrepared) {
			if sqlText(attempt, "cell_incarnation") != input.CellIncarnation {
				return errors.New("drain_application_receipt_missing")
			}
			prepared := cellDrainAttemptFromRow(attempt)
			result = CellDrainRecoveryResult{ShouldSend: false, RetryAfter: now, PreparedAttempt: &prepared}
			return nil
		}
		applicationReceiptAt := optionalSQLInt(attempt, "application_receipt_at")
		backendStatus := optionalSQLInt(attempt, "backend_success_status")
		retryAfter := optionalSQLInt(attempt, "retry_after")
		receiptIncarnation := optionalSQLText(attempt, "receipt_cell_incarnation")
		if sqlText(attempt, "state") != string(CellDrainApplicationReceipt) ||
			receiptIncarnation == nil || *receiptIncarnation != sqlText(attempt, "cell_incarnation") ||
			applicationReceiptAt == nil || backendStatus == nil || *backendStatus < 200 || *backendStatus >= 300 ||
			retryAfter == nil {
			return errors.New("drain_application_receipt_missing")
		}
		if now < *retryAfter {
			return errors.New("drain_recovery_too_early")
		}
		attemptID := sqlText(attempt, "attempt_id")
		if sqlText(attempt, "cell_incarnation") != input.CellIncarnation {
			priorRows, err := transaction.QueryLocked(ctx,
				`SELECT attempted_at FROM relay_cell_drain_recovery_attempts
             WHERE drain_attempt_id = ? AND cell_incarnation = ?`,
				[]any{attemptID, input.CellIncarnation}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(priorRows) > 0 {
				result = CellDrainRecoveryResult{ShouldSend: false, RetryAfter: *retryAfter}
				return nil
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_cell_drain_recovery_attempts
           (drain_attempt_id, cell_incarnation, attempted_at) VALUES (?, ?, ?)`,
				[]any{attemptID, input.CellIncarnation, now}); err != nil {
				return err
			}
			result = CellDrainRecoveryResult{ShouldSend: true, RetryAfter: *retryAfter}
			return nil
		}
		if optionalSQLInt(attempt, "recover_forward_attempted_at") != nil {
			result = CellDrainRecoveryResult{ShouldSend: false, RetryAfter: *retryAfter}
			return nil
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_drain_attempt_states SET recover_forward_attempted_at = ?
         WHERE attempt_id = ? AND recover_forward_attempted_at IS NULL`,
			[]any{now, attemptID}); err != nil {
			return err
		}
		result = CellDrainRecoveryResult{ShouldSend: true, RetryAfter: *retryAfter}
		return nil
	}, nil)
	return result, err
}

func (s *RelayAssignmentStore) assertDrainCellGeneration(ctx context.Context, transaction database.RelayDatabase, cellID, cellIncarnation string) error {
	cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	if len(cells) == 0 || sqlInt(cells[0], "enabled") != 0 {
		return errors.New("drain_attempt_admission_enabled")
	}
	if len(runtimes) == 0 || sqlText(runtimes[0], "cell_incarnation") != cellIncarnation {
		return errors.New("drain_attempt_generation_mismatch")
	}
	return nil
}

func cellDrainAttemptFromRow(row database.SqlRow) CellDrainAttempt {
	state := CellDrainAttemptState(sqlText(row, "state"))
	return CellDrainAttempt{
		AttemptID: sqlText(row, "attempt_id"), CellID: sqlText(row, "cell_id"),
		CellIncarnation: sqlText(row, "cell_incarnation"), TraceValue: sqlText(row, "trace_value"),
		PlannedGraceMs: sqlInt(row, "planned_grace_ms"), State: state,
		PreparedAt:                sqlInt(row, "prepared_at"),
		SendMayHaveStartedAt:      optionalSQLInt(row, "send_may_have_started_at"),
		SendPermitExpiresAt:       optionalSQLInt(row, "send_permit_expires_at"),
		ApplicationReceiptAt:      optionalSQLInt(row, "application_receipt_at"),
		BackendSuccessStatus:      optionalSQLInt(row, "backend_success_status"),
		BackendInstance:           optionalSQLText(row, "backend_instance"),
		ReceiptCellIncarnation:    optionalSQLText(row, "receipt_cell_incarnation"),
		RetryAfter:                optionalSQLInt(row, "retry_after"),
		RecoverForwardAttemptedAt: optionalSQLInt(row, "recover_forward_attempted_at"),
		ProvenNotDeliveredAt:      optionalSQLInt(row, "proven_not_delivered_at"),
	}
}
