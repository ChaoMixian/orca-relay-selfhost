package assignment

// Port of the maintenance sweeps.

import (
	"context"
	"errors"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// EvacuateDeadCells moves hosts off dead cells.
func (s *RelayAssignmentStore) EvacuateDeadCells(ctx context.Context, limit int64) (int64, error) {
	if !s.requireLiveCells {
		return 0, nil
	}
	if limit == 0 {
		limit = 100
	}
	cutoff := s.now() - s.heartbeatTTLMs
	reserveCells, err := s.ReserveModeCells(ctx, s.database)
	if err != nil {
		return 0, err
	}
	if reserveCells == nil {
		return 0, nil
	}
	candidates, err := s.deadCellEvacuationCandidates(ctx, cutoff)
	if err != nil {
		return 0, err
	}
	cellIDs := make([]string, 0)
	for _, cellID := range candidates {
		if !reserveCells[cellID] {
			cellIDs = append(cellIDs, cellID)
		}
	}
	if len(cellIDs) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(cellIDs))
	params := []any{1, cutoff, s.now(), s.now()}
	for index, cellID := range cellIDs {
		placeholders[index] = "?"
		params = append(params, cellID)
	}
	params = append(params, limit)
	rows, err := s.database.Query(ctx,
		`SELECT assignment.user_id, assignment.relay_host_id, assignment.cell_id
       FROM relay_assignments assignment
       JOIN relay_cells cell ON cell.cell_id = assignment.cell_id
       LEFT JOIN relay_cell_committed_fences committed
         ON committed.cell_id = assignment.cell_id
       LEFT JOIN relay_cell_fence_attempts attempt
         ON attempt.attempt_id = committed.attempt_id
       LEFT JOIN relay_cell_fences fence ON fence.cell_id = assignment.cell_id
       LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
       WHERE (runtime.cell_id IS NULL OR runtime.ready != ? OR runtime.last_heartbeat_at <= ?)
         AND (
           (
             cell.enabled = 1
             AND NOT EXISTS (
               SELECT 1 FROM relay_cell_connection_limits limits
               WHERE limits.cell_id = assignment.cell_id
             )
             AND NOT EXISTS (
               SELECT 1 FROM relay_post_drain_migration_pins pin
               JOIN relay_assignment_migrations migration
                 ON migration.user_id = pin.user_id
                AND migration.relay_host_id = pin.relay_host_id
                AND migration.assignment_epoch = pin.assignment_epoch
               WHERE pin.user_id = assignment.user_id
                 AND pin.relay_host_id = assignment.relay_host_id
                 AND pin.assignment_epoch = assignment.assignment_epoch
                 AND pin.target_cell_id = assignment.cell_id
                 AND migration.completed_at IS NULL
                 AND migration.aborted_at IS NULL
             )
           )
           OR (
             cell.enabled = 0
             AND (
               EXISTS (
                 SELECT 1 FROM relay_cell_connection_limits limits
                 WHERE limits.cell_id = assignment.cell_id
               )
               OR EXISTS (
                 SELECT 1 FROM relay_post_drain_migration_pins pin
                 JOIN relay_assignment_migrations migration
                   ON migration.user_id = pin.user_id
                  AND migration.relay_host_id = pin.relay_host_id
                  AND migration.assignment_epoch = pin.assignment_epoch
                 WHERE pin.user_id = assignment.user_id
                   AND pin.relay_host_id = assignment.relay_host_id
                   AND pin.assignment_epoch = assignment.assignment_epoch
                   AND pin.target_cell_id = assignment.cell_id
                   AND migration.completed_at IS NULL
                   AND migration.aborted_at IS NULL
               )
             )
             AND attempt.completed_at IS NOT NULL
             AND attempt.aborted_at IS NULL
             AND committed.cell_incarnation = runtime.cell_incarnation
             AND fence.cell_incarnation = committed.cell_incarnation
             AND committed.attested_at >= runtime.last_heartbeat_at
             AND committed.expires_at > ?
             AND fence.expires_at > ?
           )
         )
         AND assignment.cell_id IN (`+strings.Join(placeholders, ", ")+`)
       ORDER BY assignment.user_id, assignment.relay_host_id LIMIT ?`, params)
	if err != nil {
		return 0, err
	}
	var moved int64
	for _, row := range rows {
		sourceCellID := sqlText(row, "cell_id")
		assignment, err := s.Assign(ctx, AssignmentIdentity{UserID: sqlText(row, "user_id"), RelayHostID: sqlText(row, "relay_host_id")}, nil, nil, CellInventoryLockPoolDefault, AssignOptions{})
		if err != nil {
			if _, ok := err.(*RelayHomeCellUnavailableError); ok {
				continue
			}
			if _, ok := err.(*RelayAssignmentRowBusyError); ok {
				continue
			}
			if err.Error() == "relay_capacity_exhausted" {
				continue
			}
			return 0, err
		}
		if assignment.CellID != sourceCellID {
			moved++
		}
	}
	return moved, nil
}

func (s *RelayAssignmentStore) deadCellEvacuationCandidates(ctx context.Context, cutoff int64) ([]string, error) {
	now := s.now()
	rows, err := s.database.Query(ctx,
		`SELECT cell.cell_id
       FROM relay_cells cell
       LEFT JOIN relay_cell_committed_fences committed ON committed.cell_id = cell.cell_id
       LEFT JOIN relay_cell_fence_attempts attempt ON attempt.attempt_id = committed.attempt_id
       LEFT JOIN relay_cell_fences fence ON fence.cell_id = cell.cell_id
       LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
       WHERE (runtime.cell_id IS NULL OR runtime.ready != ? OR runtime.last_heartbeat_at <= ?)
         AND (
           (
             cell.enabled = 1
             AND NOT EXISTS (
               SELECT 1 FROM relay_cell_connection_limits limits
               WHERE limits.cell_id = cell.cell_id
             )
           )
           OR (
             cell.enabled = 0
             AND attempt.completed_at IS NOT NULL
             AND attempt.aborted_at IS NULL
             AND committed.cell_incarnation = runtime.cell_incarnation
             AND fence.cell_incarnation = committed.cell_incarnation
             AND committed.attested_at >= runtime.last_heartbeat_at
             AND committed.expires_at > ?
             AND fence.expires_at > ?
           )
         )
       ORDER BY cell.cell_id`, []any{1, cutoff, now, now})
	if err != nil {
		return nil, err
	}
	result := make([]string, len(rows))
	for index, row := range rows {
		result[index] = sqlText(row, "cell_id")
	}
	return result, nil
}

// AbortExpiredEvacuations aborts expired migrations.
func (s *RelayAssignmentStore) AbortExpiredEvacuations(ctx context.Context) (int64, error) {
	now := s.now()
	abandonedBefore := now - RegisteredMigrationAbandonMS
	candidates, err := s.database.Query(ctx,
		`SELECT migration.user_id, migration.relay_host_id, migration.assignment_epoch
       FROM relay_assignment_migrations migration
       WHERE migration.expires_at <= ?
         AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         AND `+abortableExpiredMigration+`
       ORDER BY user_id, relay_host_id, assignment_epoch`,
		[]any{now, now, abandonedBefore, abandonedBefore})
	if err != nil {
		return 0, err
	}
	var aborted, inventoryBusy int64
	for _, candidate := range candidates {
		didAbort, err := s.abortOneExpiredEvacuation(ctx, candidate, now, abandonedBefore)
		if err != nil {
			if !isDatabaseLockUnavailable(err) {
				return 0, err
			}
			inventoryBusy++
			continue
		}
		if didAbort {
			aborted++
		}
	}
	warnSweepCellInventoryBusy("abort-expired-evacuations", inventoryBusy)
	return aborted, nil
}

func (s *RelayAssignmentStore) abortOneExpiredEvacuation(ctx context.Context, candidate database.SqlRow, now, abandonedBefore int64) (bool, error) {
	aborted := false
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		identity := AssignmentIdentity{UserID: sqlText(candidate, "user_id"), RelayHostID: sqlText(candidate, "relay_host_id")}
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		assignmentEpoch := sqlInt(candidate, "assignment_epoch")
		regionalRows, err := transaction.QueryLocked(ctx,
			`SELECT attempt_id FROM relay_region_rehome_attempts
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
               AND completed_at IS NULL AND aborted_at IS NULL`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var regionalAttempt *database.SqlRow
		if len(regionalRows) > 0 {
			regionalAttempt = &regionalRows[0]
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT migration.* FROM relay_assignment_migrations migration
             WHERE migration.user_id = ? AND migration.relay_host_id = ?
               AND migration.assignment_epoch = ?
               AND migration.expires_at <= ?
               AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
               AND `+abortableExpiredMigration,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, now, now, abandonedBefore, abandonedBefore},
			database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		row := rows[0]
		targetCellID := sqlText(row, "target_cell_id")
		activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if assignment == nil {
			return errors.New("migration_assignment_missing")
		}
		currentAssignmentEpoch := sqlInt(*assignment, "assignment_epoch")
		assignmentEpochMatches := sqlText(*assignment, "cell_id") == targetCellID && currentAssignmentEpoch == assignmentEpoch
		pendingTargetControl := activityLeaseByID(activityLeases, pendingControlActivityID(assignmentEpoch))
		targetGrantIsFresh := assignmentEpochMatches && pendingTargetControl != nil &&
			sqlText(*pendingTargetControl, "cell_id") == targetCellID &&
			sqlText(*pendingTargetControl, "activity_kind") == "control" &&
			sqlInt(*pendingTargetControl, "expires_at") > now
		targetIsActive := false
		for _, lease := range activityLeases {
			if sqlText(lease, "cell_id") == targetCellID &&
				sqlText(lease, "activity_kind") == "control" &&
				sqlText(lease, "activity_id") != pendingControlActivityID(assignmentEpoch) {
				targetIsActive = true
				break
			}
		}
		if targetGrantIsFresh {
			return nil
		}
		if targetIsActive && assignmentEpochMatches {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations
             SET target_registered_at = COALESCE(target_registered_at, ?), updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
				return err
			}
			return nil
		}
		if !assignmentEpochMatches {
			if currentAssignmentEpoch <= assignmentEpoch {
				return errors.New("migration_assignment_mismatch")
			}
			obsoleteLeases := make([]database.SqlRow, 0)
			for _, activityID := range []string{pendingControlActivityID(assignmentEpoch), migrationActivityID(assignmentEpoch)} {
				if lease := activityLeaseByID(activityLeases, activityID); lease != nil {
					obsoleteLeases = append(obsoleteLeases, *lease)
				}
			}
			if len(obsoleteLeases) > 0 {
				if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockNoWait); err != nil {
					return err
				}
				if _, err := s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait); err != nil {
					return err
				}
			}
			for _, lease := range obsoleteLeases {
				if err := s.removeActivityLease(ctx, transaction, identity, lease, now); err != nil {
					return err
				}
			}
			if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, targetCellID, assignmentEpoch, now); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations SET aborted_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
				return err
			}
			aborted = true
			return nil
		}
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockNoWait); err != nil {
			return err
		}
		cells, err := s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
		if err != nil {
			return err
		}
		sourceCellID := sqlText(row, "source_cell_id")
		admissionRows, err := transaction.Query(ctx,
			`SELECT cell_id, admission_state, updated_at FROM relay_cell_admission
           WHERE cell_id IN (?, ?)`, []any{sourceCellID, targetCellID})
		if err != nil {
			return err
		}
		var sourceCell, targetCell *database.SqlRow
		for index := range cells {
			if sqlText(cells[index], "cell_id") == sourceCellID {
				sourceCell = &cells[index]
			}
			if sqlText(cells[index], "cell_id") == targetCellID {
				targetCell = &cells[index]
			}
		}
		var sourceAdmission, targetAdmission *database.SqlRow
		for index := range admissionRows {
			if sqlText(admissionRows[index], "cell_id") == sourceCellID {
				sourceAdmission = &admissionRows[index]
			}
			if sqlText(admissionRows[index], "cell_id") == targetCellID {
				targetAdmission = &admissionRows[index]
			}
		}
		registered := optionalSQLInt(row, "target_registered_at") != nil
		sourceIsDurablyFenced := false
		if registered {
			durable, err := transaction.Query(ctx,
				`SELECT 1 FROM relay_assignment_migrations migration
               WHERE migration.user_id = ? AND migration.relay_host_id = ?
                 AND migration.assignment_epoch = ?
                 AND `+DurablyFencedMigrationSource,
				[]any{identity.UserID, identity.RelayHostID, assignmentEpoch})
			if err != nil {
				return err
			}
			sourceIsDurablyFenced = len(durable) == 1
		}
		retireOnTarget := registered &&
			activityUnitsForCell(activityLeases, sourceCellID) == 0 &&
			sourceCell != nil && sqlInt(*sourceCell, "enabled") == 0 &&
			sourceAdmission != nil && sqlText(*sourceAdmission, "admission_state") == "existing-only" &&
			(sqlInt(*sourceAdmission, "updated_at") <= abandonedBefore || sourceIsDurablyFenced) &&
			targetCell != nil && sqlInt(*targetCell, "enabled") == 1 &&
			targetAdmission != nil &&
			(sqlText(*targetAdmission, "admission_state") == "migration-only" ||
				sqlText(*targetAdmission, "admission_state") == "general")
		rollbackReason := !registered ||
			(targetCell != nil && sqlInt(*targetCell, "enabled") == 0 &&
				targetAdmission != nil && sqlText(*targetAdmission, "admission_state") == "existing-only" &&
				sqlInt(*targetAdmission, "updated_at") <= abandonedBefore)
		regionalRollbackSourceAvailable := regionalAttempt == nil
		if !regionalRollbackSourceAvailable {
			if sourceCell != nil && sqlInt(*sourceCell, "enabled") == 1 &&
				sourceAdmission != nil && sqlText(*sourceAdmission, "admission_state") == "general" {
				live, err := s.cellIsLive(ctx, transaction, sourceCellID, now)
				if err != nil {
					return err
				}
				regionalRollbackSourceAvailable = live
			}
		}
		rollbackToSource := rollbackReason && regionalRollbackSourceAvailable
		if !retireOnTarget && !rollbackToSource {
			return nil
		}
		for _, activityID := range []string{pendingControlActivityID(assignmentEpoch), migrationActivityID(assignmentEpoch)} {
			if lease := activityLeaseByID(activityLeases, activityID); lease != nil {
				if err := s.removeActivityLease(ctx, transaction, identity, *lease, now); err != nil {
					return err
				}
			}
		}
		if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, targetCellID, assignmentEpoch, now); err != nil {
			return err
		}
		if retireOnTarget {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations SET completed_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
				return err
			}
			aborted = true
			return nil
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET cell_id = ?, assignment_epoch = ?,
             lease_expires_at = ?, last_activity_at = ?
           WHERE user_id = ? AND relay_host_id = ?`,
			[]any{sourceCellID, assignmentEpoch + 1, now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs,
				now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignment_migrations SET aborted_at = ?, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
			return err
		}
		if regionalAttempt != nil {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_region_rehome_attempts SET aborted_at = ?, updated_at = ? WHERE attempt_id = ?`,
				[]any{now, now, sqlText(*regionalAttempt, "attempt_id")}); err != nil {
				return err
			}
		}
		aborted = true
		return nil
	}, nil)
	return aborted, err
}

// PruneReleasedControlReservations reaps released reservation history.
func (s *RelayAssignmentStore) PruneReleasedControlReservations(ctx context.Context) (int64, error) {
	return s.releasedReservationReaper.Reap(ctx, s.database, []any{s.now() - releasedControlReservationRetentionMS})
}

// ReleaseExpiredActivityLeases releases expired leases.
func (s *RelayAssignmentStore) ReleaseExpiredActivityLeases(ctx context.Context) (int64, error) {
	reserveCells, err := s.ReserveModeCells(ctx, s.database)
	if err != nil {
		return 0, err
	}
	if reserveCells == nil {
		return 0, nil
	}
	now := s.now()
	if _, err := s.database.Query(ctx,
		`UPDATE relay_control_connection_reservations
       SET state = 'late-arrival-debt', updated_at = ?
       WHERE state = 'reserved' AND timeout_at <= ?`, []any{now, now}); err != nil {
		return 0, err
	}
	if _, err := s.database.Query(ctx,
		`UPDATE relay_control_connection_reservations
       SET state = 'released', released_at = ?, updated_at = ?
       WHERE state = 'late-arrival-debt'
         AND claim_activity_id IS NULL
         AND timeout_at <= ?`, []any{now, now, now - lateArrivalDebtRetentionMS}); err != nil {
		return 0, err
	}
	cellIDs := make([]string, 0, len(reserveCells))
	for cellID := range reserveCells {
		cellIDs = append(cellIDs, cellID)
	}
	params := []any{now}
	for _, cellID := range cellIDs {
		params = append(params, cellID)
	}
	candidates, err := s.database.Query(ctx,
		`SELECT user_id, relay_host_id, activity_id
       FROM relay_assignment_activity_leases lease
       WHERE expires_at <= ?`+excludeCellsSQL("lease.cell_id", cellIDs)+`
         AND NOT EXISTS (
           SELECT 1 FROM relay_region_rehome_attempts rehome
           WHERE rehome.user_id = lease.user_id
             AND rehome.relay_host_id = lease.relay_host_id
             AND rehome.completed_at IS NULL AND rehome.aborted_at IS NULL
             AND lease.activity_id IN (
               'control-pending:' || CAST(rehome.assignment_epoch AS TEXT),
               'migration:' || CAST(rehome.assignment_epoch AS TEXT)
             )
         )
         AND NOT EXISTS (
           SELECT 1 FROM relay_post_drain_migration_pins pin
           JOIN relay_assignment_migrations migration
             ON migration.user_id = pin.user_id
            AND migration.relay_host_id = pin.relay_host_id
            AND migration.assignment_epoch = pin.assignment_epoch
           WHERE pin.user_id = lease.user_id
             AND pin.relay_host_id = lease.relay_host_id
             AND migration.completed_at IS NULL
             AND migration.aborted_at IS NULL
             AND lease.activity_id IN (
               'control-pending:' || CAST(pin.assignment_epoch AS TEXT),
               'migration:' || CAST(pin.assignment_epoch AS TEXT)
             )
         )`, params)
	if err != nil {
		return 0, err
	}
	var released int64
	for _, candidate := range candidates {
		identity := AssignmentIdentity{UserID: sqlText(candidate, "user_id"), RelayHostID: sqlText(candidate, "relay_host_id")}
		activityID := sqlText(candidate, "activity_id")
		didRelease, err := s.releaseOneExpiredLease(ctx, identity, activityID, now)
		if err != nil {
			if isDatabaseLockUnavailable(err) {
				continue
			}
			return 0, err
		}
		if didRelease {
			released++
		}
	}
	return released, nil
}

func (s *RelayAssignmentStore) releaseOneExpiredLease(ctx context.Context, identity AssignmentIdentity, activityID string, now int64) (bool, error) {
	released := false
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if _, err := s.assignmentRow(ctx, transaction, identity, true); err != nil {
			return err
		}
		activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, true)
		if err != nil {
			return err
		}
		lease := activityLeaseByID(activityLeases, activityID)
		if lease == nil || sqlInt(*lease, "expires_at") > now {
			return nil
		}
		if _, err := s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait); err != nil {
			return err
		}
		if err := s.removeActivityLease(ctx, transaction, identity, *lease, now); err != nil {
			return err
		}
		released = true
		return nil
	}, nil)
	return released, err
}

// ReleaseExpiredActivity zeros counters no lease backs.
func (s *RelayAssignmentStore) ReleaseExpiredActivity(ctx context.Context) (int64, error) {
	reserveCells, err := s.ReserveModeCells(ctx, s.database)
	if err != nil {
		return 0, err
	}
	if reserveCells == nil {
		return 0, nil
	}
	now := s.now()
	cellIDs := make([]string, 0, len(reserveCells))
	for cellID := range reserveCells {
		cellIDs = append(cellIDs, cellID)
	}
	params := []any{now}
	for _, cellID := range cellIDs {
		params = append(params, cellID)
	}
	var released int64
	err = s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignments WHERE lease_expires_at <= ?`+
				excludeCellsSQL("relay_assignments.cell_id", cellIDs)+` AND
           (reserved_controls > 0 OR reserved_splices > 0 OR reserved_invites > 0 OR
            pending_installs > 0 OR pending_confirmations > 0 OR migration_leases > 0)
           AND NOT EXISTS (
             SELECT 1 FROM relay_assignment_activity_leases lease
             WHERE lease.user_id = relay_assignments.user_id
               AND lease.relay_host_id = relay_assignments.relay_host_id
           )
           AND NOT EXISTS (
             SELECT 1 FROM relay_region_rehome_attempts rehome
             WHERE rehome.user_id = relay_assignments.user_id
               AND rehome.relay_host_id = relay_assignments.relay_host_id
               AND rehome.completed_at IS NULL AND rehome.aborted_at IS NULL
           )
           AND NOT EXISTS (
             SELECT 1 FROM relay_post_drain_migration_pins pin
             JOIN relay_assignment_migrations migration
               ON migration.user_id = pin.user_id
              AND migration.relay_host_id = pin.relay_host_id
              AND migration.assignment_epoch = pin.assignment_epoch
             WHERE pin.user_id = relay_assignments.user_id
               AND pin.relay_host_id = relay_assignments.relay_host_id
               AND migration.completed_at IS NULL
               AND migration.aborted_at IS NULL
           )
           ORDER BY user_id, relay_host_id`,
			params, database.RelayLockOptions{FailIfUnavailable: true})
		if err != nil {
			if isDatabaseLockUnavailable(err) {
				return nil
			}
			return err
		}
		if len(rows) > 0 {
			if _, err := s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait); err != nil {
				if isDatabaseLockUnavailable(err) {
					return nil
				}
				return err
			}
		}
		for _, row := range rows {
			if err := s.adjustCellReservation(ctx, transaction, sqlText(row, "cell_id"), -requestUnits(row)); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignments SET reserved_controls = 0, reserved_splices = 0,
             reserved_invites = 0, pending_installs = 0, pending_confirmations = 0,
             migration_leases = 0
             WHERE user_id = ? AND relay_host_id = ?`,
				[]any{sqlText(row, "user_id"), sqlText(row, "relay_host_id")}); err != nil {
				return err
			}
		}
		released = int64(len(rows))
		return nil
	}, nil)
	if err != nil {
		if isDatabaseLockUnavailable(err) {
			return 0, nil
		}
		return 0, err
	}
	return released, nil
}

// ReleaseExpiredRegionPreferences deletes old region preferences.
func (s *RelayAssignmentStore) ReleaseExpiredRegionPreferences(ctx context.Context) (int64, error) {
	rows, err := s.database.Query(ctx,
		`DELETE FROM relay_assignment_region_preferences WHERE observed_at < ?`,
		[]any{s.now() - regionPreferenceRetentionMS})
	if err != nil {
		return 0, err
	}
	return changesOf(rows), nil
}
