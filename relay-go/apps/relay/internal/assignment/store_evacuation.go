package assignment

// Port of evacuation/migration lifecycle methods.

import (
	"context"
	"errors"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// StartEvacuation starts a migration; pass expectedSourceCellID to make a
// stale row a no-op instead of a move.
func (s *RelayAssignmentStore) StartEvacuation(ctx context.Context, identity AssignmentIdentity, targetCellID string, expectedSourceCellID ...string) (*RelayAssignmentMigration, error) {
	now := s.now()
	if _, err := s.ReserveModeCells(ctx, s.database); err != nil {
		return nil, err
	}
	var result *RelayAssignmentMigration
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if assignment == nil {
			return errors.New("assignment_not_found")
		}
		sourceCellID := sqlText(*assignment, "cell_id")
		if len(expectedSourceCellID) > 0 && sourceCellID != expectedSourceCellID[0] {
			return nil
		}
		existingRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
           WHERE user_id = ? AND relay_host_id = ? AND completed_at IS NULL
             AND aborted_at IS NULL AND expires_at > ?
           ORDER BY assignment_epoch DESC LIMIT 1`,
			[]any{identity.UserID, identity.RelayHostID, now}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(existingRows) > 0 {
			existing := existingRows[0]
			if sqlText(existing, "target_cell_id") != targetCellID {
				return errors.New("migration_in_progress")
			}
			value := migrationFromRow(identity, existing)
			result = &value
			return nil
		}
		if sourceCellID == targetCellID {
			return errors.New("target_matches_source")
		}
		if err := s.refuseReserveCell(ctx, sourceCellID, transaction); err != nil {
			return err
		}
		if err := s.refuseReserveCell(ctx, targetCellID, transaction); err != nil {
			return err
		}
		if _, err := s.lockAssignmentActivities(ctx, transaction, identity, false); err != nil {
			return err
		}
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockRequest); err != nil {
			return err
		}
		cells, err := s.lockCellInventory(ctx, transaction, CellInventoryLockRequest)
		if err != nil {
			return err
		}
		var target *database.SqlRow
		for index := range cells {
			if sqlText(cells[index], "cell_id") == targetCellID {
				target = &cells[index]
				break
			}
		}
		if target == nil || sqlInt(*target, "enabled") != 1 {
			return errors.New("target_cell_unavailable")
		}
		live, err := s.cellIsLive(ctx, transaction, targetCellID, now)
		if err != nil {
			return err
		}
		if !live {
			return errors.New("target_cell_unavailable")
		}
		var sourceIncarnation, targetIncarnation *string
		if s.requireLiveCells {
			runtimes, err := transaction.QueryLocked(ctx,
				`SELECT * FROM relay_cell_runtime WHERE cell_id IN (?, ?) ORDER BY cell_id`,
				[]any{sourceCellID, targetCellID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			var sourceRuntime, targetRuntime *database.SqlRow
			for index := range runtimes {
				if sqlText(runtimes[index], "cell_id") == sourceCellID {
					sourceRuntime = &runtimes[index]
				}
				if sqlText(runtimes[index], "cell_id") == targetCellID {
					targetRuntime = &runtimes[index]
				}
			}
			if sourceRuntime == nil || sqlInt(*sourceRuntime, "ready") != 1 ||
				sqlInt(*sourceRuntime, "last_heartbeat_at") <= now-s.heartbeatTTLMs {
				return errors.New("source_cell_unavailable")
			}
			if targetRuntime == nil || sqlInt(*targetRuntime, "ready") != 1 ||
				sqlInt(*targetRuntime, "last_heartbeat_at") <= now-s.heartbeatTTLMs {
				return errors.New("target_cell_unavailable")
			}
			sourceIncarnation = new(sqlText(*sourceRuntime, "cell_incarnation"))
			targetIncarnation = new(sqlText(*targetRuntime, "cell_incarnation"))
		}
		if err := s.assertCellConnectionHeadroom(ctx, transaction, targetCellID); err != nil {
			return err
		}
		sourceUnitsRows, err := transaction.Query(ctx,
			`SELECT COALESCE(SUM(request_units), 0) AS units
           FROM relay_assignment_activity_leases
           WHERE user_id = ? AND relay_host_id = ? AND cell_id = ?`,
			[]any{identity.UserID, identity.RelayHostID, sourceCellID})
		if err != nil {
			return err
		}
		sourceRequestUnits := int64(0)
		if len(sourceUnitsRows) > 0 {
			sourceRequestUnits = sqlInt(sourceUnitsRows[0], "units")
		}
		targetReservedUnits := sourceRequestUnits + 1
		if err := s.adjustCellReservation(ctx, transaction, targetCellID, targetReservedUnits); err != nil {
			return err
		}
		previousEpoch := sqlInt(*assignment, "assignment_epoch")
		assignmentEpoch := previousEpoch + 1
		expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET cell_id = ?, assignment_epoch = ?,
           reserved_controls = reserved_controls + 1,
           migration_leases = migration_leases + 1,
           lease_expires_at = ?, last_activity_at = ?
         WHERE user_id = ? AND relay_host_id = ?`,
			[]any{targetCellID, assignmentEpoch, expiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_assignment_activity_leases
         (user_id, relay_host_id, activity_id, activity_kind, cell_id,
          request_units, expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, pendingControlActivityID(assignmentEpoch),
				"control", targetCellID, 1, expiresAt, now,
				identity.UserID, identity.RelayHostID, migrationActivityID(assignmentEpoch),
				"migration", targetCellID, sourceRequestUnits, expiresAt, now}); err != nil {
			return err
		}
		if err := s.insertControlConnectionReservation(ctx, transaction, identity, targetCellID, assignmentEpoch, expiresAt, now); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_assignment_migrations
         (user_id, relay_host_id, source_cell_id, target_cell_id,
          previous_epoch, assignment_epoch, source_request_units,
          target_reserved_units, expires_at, target_registered_at,
          completed_at, aborted_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, sourceCellID, targetCellID,
				previousEpoch, assignmentEpoch, sourceRequestUnits, targetReservedUnits,
				expiresAt, now, now}); err != nil {
			return err
		}
		if sourceIncarnation != nil && targetIncarnation != nil {
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_assignment_migration_incarnations
           (user_id, relay_host_id, assignment_epoch, source_cell_incarnation,
            target_cell_incarnation)
           VALUES (?, ?, ?, ?, ?)`,
				[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, *sourceIncarnation, *targetIncarnation}); err != nil {
				return err
			}
		}
		result = &RelayAssignmentMigration{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			SourceCellID: sourceCellID, TargetCellID: targetCellID,
			PreviousEpoch: previousEpoch, AssignmentEpoch: assignmentEpoch, ExpiresAt: expiresAt,
		}
		return nil
	}, nil)
	return result, err
}

// MarkMigrationTargetRegistered marks the target registered.
func (s *RelayAssignmentStore) MarkMigrationTargetRegistered(ctx context.Context, identity AssignmentIdentity, cellID string, assignmentEpoch int64) (bool, error) {
	now := s.now()
	registered := false
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
           AND target_cell_id = ? AND completed_at IS NULL AND aborted_at IS NULL`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch, cellID}, database.RelayLockOptions{})
		if err != nil || len(rows) == 0 {
			return err
		}
		registered = true
		_, err = transaction.Query(ctx,
			`UPDATE relay_assignment_migrations
         SET target_registered_at = COALESCE(target_registered_at, ?), updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch})
		return err
	}, nil)
	return registered, err
}

// CompleteEvacuationFromDeadSource completes a migration from a fenced source.
func (s *RelayAssignmentStore) CompleteEvacuationFromDeadSource(ctx context.Context, identity AssignmentIdentity, assignmentEpoch int64, sourceCellID, targetCellID string) (DeadSourceCompletionResult, error) {
	result, err := withAssignmentLockRetry(ctx, func(inventoryFirst bool) (DeadSourceCompletionResult, error) {
		return s.completeEvacuationFromDeadSourceOnce(ctx, identity, assignmentEpoch, sourceCellID, targetCellID, inventoryFirst)
	})
	if err != nil && isDatabaseLockUnavailable(err) {
		return DeadSourceCompletionResult{}, errors.New("migration_cell_inventory_busy")
	}
	return result, err
}

func (s *RelayAssignmentStore) completeEvacuationFromDeadSourceOnce(ctx context.Context, identity AssignmentIdentity, assignmentEpoch int64, sourceCellID, targetCellID string, inventoryFirst bool) (DeadSourceCompletionResult, error) {
	now := s.now()
	live, err := s.cellIsLive(ctx, s.database, sourceCellID, now)
	if err != nil {
		return DeadSourceCompletionResult{}, err
	}
	if live {
		if err := s.refuseReserveCell(ctx, sourceCellID, s.database); err != nil {
			return DeadSourceCompletionResult{}, err
		}
	}
	var result DeadSourceCompletionResult
	err = s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockRequest); err != nil {
			return err
		}
		var lockedCells []database.SqlRow
		if inventoryFirst {
			lockedCells, err = s.lockCellInventory(ctx, transaction, CellInventoryLockRequest)
			if err != nil {
				if isDatabaseLockTimeout(err) {
					return errors.New("database_lock_unavailable")
				}
				return err
			}
		}
		assignment, err := s.assignmentRow(ctx, transaction, identity, inventoryFirst)
		if err != nil {
			return err
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return errors.New("migration_not_found")
		}
		row := rows[0]
		if err := assertMigrationPair(row, sourceCellID, targetCellID); err != nil {
			return err
		}
		if optionalSQLInt(row, "completed_at") != nil {
			result = deadSourceCompletionResult(row, false)
			return nil
		}
		if optionalSQLInt(row, "aborted_at") != nil {
			return errors.New("migration_already_aborted")
		}
		if optionalSQLInt(row, "target_registered_at") == nil {
			return errors.New("migration_target_not_registered")
		}
		if err := assertCurrentMigrationAssignment(assignment, row); err != nil {
			return err
		}
		activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if err := assertAssignmentActivityAccounting(*assignment, activityLeases, row); err != nil {
			return err
		}
		for _, lease := range activityLeases {
			cellID := sqlText(lease, "cell_id")
			if cellID != sourceCellID && cellID != targetCellID {
				return errors.New("migration_activity_topology_mismatch")
			}
		}
		if activityUnitsForCell(activityLeases, sourceCellID) > 0 {
			return errors.New("migration_source_still_active")
		}
		if lockedCells == nil {
			lockedCells, err = s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
			if err != nil {
				return err
			}
		}
		var source, target *database.SqlRow
		for index := range lockedCells {
			if sqlText(lockedCells[index], "cell_id") == sourceCellID {
				source = &lockedCells[index]
			}
			if sqlText(lockedCells[index], "cell_id") == targetCellID {
				target = &lockedCells[index]
			}
		}
		if source == nil || sqlInt(*source, "enabled") != 0 {
			return errors.New("migration_source_admission_changed")
		}
		if target == nil || sqlInt(*target, "enabled") != 1 {
			return errors.New("migration_target_admission_changed")
		}
		if err := assertCellReservationAccounting(ctx, transaction, lockedCells, []string{sourceCellID, targetCellID}); err != nil {
			return err
		}
		runtimes, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_runtime WHERE cell_id IN (?, ?) ORDER BY cell_id`,
			[]any{sourceCellID, targetCellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var sourceRuntime, targetRuntime *database.SqlRow
		for index := range runtimes {
			if sqlText(runtimes[index], "cell_id") == sourceCellID {
				sourceRuntime = &runtimes[index]
			}
			if sqlText(runtimes[index], "cell_id") == targetCellID {
				targetRuntime = &runtimes[index]
			}
		}
		freshAfter := now - s.heartbeatTTLMs
		if err := s.requireCellFence(ctx, transaction, sourceCellID, sourceRuntime, now); err != nil {
			return err
		}
		if sourceRuntime == nil || sqlInt(*sourceRuntime, "last_heartbeat_at") > freshAfter {
			return errors.New("migration_source_runtime_not_dead")
		}
		if targetRuntime == nil || sqlInt(*targetRuntime, "ready") != 1 ||
			sqlInt(*targetRuntime, "last_heartbeat_at") <= freshAfter {
			return errors.New("migration_target_runtime_not_ready")
		}
		targetIsActive := false
		for _, lease := range activityLeases {
			if sqlText(lease, "cell_id") == targetCellID &&
				sqlText(lease, "activity_kind") == "control" &&
				!strings.HasPrefix(sqlText(lease, "activity_id"), "control-pending:") &&
				sqlInt(lease, "expires_at") > now &&
				sqlInt(lease, "updated_at") >= sqlInt(*targetRuntime, "started_at") {
				targetIsActive = true
				break
			}
		}
		if !targetIsActive {
			for _, lease := range activityLeases {
				if sqlText(lease, "cell_id") == targetCellID && sqlText(lease, "activity_kind") == "control" {
					if err := s.removeActivityLease(ctx, transaction, identity, lease, now); err != nil {
						return err
					}
				}
			}
			if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, targetCellID, assignmentEpoch, now); err != nil {
				return err
			}
		}
		if migrationLease := activityLeaseByID(activityLeases, migrationActivityID(assignmentEpoch)); migrationLease != nil {
			if err := s.removeActivityLease(ctx, transaction, identity, *migrationLease, now); err != nil {
				return err
			}
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignment_migrations SET completed_at = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
			return err
		}
		result = deadSourceCompletionResult(row, true)
		return nil
	}, nil)
	return result, err
}

// SupersedeRegisteredEvacuation moves a registered migration to a replacement.
func (s *RelayAssignmentStore) SupersedeRegisteredEvacuation(ctx context.Context, identity AssignmentIdentity, input RegisteredEvacuationSupersessionInput, preservedActivityCellIDs ...string) (*RelayAssignmentMigration, error) {
	if input.AssignmentEpoch >= maxSafeInteger {
		return nil, errors.New("assignment_epoch_exhausted")
	}
	return withAssignmentLockRetry(ctx, func(inventoryFirst bool) (*RelayAssignmentMigration, error) {
		return s.supersedeRegisteredEvacuationOnce(ctx, identity, input, inventoryFirst, preservedActivityCellIDs)
	})
}

func (s *RelayAssignmentStore) supersedeRegisteredEvacuationOnce(ctx context.Context, identity AssignmentIdentity, input RegisteredEvacuationSupersessionInput, inventoryFirst bool, preserved []string) (*RelayAssignmentMigration, error) {
	now := s.now()
	var result *RelayAssignmentMigration
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockRequest); err != nil {
			return err
		}
		var lockedCells []database.SqlRow
		var err error
		if inventoryFirst {
			lockedCells, err = s.lockCellInventory(ctx, transaction, CellInventoryLockRequest)
			if err != nil {
				return err
			}
		}
		assignment, err := s.assignmentRow(ctx, transaction, identity, inventoryFirst)
		if err != nil {
			return err
		}
		existingRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(existingRows) == 0 {
			return errors.New("migration_not_found")
		}
		existing := existingRows[0]
		if err := assertMigrationPair(existing, input.SourceCellID, input.CurrentTargetCellID); err != nil {
			return err
		}
		if optionalSQLInt(existing, "completed_at") != nil {
			return errors.New("migration_already_completed")
		}
		if optionalSQLInt(existing, "aborted_at") != nil {
			successorRows, err := transaction.QueryLocked(ctx,
				`SELECT * FROM relay_assignment_migrations
             WHERE user_id = ? AND relay_host_id = ? AND previous_epoch = ?
               AND source_cell_id = ? AND target_cell_id = ?
             ORDER BY assignment_epoch DESC LIMIT 1`,
				[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch,
					input.SourceCellID, input.ReplacementTargetCellID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(successorRows) == 0 {
				return errors.New("migration_already_superseded")
			}
			value := migrationFromRow(identity, successorRows[0])
			result = &value
			return nil
		}
		if optionalSQLInt(existing, "target_registered_at") == nil {
			return errors.New("migration_target_not_registered")
		}
		existingIncarnationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migration_incarnations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var existingIncarnation *database.SqlRow
		if len(existingIncarnationRows) > 0 {
			existingIncarnation = &existingIncarnationRows[0]
		}
		existingPinRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_post_drain_migration_pins
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var existingPin *database.SqlRow
		if len(existingPinRows) > 0 {
			existingPin = &existingPinRows[0]
		}
		if existingPin != nil && existingIncarnation == nil {
			return errors.New("drain_migration_source_incarnation_mismatch")
		}
		if err := assertCurrentMigrationAssignment(assignment, existing); err != nil {
			return err
		}
		if input.CurrentTargetCellID == input.ReplacementTargetCellID {
			return errors.New("target_matches_source")
		}
		activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if err := assertAssignmentActivityAccounting(*assignment, activityLeases, existing); err != nil {
			return err
		}
		additional := make(map[string]bool)
		for _, lease := range activityLeases {
			cellID := sqlText(lease, "cell_id")
			if cellID != input.SourceCellID && cellID != input.CurrentTargetCellID {
				additional[cellID] = true
			}
		}
		for _, cellID := range preserved {
			if cellID == input.ReplacementTargetCellID {
				return errors.New("migration_activity_topology_mismatch")
			}
		}
		if !matchesExactCellSet(additional, preserved) {
			return errors.New("migration_activity_topology_mismatch")
		}
		if lockedCells == nil {
			lockedCells, err = s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
			if err != nil {
				return err
			}
		}
		var source, currentTarget, replacement *database.SqlRow
		for index := range lockedCells {
			switch sqlText(lockedCells[index], "cell_id") {
			case input.SourceCellID:
				source = &lockedCells[index]
			case input.CurrentTargetCellID:
				currentTarget = &lockedCells[index]
			case input.ReplacementTargetCellID:
				replacement = &lockedCells[index]
			}
		}
		if source == nil || sqlInt(*source, "enabled") != 0 {
			return errors.New("migration_source_admission_changed")
		}
		if currentTarget == nil || sqlInt(*currentTarget, "enabled") != 0 {
			return errors.New("migration_target_still_enabled")
		}
		if replacement == nil || sqlInt(*replacement, "enabled") != 1 {
			return errors.New("replacement_target_unavailable")
		}
		accountingCells := []string{input.SourceCellID, input.CurrentTargetCellID, input.ReplacementTargetCellID}
		accountingCells = append(accountingCells, preserved...)
		if err := assertCellReservationAccounting(ctx, transaction, lockedCells, accountingCells); err != nil {
			return err
		}
		runtimeCellIDs := append([]string{input.CurrentTargetCellID, input.ReplacementTargetCellID}, preserved...)
		placeholders := make([]string, len(runtimeCellIDs))
		runtimeParams := make([]any, len(runtimeCellIDs))
		for index, cellID := range runtimeCellIDs {
			placeholders[index] = "?"
			runtimeParams[index] = cellID
		}
		runtimes, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_runtime
         WHERE cell_id IN (`+strings.Join(placeholders, ", ")+`)
         ORDER BY cell_id`, runtimeParams, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var currentRuntime, replacementRuntime *database.SqlRow
		for index := range runtimes {
			switch sqlText(runtimes[index], "cell_id") {
			case input.CurrentTargetCellID:
				currentRuntime = &runtimes[index]
			case input.ReplacementTargetCellID:
				replacementRuntime = &runtimes[index]
			}
		}
		freshAfter := now - s.heartbeatTTLMs
		if err := s.requireCellFence(ctx, transaction, input.CurrentTargetCellID, currentRuntime, now); err != nil {
			return err
		}
		if currentRuntime != nil && sqlInt(*currentRuntime, "ready") == 1 &&
			sqlInt(*currentRuntime, "last_heartbeat_at") > freshAfter {
			return errors.New("migration_target_still_available")
		}
		if replacementRuntime == nil || sqlInt(*replacementRuntime, "ready") != 1 ||
			sqlInt(*replacementRuntime, "last_heartbeat_at") <= freshAfter {
			return errors.New("replacement_target_unavailable")
		}
		for _, cellID := range preserved {
			var runtime *database.SqlRow
			for index := range runtimes {
				if sqlText(runtimes[index], "cell_id") == cellID {
					runtime = &runtimes[index]
					break
				}
			}
			if runtime == nil || sqlInt(*runtime, "ready") != 1 ||
				sqlInt(*runtime, "last_heartbeat_at") <= freshAfter {
				return errors.New("migration_preserved_activity_cell_unavailable")
			}
		}
		if err := s.assertCellConnectionHeadroom(ctx, transaction, input.ReplacementTargetCellID); err != nil {
			return err
		}
		for _, lease := range activityLeases {
			if sqlText(lease, "cell_id") != input.CurrentTargetCellID {
				continue
			}
			if err := s.removeActivityLease(ctx, transaction, identity, lease, now); err != nil {
				return err
			}
		}
		sourceRequestUnits := activityUnitsForCell(activityLeases, input.SourceCellID)
		targetReservedUnits := sourceRequestUnits + 1
		if err := s.adjustCellReservation(ctx, transaction, input.ReplacementTargetCellID, targetReservedUnits); err != nil {
			return err
		}
		assignmentEpoch := input.AssignmentEpoch + 1
		expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET cell_id = ?, assignment_epoch = ?,
           reserved_controls = reserved_controls + 1,
           migration_leases = migration_leases + 1,
           lease_expires_at = ?, last_activity_at = ?
         WHERE user_id = ? AND relay_host_id = ?`,
			[]any{input.ReplacementTargetCellID, assignmentEpoch, expiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_assignment_activity_leases
         (user_id, relay_host_id, activity_id, activity_kind, cell_id,
          request_units, expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?), (?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, pendingControlActivityID(assignmentEpoch),
				"control", input.ReplacementTargetCellID, 1, expiresAt, now,
				identity.UserID, identity.RelayHostID, migrationActivityID(assignmentEpoch),
				"migration", input.ReplacementTargetCellID, sourceRequestUnits, expiresAt, now}); err != nil {
			return err
		}
		if err := s.insertControlConnectionReservation(ctx, transaction, identity, input.ReplacementTargetCellID, assignmentEpoch, expiresAt, now); err != nil {
			return err
		}
		if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, input.CurrentTargetCellID, input.AssignmentEpoch, now); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignment_migrations SET aborted_at = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, input.AssignmentEpoch}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_assignment_migrations
         (user_id, relay_host_id, source_cell_id, target_cell_id,
          previous_epoch, assignment_epoch, source_request_units,
          target_reserved_units, expires_at, target_registered_at,
          completed_at, aborted_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, input.SourceCellID,
				input.ReplacementTargetCellID, input.AssignmentEpoch, assignmentEpoch,
				sourceRequestUnits, targetReservedUnits, expiresAt, now, now}); err != nil {
			return err
		}
		if existingIncarnation != nil {
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_assignment_migration_incarnations
           (user_id, relay_host_id, assignment_epoch, source_cell_incarnation,
            target_cell_incarnation)
           VALUES (?, ?, ?, ?, ?)`,
				[]any{identity.UserID, identity.RelayHostID, assignmentEpoch,
					sqlText(*existingIncarnation, "source_cell_incarnation"),
					sqlText(*replacementRuntime, "cell_incarnation")}); err != nil {
				return err
			}
		}
		if existingPin != nil {
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_post_drain_migration_pins
           (user_id, relay_host_id, assignment_epoch, drain_attempt_id,
            source_cell_id, source_cell_incarnation, target_cell_id,
            target_cell_incarnation, source_request_units, target_reserved_units,
            pinned_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				[]any{identity.UserID, identity.RelayHostID, assignmentEpoch,
					sqlText(*existingPin, "drain_attempt_id"), input.SourceCellID,
					sqlText(*existingPin, "source_cell_incarnation"), input.ReplacementTargetCellID,
					sqlText(*replacementRuntime, "cell_incarnation"), sourceRequestUnits,
					targetReservedUnits, now}); err != nil {
				return err
			}
		}
		result = &RelayAssignmentMigration{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			SourceCellID: input.SourceCellID, TargetCellID: input.ReplacementTargetCellID,
			PreviousEpoch: input.AssignmentEpoch, AssignmentEpoch: assignmentEpoch, ExpiresAt: expiresAt,
		}
		return nil
	}, nil)
	return result, err
}

// SupersedeRegisteredCellEvacuations supersedes a page of registered migrations.
func (s *RelayAssignmentStore) SupersedeRegisteredCellEvacuations(ctx context.Context, sourceCellID, currentTargetCellID, replacementTargetCellID string, limit int64) (int64, error) {
	if limit < 1 || limit > 100 {
		return 0, errors.New("invalid_evacuation_limit")
	}
	rows, err := s.database.Query(ctx,
		`SELECT user_id, relay_host_id, assignment_epoch
       FROM relay_assignment_migrations
       WHERE source_cell_id = ? AND target_cell_id = ?
         AND target_registered_at IS NOT NULL
         AND completed_at IS NULL AND aborted_at IS NULL
         AND NOT EXISTS (
           SELECT 1 FROM relay_assignment_migrations earlier
           WHERE earlier.user_id = relay_assignment_migrations.user_id
             AND earlier.relay_host_id = relay_assignment_migrations.relay_host_id
             AND earlier.source_cell_id = relay_assignment_migrations.source_cell_id
             AND earlier.target_cell_id = relay_assignment_migrations.target_cell_id
             AND earlier.target_registered_at IS NOT NULL
             AND earlier.completed_at IS NULL AND earlier.aborted_at IS NULL
             AND earlier.assignment_epoch < relay_assignment_migrations.assignment_epoch
         )
       ORDER BY user_id, relay_host_id, assignment_epoch
       LIMIT ?`, []any{sourceCellID, currentTargetCellID, limit})
	if err != nil {
		return 0, err
	}
	var superseded int64
	reconciledAccounting := false
	for _, row := range rows {
		identity := AssignmentIdentity{UserID: sqlText(row, "user_id"), RelayHostID: sqlText(row, "relay_host_id")}
		input := RegisteredEvacuationSupersessionInput{
			AssignmentEpoch: sqlInt(row, "assignment_epoch"), SourceCellID: sourceCellID,
			CurrentTargetCellID: currentTargetCellID, ReplacementTargetCellID: replacementTargetCellID,
		}
		prepared, err := s.prepareRegisteredCellSupersession(ctx, identity, input)
		if err != nil {
			return 0, err
		}
		if prepared.retired {
			input.AssignmentEpoch = sqlInt(row, "assignment_epoch")
			if _, err := s.SupersedeRegisteredEvacuation(ctx, identity, input); err != nil {
				return 0, err
			}
			superseded++
			continue
		}
		input.AssignmentEpoch = prepared.assignmentEpoch
		_, err = s.SupersedeRegisteredEvacuation(ctx, identity, input)
		if err != nil {
			if err.Error() == "migration_activity_topology_mismatch" {
				preserved, extraErr := s.additionalActivityCellIDs(ctx, identity, sourceCellID, currentTargetCellID)
				if extraErr != nil {
					return 0, extraErr
				}
				if len(preserved) == 0 || containsString(preserved, replacementTargetCellID) {
					return 0, err
				}
				for _, pair := range [][2]string{{sourceCellID, currentTargetCellID}, {sourceCellID, replacementTargetCellID}} {
					if err := s.reconcileReservationAccounting(ctx, pair[0], pair[1]); err != nil {
						return 0, err
					}
				}
				for _, cellID := range preserved {
					if err := s.reconcileReservationAccounting(ctx, sourceCellID, cellID); err != nil {
						return 0, err
					}
				}
				if _, err := s.SupersedeRegisteredEvacuation(ctx, identity, input, preserved...); err != nil {
					return 0, err
				}
				superseded++
				continue
			}
			if reconciledAccounting || err.Error() != "migration_cell_reservation_accounting_mismatch" {
				return 0, err
			}
			if err := s.reconcileReservationAccounting(ctx, sourceCellID, currentTargetCellID); err != nil {
				return 0, err
			}
			if err := s.reconcileReservationAccounting(ctx, sourceCellID, replacementTargetCellID); err != nil {
				return 0, err
			}
			reconciledAccounting = true
			if _, err := s.SupersedeRegisteredEvacuation(ctx, identity, input); err != nil {
				return 0, err
			}
		}
		superseded++
	}
	return superseded, nil
}

type preparedSupersession struct {
	assignmentEpoch int64
	retired         bool
}

func (s *RelayAssignmentStore) prepareRegisteredCellSupersession(ctx context.Context, identity AssignmentIdentity, input RegisteredEvacuationSupersessionInput) (preparedSupersession, error) {
	now := s.now()
	var result preparedSupersession
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		staleRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if assignment == nil || len(staleRows) == 0 {
			return errors.New("migration_assignment_mismatch")
		}
		stale := staleRows[0]
		if err := assertMigrationPair(stale, input.SourceCellID, input.CurrentTargetCellID); err != nil {
			return err
		}
		if optionalSQLInt(stale, "completed_at") != nil || optionalSQLInt(stale, "aborted_at") != nil {
			result = preparedSupersession{assignmentEpoch: sqlInt(*assignment, "assignment_epoch"), retired: true}
			return nil
		}
		if optionalSQLInt(stale, "target_registered_at") == nil {
			return errors.New("migration_not_registered_for_supersession")
		}
		assignmentEpoch := sqlInt(*assignment, "assignment_epoch")
		if assignmentEpoch < input.AssignmentEpoch {
			return errors.New("migration_assignment_mismatch")
		}
		assignmentCellID := sqlText(*assignment, "cell_id")
		if assignmentCellID != input.CurrentTargetCellID && assignmentCellID != input.ReplacementTargetCellID {
			return errors.New("migration_assignment_mismatch")
		}
		leases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		staleIncarnationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migration_incarnations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var staleIncarnation *database.SqlRow
		if len(staleIncarnationRows) > 0 {
			staleIncarnation = &staleIncarnationRows[0]
		}
		stalePinRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_post_drain_migration_pins
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.AssignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var stalePin *database.SqlRow
		if len(stalePinRows) > 0 {
			stalePin = &stalePinRows[0]
		}
		if err := assertMigrationRecoveryMetadata(stale, staleIncarnation, stalePin); err != nil {
			return err
		}
		failedRuntimeRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_runtime WHERE cell_id = ?`,
			[]any{input.CurrentTargetCellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var failedRuntime *database.SqlRow
		if len(failedRuntimeRows) > 0 {
			failedRuntime = &failedRuntimeRows[0]
		}
		if err := s.requireCellFence(ctx, transaction, input.CurrentTargetCellID, failedRuntime, now); err != nil {
			return err
		}
		if assignmentEpoch > input.AssignmentEpoch && assignmentCellID == input.ReplacementTargetCellID {
			obsoleteIDs := map[string]bool{
				pendingControlActivityID(input.AssignmentEpoch): true,
				migrationActivityID(input.AssignmentEpoch):      true,
			}
			obsoleteLeases := make([]database.SqlRow, 0)
			for _, lease := range leases {
				if obsoleteIDs[sqlText(lease, "activity_id")] {
					obsoleteLeases = append(obsoleteLeases, lease)
				}
			}
			migrationLeaseCount := int64(0)
			for _, lease := range leases {
				if kind, err := activityKindOf(lease); err == nil && kind == ActivityMigration {
					migrationLeaseCount++
				}
			}
			if err := assertAssignmentActivityCounts(*assignment, leases, migrationLeaseCount); err != nil {
				return err
			}
			for _, lease := range obsoleteLeases {
				kind, err := activityKindOf(lease)
				if err != nil {
					return err
				}
				expectedUnits := activityRequestUnits[ActivityControl]
				if kind == ActivityMigration {
					expectedUnits = sqlInt(stale, "source_request_units")
				}
				if sqlText(lease, "cell_id") != input.CurrentTargetCellID ||
					(kind != ActivityControl && kind != ActivityMigration) ||
					sqlInt(lease, "request_units") != expectedUnits {
					return errors.New("migration_activity_topology_mismatch")
				}
			}
			if len(obsoleteLeases) > 0 {
				if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockRequest); err != nil {
					return err
				}
				if _, err := s.lockCellInventory(ctx, transaction, CellInventoryLockRequest); err != nil {
					return err
				}
			}
			for _, lease := range obsoleteLeases {
				if err := s.removeActivityLease(ctx, transaction, identity, lease, now); err != nil {
					return err
				}
			}
			if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, input.CurrentTargetCellID, input.AssignmentEpoch, now); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations SET aborted_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{now, now, identity.UserID, identity.RelayHostID, input.AssignmentEpoch}); err != nil {
				return err
			}
			result = preparedSupersession{assignmentEpoch: assignmentEpoch, retired: true}
			return nil
		}
		migrationRow := stale
		if assignmentEpoch > input.AssignmentEpoch {
			currentRows, err := transaction.QueryLocked(ctx,
				`SELECT * FROM relay_assignment_migrations
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(currentRows) > 0 {
				current := currentRows[0]
				if err := assertMigrationPair(current, input.SourceCellID, input.CurrentTargetCellID); err != nil {
					return err
				}
				if optionalSQLInt(current, "completed_at") != nil || optionalSQLInt(current, "aborted_at") != nil ||
					optionalSQLInt(current, "target_registered_at") == nil {
					return errors.New("migration_activity_topology_mismatch")
				}
				if err := assertCurrentMigrationAssignment(assignment, current); err != nil {
					return err
				}
				currentIncarnationRows, err := transaction.QueryLocked(ctx,
					`SELECT * FROM relay_assignment_migration_incarnations
               WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
					[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
				if err != nil {
					return err
				}
				var currentIncarnation *database.SqlRow
				if len(currentIncarnationRows) > 0 {
					currentIncarnation = &currentIncarnationRows[0]
				}
				currentPinRows, err := transaction.QueryLocked(ctx,
					`SELECT * FROM relay_post_drain_migration_pins
               WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
					[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
				if err != nil {
					return err
				}
				var currentPin *database.SqlRow
				if len(currentPinRows) > 0 {
					currentPin = &currentPinRows[0]
				}
				if err := assertMigrationRecoveryMetadata(current, currentIncarnation, currentPin); err != nil {
					return err
				}
				migrationRow = current
			} else {
				if len(leases) != 0 {
					return errors.New("migration_activity_topology_mismatch")
				}
				if err := assertAssignmentActivityCounts(*assignment, leases, 0); err != nil {
					return err
				}
				incarnations, err := transaction.QueryLocked(ctx,
					`SELECT assignment_epoch FROM relay_assignment_migration_incarnations
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
					[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
				if err != nil {
					return err
				}
				pins, err := transaction.QueryLocked(ctx,
					`SELECT assignment_epoch FROM relay_post_drain_migration_pins
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
					[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
				if err != nil {
					return err
				}
				if len(incarnations) > 0 || len(pins) > 0 {
					return errors.New("migration_activity_topology_mismatch")
				}
				if _, err := transaction.Query(ctx,
					`INSERT INTO relay_assignment_migrations
             (user_id, relay_host_id, source_cell_id, target_cell_id,
              previous_epoch, assignment_epoch, source_request_units,
              target_reserved_units, expires_at, target_registered_at,
              completed_at, aborted_at, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, ?, NULL, NULL, ?, ?)`,
					[]any{identity.UserID, identity.RelayHostID, input.SourceCellID,
						input.CurrentTargetCellID, input.AssignmentEpoch, assignmentEpoch,
						now - 1, now, now, now}); err != nil {
					return err
				}
				migrationRow = cloneRow(stale)
				migrationRow["assignment_epoch"] = assignmentEpoch
				migrationRow["previous_epoch"] = input.AssignmentEpoch
				migrationRow["source_request_units"] = int64(0)
				migrationRow["target_reserved_units"] = int64(1)
				migrationRow["expires_at"] = now - 1
				migrationRow["target_registered_at"] = now
				migrationRow["completed_at"] = nil
				migrationRow["aborted_at"] = nil
				if staleIncarnation != nil {
					if _, err := transaction.Query(ctx,
						`INSERT INTO relay_assignment_migration_incarnations
               (user_id, relay_host_id, assignment_epoch,
                source_cell_incarnation, target_cell_incarnation)
               VALUES (?, ?, ?, ?, ?)`,
						[]any{identity.UserID, identity.RelayHostID, assignmentEpoch,
							sqlText(*staleIncarnation, "source_cell_incarnation"),
							sqlText(*staleIncarnation, "target_cell_incarnation")}); err != nil {
						return err
					}
				}
				if stalePin != nil {
					if _, err := transaction.Query(ctx,
						`INSERT INTO relay_post_drain_migration_pins
               (user_id, relay_host_id, assignment_epoch, drain_attempt_id,
                source_cell_id, source_cell_incarnation, target_cell_id,
                target_cell_incarnation, source_request_units,
                target_reserved_units, pinned_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)`,
						[]any{identity.UserID, identity.RelayHostID, assignmentEpoch,
							sqlText(*stalePin, "drain_attempt_id"), input.SourceCellID,
							sqlText(*stalePin, "source_cell_incarnation"), input.CurrentTargetCellID,
							sqlText(*stalePin, "target_cell_incarnation"), now}); err != nil {
						return err
					}
				}
			}
			if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, input.CurrentTargetCellID, input.AssignmentEpoch, now); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations SET aborted_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{now, now, identity.UserID, identity.RelayHostID, input.AssignmentEpoch}); err != nil {
				return err
			}
		}
		migrationLeases := make([]database.SqlRow, 0)
		for _, lease := range leases {
			if kind, err := activityKindOf(lease); err == nil && kind == ActivityMigration {
				migrationLeases = append(migrationLeases, lease)
			}
		}
		if len(migrationLeases) > 0 {
			if err := assertAssignmentActivityAccounting(*assignment, leases, migrationRow); err != nil {
				return err
			}
			result = preparedSupersession{assignmentEpoch: assignmentEpoch, retired: false}
			return nil
		}
		if err := assertAssignmentActivityCounts(*assignment, leases, 0); err != nil {
			return err
		}
		sourceRequestUnits := sqlInt(migrationRow, "source_request_units")
		if sqlInt(migrationRow, "expires_at") > now || sourceRequestUnits < 0 ||
			sqlInt(migrationRow, "target_reserved_units") != sourceRequestUnits+1 {
			return errors.New("migration_activity_lease_shape_mismatch")
		}
		if _, err := s.lockCellInventory(ctx, transaction, CellInventoryLockRequest); err != nil {
			return err
		}
		if err := s.adjustCellReservation(ctx, transaction, input.CurrentTargetCellID, sourceRequestUnits); err != nil {
			return err
		}
		expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_assignment_activity_leases
         (user_id, relay_host_id, activity_id, activity_kind, cell_id,
          request_units, expires_at, updated_at)
         VALUES (?, ?, ?, 'migration', ?, ?, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, migrationActivityID(assignmentEpoch),
				input.CurrentTargetCellID, sourceRequestUnits, expiresAt, now}); err != nil {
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
		result = preparedSupersession{assignmentEpoch: assignmentEpoch, retired: false}
		return nil
	}, nil)
	return result, err
}

// CompleteEvacuation completes a migration.
func (s *RelayAssignmentStore) CompleteEvacuation(ctx context.Context, identity AssignmentIdentity, assignmentEpoch int64) error {
	now := s.now()
	if _, err := s.ReserveModeCells(ctx, s.database); err != nil {
		return err
	}
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		rows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?
             AND completed_at IS NULL AND aborted_at IS NULL`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return errors.New("migration_not_found")
		}
		row := rows[0]
		if optionalSQLInt(row, "target_registered_at") == nil {
			return errors.New("migration_target_not_registered")
		}
		sourceCellID := sqlText(row, "source_cell_id")
		targetCellID := sqlText(row, "target_cell_id")
		if assignment == nil || sqlText(*assignment, "cell_id") != targetCellID ||
			sqlInt(*assignment, "assignment_epoch") != assignmentEpoch {
			return errors.New("migration_assignment_mismatch")
		}
		leases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if activityUnitsForCell(leases, sourceCellID) > 0 {
			return errors.New("migration_source_still_active")
		}
		if err := s.refuseReserveCell(ctx, sourceCellID, transaction); err != nil {
			return err
		}
		cellsLocked := false
		targetStartedAt := int64(0)
		if s.requireLiveCells {
			var cells []database.SqlRow
			cells, err = s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
			if err != nil {
				if isDatabaseLockUnavailable(err) {
					return errors.New("migration_cell_inventory_busy")
				}
				return err
			}
			cellsLocked = true
			var source, target *database.SqlRow
			for index := range cells {
				if sqlText(cells[index], "cell_id") == sourceCellID {
					source = &cells[index]
				}
				if sqlText(cells[index], "cell_id") == targetCellID {
					target = &cells[index]
				}
			}
			if source == nil || sqlInt(*source, "enabled") != 0 {
				return errors.New("migration_source_admission_changed")
			}
			if target == nil || sqlInt(*target, "enabled") != 1 {
				return errors.New("migration_target_admission_changed")
			}
			runtimes, err := transaction.QueryLocked(ctx,
				`SELECT * FROM relay_cell_runtime WHERE cell_id IN (?, ?) ORDER BY cell_id`,
				[]any{sourceCellID, targetCellID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			var sourceRuntime, targetRuntime *database.SqlRow
			for index := range runtimes {
				if sqlText(runtimes[index], "cell_id") == sourceCellID {
					sourceRuntime = &runtimes[index]
				}
				if sqlText(runtimes[index], "cell_id") == targetCellID {
					targetRuntime = &runtimes[index]
				}
			}
			freshAfter := now - s.heartbeatTTLMs
			if sourceRuntime == nil || sqlInt(*sourceRuntime, "ready") != 1 ||
				sqlInt(*sourceRuntime, "observed_requests") != 0 ||
				sqlInt(*sourceRuntime, "last_heartbeat_at") <= freshAfter {
				return errors.New("migration_source_runtime_not_quiescent")
			}
			if targetRuntime == nil || sqlInt(*targetRuntime, "ready") != 1 ||
				sqlInt(*targetRuntime, "last_heartbeat_at") <= freshAfter {
				return errors.New("migration_target_runtime_not_ready")
			}
			targetStartedAt = sqlInt(*targetRuntime, "started_at")
		}
		targetIsActive := false
		for _, lease := range leases {
			if sqlText(lease, "cell_id") == targetCellID &&
				sqlText(lease, "activity_kind") == "control" &&
				!strings.HasPrefix(sqlText(lease, "activity_id"), "control-pending:") &&
				sqlInt(lease, "expires_at") > now &&
				sqlInt(lease, "updated_at") >= targetStartedAt {
				targetIsActive = true
				break
			}
		}
		if !targetIsActive {
			return errors.New("migration_target_not_active")
		}
		lease := activityLeaseByID(leases, migrationActivityID(assignmentEpoch))
		if lease != nil && !cellsLocked {
			if _, err := s.lockCellInventory(ctx, transaction, CellInventoryLockPoolDefault); err != nil {
				return err
			}
		}
		if lease != nil {
			if err := s.removeActivityLease(ctx, transaction, identity, *lease, now); err != nil {
				return err
			}
		}
		_, err = transaction.Query(ctx,
			`UPDATE relay_assignment_migrations SET completed_at = ?, updated_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{now, now, identity.UserID, identity.RelayHostID, assignmentEpoch})
		return err
	}, nil)
}

// RebalanceDormant moves a dormant host to a target.
func (s *RelayAssignmentStore) RebalanceDormant(ctx context.Context, identity AssignmentIdentity, targetCellID string) (*RelayAssignment, error) {
	now := s.now()
	if _, err := s.ReserveModeCells(ctx, s.database); err != nil {
		return nil, err
	}
	var result *RelayAssignment
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if assignment == nil {
			return errors.New("assignment_not_found")
		}
		if !relaycontract.MayNormallyReassign(activityRecord(*assignment), now) {
			return errors.New("assignment_active")
		}
		sourceCellID := sqlText(*assignment, "cell_id")
		if sourceCellID == targetCellID {
			return errors.New("target_matches_source")
		}
		if err := s.refuseReserveCell(ctx, sourceCellID, transaction); err != nil {
			return err
		}
		if err := s.refuseReserveCell(ctx, targetCellID, transaction); err != nil {
			return err
		}
		if _, err := s.lockAssignmentActivities(ctx, transaction, identity, false); err != nil {
			return err
		}
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockRequest); err != nil {
			return err
		}
		cells, err := s.lockCellInventory(ctx, transaction, CellInventoryLockRequest)
		if err != nil {
			return err
		}
		admission, err := cellAdmissionStates(ctx, transaction)
		if err != nil {
			return err
		}
		var targetRow *database.SqlRow
		for index := range cells {
			if sqlText(cells[index], "cell_id") == targetCellID && admission[targetCellID] == CellAdmissionGeneral {
				targetRow = &cells[index]
				break
			}
		}
		if targetRow == nil {
			return errors.New("target_cell_unavailable")
		}
		live, err := s.cellIsLive(ctx, transaction, targetCellID, now)
		if err != nil {
			return err
		}
		if !live {
			return errors.New("target_cell_unavailable")
		}
		if err := s.assertCellConnectionHeadroom(ctx, transaction, targetCellID); err != nil {
			return err
		}
		region, err := s.cellRegion(ctx, transaction, targetCellID)
		if err != nil {
			return err
		}
		target := cellRowFrom(*targetRow, region)
		if err := s.adjustCellReservation(ctx, transaction, targetCellID, 1); err != nil {
			return err
		}
		assignmentEpoch := sqlInt(*assignment, "assignment_epoch") + 1
		leaseExpiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET cell_id = ?, assignment_epoch = ?,
           reserved_controls = 1, lease_expires_at = ?, last_activity_at = ?
         WHERE user_id = ? AND relay_host_id = ?`,
			[]any{targetCellID, assignmentEpoch, leaseExpiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, sourceCellID, assignmentEpoch-1, now); err != nil {
			return err
		}
		if err := s.insertPendingControlLease(ctx, transaction, identity, targetCellID, assignmentEpoch, now); err != nil {
			return err
		}
		regionValue := target.Region
		result = &RelayAssignment{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			CellID: target.CellID, CellURL: target.CellURL,
			AssignmentEpoch: assignmentEpoch, LeaseExpiresAt: leaseExpiresAt, Region: &regionValue,
		}
		return nil
	}, nil)
	return result, err
}

// CellEvacuationCapacity reports source/target capacity.
func (s *RelayAssignmentStore) CellEvacuationCapacity(ctx context.Context, sourceCellID, targetCellID string) (CellEvacuationCapacity, error) {
	if err := s.refuseReserveCell(ctx, sourceCellID, s.database); err != nil {
		return CellEvacuationCapacity{}, err
	}
	if err := s.refuseReserveCell(ctx, targetCellID, s.database); err != nil {
		return CellEvacuationCapacity{}, err
	}
	cells, err := s.database.Query(ctx, `SELECT * FROM relay_cells WHERE cell_id IN (?, ?) ORDER BY cell_id`, []any{sourceCellID, targetCellID})
	if err != nil {
		return CellEvacuationCapacity{}, err
	}
	sourcePresent := false
	var target *database.SqlRow
	for index := range cells {
		if sqlText(cells[index], "cell_id") == sourceCellID {
			sourcePresent = true
		}
		if sqlText(cells[index], "cell_id") == targetCellID {
			target = &cells[index]
		}
	}
	if !sourcePresent {
		return CellEvacuationCapacity{}, errors.New("source_cell_not_found")
	}
	if target == nil {
		return CellEvacuationCapacity{}, errors.New("target_cell_not_found")
	}
	live, err := s.cellIsLive(ctx, s.database, targetCellID, s.now())
	if err != nil {
		return CellEvacuationCapacity{}, err
	}
	if !live {
		return CellEvacuationCapacity{}, errors.New("target_cell_unavailable")
	}
	summaryRows, err := s.database.Query(ctx,
		`SELECT COUNT(*) AS assignments,
           COALESCE(SUM((SELECT COALESCE(SUM(lease.request_units), 0)
             FROM relay_assignment_activity_leases lease
             WHERE lease.user_id = assignment.user_id
               AND lease.relay_host_id = assignment.relay_host_id)), 0) AS source_units
         FROM relay_assignments assignment
         WHERE assignment.cell_id = ? AND
           (assignment.reserved_controls > 0 OR assignment.reserved_splices > 0 OR
            assignment.reserved_invites > 0 OR assignment.pending_installs > 0 OR
            assignment.pending_confirmations > 0 OR assignment.migration_leases > 0)`, []any{sourceCellID})
	if err != nil {
		return CellEvacuationCapacity{}, err
	}
	if len(summaryRows) == 0 {
		return CellEvacuationCapacity{}, errors.New("source_cell_not_found")
	}
	sourceAssignments := sqlInt(summaryRows[0], "assignments")
	return CellEvacuationCapacity{
		SourceAssignments:    sourceAssignments,
		RequiredTargetUnits:  sqlInt(summaryRows[0], "source_units") + sourceAssignments,
		AvailableTargetUnits: sqlInt(*target, "capacity_requests") - sqlInt(*target, "reserved_requests"),
	}, nil
}

// CellEvacuationStatus reports and optionally completes an evacuation.
func (s *RelayAssignmentStore) CellEvacuationStatus(ctx context.Context, sourceCellID, targetCellID string, completeReady bool) (CellEvacuationStatus, error) {
	if err := s.refuseReserveCell(ctx, sourceCellID, s.database); err != nil {
		return CellEvacuationStatus{}, err
	}
	if err := s.refuseReserveCell(ctx, targetCellID, s.database); err != nil {
		return CellEvacuationStatus{}, err
	}
	var completed, blocked int64
	sourceFenced, err := s.cellHasActiveFence(ctx, sourceCellID)
	if err != nil {
		return CellEvacuationStatus{}, err
	}
	if completeReady {
		candidates, err := s.activeCellMigrations(ctx, sourceCellID, targetCellID)
		if err != nil {
			return CellEvacuationStatus{}, err
		}
		for index, row := range candidates {
			identity := AssignmentIdentity{UserID: sqlText(row, "user_id"), RelayHostID: sqlText(row, "relay_host_id")}
			assignmentEpoch := sqlInt(row, "assignment_epoch")
			var err error
			if sourceFenced {
				_, err = s.CompleteEvacuationFromDeadSource(ctx, identity, assignmentEpoch, sourceCellID, targetCellID)
			} else {
				err = s.CompleteEvacuation(ctx, identity, assignmentEpoch)
			}
			if err != nil {
				if err.Error() == "migration_cell_inventory_busy" {
					blocked += int64(len(candidates) - index)
					break
				}
				if isIncompleteMigration(err) {
					blocked++
					continue
				}
				if err.Error() == "migration_not_found" {
					continue
				}
				return CellEvacuationStatus{}, err
			}
			completed++
		}
	}
	active, err := s.activeCellMigrations(ctx, sourceCellID, targetCellID)
	if err != nil {
		return CellEvacuationStatus{}, err
	}
	var oldestExpiresAt *int64
	if len(active) > 0 {
		value := sqlInt(active[0], "expires_at")
		for _, row := range active[1:] {
			if expiry := sqlInt(row, "expires_at"); expiry < value {
				value = expiry
			}
		}
		oldestExpiresAt = &value
	}
	if completeReady && len(active) == 0 {
		if err := s.reconcileReservationAccounting(ctx, sourceCellID, targetCellID); err != nil {
			return CellEvacuationStatus{}, err
		}
	}
	registered := make([]database.SqlRow, 0)
	for _, row := range active {
		if optionalSQLInt(row, "target_registered_at") != nil {
			registered = append(registered, row)
		}
	}
	registeredSourceActive := int64(0)
	registeredCompletable := int64(0)
	registeredTargetInactive := int64(0)
	for _, row := range registered {
		if sqlInt(row, "source_activity_units") > 0 {
			registeredSourceActive++
		} else if sqlInt(row, "target_control_current") == 1 {
			registeredCompletable++
		} else {
			registeredTargetInactive++
		}
	}
	now := s.now()
	expiredUnregistered := make([]database.SqlRow, 0)
	for _, row := range active {
		if optionalSQLInt(row, "target_registered_at") == nil && sqlInt(row, "expires_at") <= now {
			expiredUnregistered = append(expiredUnregistered, row)
		}
	}
	repairable := int64(0)
	abortable := int64(0)
	blockedExpiredOnNewer := int64(0)
	for _, row := range expiredUnregistered {
		if migrationHasExactActiveTarget(row, targetCellID) {
			repairable++
		}
		if sqlInt(row, "target_control_active") == 0 {
			abortable++
		}
		currentCellID := optionalSQLText(row, "current_cell_id")
		currentEpoch := optionalSQLInt(row, "current_assignment_epoch")
		if sqlInt(row, "target_control_active") == 1 && currentCellID != nil && *currentCellID == targetCellID &&
			currentEpoch != nil && *currentEpoch > sqlInt(row, "assignment_epoch") {
			blockedExpiredOnNewer++
		}
	}
	var remaining *int64
	if oldestExpiresAt != nil {
		value := *oldestExpiresAt - now
		remaining = &value
	}
	blockedExpired := int64(len(expiredUnregistered)) - repairable - abortable
	return CellEvacuationStatus{
		InProgress: int64(len(active)), OldestExpiresAt: oldestExpiresAt, OldestRemainingMs: remaining,
		TargetRegistered: int64(len(registered)), RegisteredSourceActive: registeredSourceActive,
		RegisteredCompletable: registeredCompletable, RegisteredTargetInactive: registeredTargetInactive,
		Completed: completed, Blocked: blocked, ExpiredUnregistered: int64(len(expiredUnregistered)),
		RepairableExpiredUnregistered: repairable, AbortableExpiredUnregistered: abortable,
		BlockedExpiredUnregistered:            blockedExpired,
		BlockedExpiredOnNewerTargetAssignment: blockedExpiredOnNewer,
	}, nil
}

// CompleteReadyEvacuations completes up to limit ready migrations.
func (s *RelayAssignmentStore) CompleteReadyEvacuations(ctx context.Context, limit int64) (int64, error) {
	if limit < 1 || limit > 100 {
		return 0, errors.New("invalid_evacuation_completion_limit")
	}
	now := s.now()
	runtimeSafety := ""
	targetIncarnation := ""
	params := make([]any, 0)
	if s.requireLiveCells {
		runtimeSafety = `AND EXISTS (
           SELECT 1 FROM relay_cells source_cell
           WHERE source_cell.cell_id = migration.source_cell_id
             AND source_cell.enabled = 0
         )
         AND EXISTS (
           SELECT 1 FROM relay_cells target_cell
           WHERE target_cell.cell_id = migration.target_cell_id
             AND target_cell.enabled = 1
         )
         AND EXISTS (
           SELECT 1 FROM relay_cell_runtime source_runtime
           WHERE source_runtime.cell_id = migration.source_cell_id
             AND source_runtime.ready = 1
             AND source_runtime.observed_requests = 0
             AND source_runtime.last_heartbeat_at > ?
         )
         AND EXISTS (
           SELECT 1 FROM relay_cell_runtime target_runtime
           WHERE target_runtime.cell_id = migration.target_cell_id
             AND target_runtime.ready = 1
             AND target_runtime.last_heartbeat_at > ?
         )`
		targetIncarnation = `AND target_control.updated_at >= (
           SELECT target_runtime.started_at FROM relay_cell_runtime target_runtime
           WHERE target_runtime.cell_id = migration.target_cell_id
         )`
		params = append(params, now-s.heartbeatTTLMs, now-s.heartbeatTTLMs)
	}
	params = append(params, now, limit)
	candidates, err := s.database.Query(ctx,
		`SELECT migration.user_id, migration.relay_host_id, migration.source_cell_id,
         migration.target_cell_id, migration.assignment_epoch
       FROM relay_assignment_migrations migration
       WHERE migration.target_registered_at IS NOT NULL
         AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         `+runtimeSafety+`
         AND NOT EXISTS (
           SELECT 1 FROM relay_assignment_activity_leases source_lease
           WHERE source_lease.user_id = migration.user_id
             AND source_lease.relay_host_id = migration.relay_host_id
             AND source_lease.cell_id = migration.source_cell_id
         )
         AND EXISTS (
           SELECT 1 FROM relay_assignment_activity_leases target_control
           WHERE target_control.user_id = migration.user_id
             AND target_control.relay_host_id = migration.relay_host_id
             AND target_control.cell_id = migration.target_cell_id
             AND target_control.activity_kind = 'control'
             AND target_control.activity_id NOT LIKE 'control-pending:%'
             AND target_control.expires_at > ?
             `+targetIncarnation+`
         )
       ORDER BY migration.user_id, migration.relay_host_id
       LIMIT ?`, params)
	if err != nil {
		return 0, err
	}
	type pair struct{ sourceCellID, targetCellID string }
	pairs := make(map[string]pair)
	var completed int64
	for _, row := range candidates {
		sourceCellID := sqlText(row, "source_cell_id")
		targetCellID := sqlText(row, "target_cell_id")
		pairs[assignmentKey(sourceCellID, targetCellID)] = pair{sourceCellID, targetCellID}
		err := s.CompleteEvacuation(ctx, AssignmentIdentity{UserID: sqlText(row, "user_id"), RelayHostID: sqlText(row, "relay_host_id")}, sqlInt(row, "assignment_epoch"))
		if err != nil {
			if !isIncompleteMigration(err) && !isMissingMigration(err) {
				return 0, err
			}
			continue
		}
		completed++
	}
	for _, value := range pairs {
		active, err := s.activeCellMigrations(ctx, value.sourceCellID, value.targetCellID)
		if err != nil {
			return 0, err
		}
		if len(active) == 0 {
			if err := s.reconcileReservationAccounting(ctx, value.sourceCellID, value.targetCellID); err != nil {
				return 0, err
			}
		}
	}
	return completed, nil
}

func (s *RelayAssignmentStore) activeCellMigrations(ctx context.Context, sourceCellID, targetCellID string) ([]database.SqlRow, error) {
	targetRuntimeSafety := ""
	if s.requireLiveCells {
		targetRuntimeSafety = `AND EXISTS (
           SELECT 1 FROM relay_cell_runtime target_runtime
           WHERE target_runtime.cell_id = migration.target_cell_id
             AND lease.updated_at >= target_runtime.started_at
         )`
	}
	return s.database.Query(ctx,
		`SELECT migration.*, assignment.cell_id AS current_cell_id,
         assignment.assignment_epoch AS current_assignment_epoch,
         COALESCE((
           SELECT SUM(source_lease.request_units)
           FROM relay_assignment_activity_leases source_lease
           WHERE source_lease.user_id = migration.user_id
             AND source_lease.relay_host_id = migration.relay_host_id
             AND source_lease.cell_id = migration.source_cell_id
         ), 0) AS source_activity_units,
         CASE WHEN EXISTS (
           SELECT 1 FROM relay_assignment_activity_leases lease
           WHERE lease.user_id = migration.user_id
             AND lease.relay_host_id = migration.relay_host_id
             AND lease.cell_id = migration.target_cell_id
             AND lease.activity_kind = 'control'
             AND lease.activity_id NOT LIKE 'control-pending:%'
         ) THEN 1 ELSE 0 END AS target_control_active,
         CASE WHEN EXISTS (
           SELECT 1 FROM relay_assignment_activity_leases lease
           WHERE lease.user_id = migration.user_id
             AND lease.relay_host_id = migration.relay_host_id
             AND lease.cell_id = migration.target_cell_id
             AND lease.activity_kind = 'control'
             AND lease.activity_id NOT LIKE 'control-pending:%'
             AND lease.expires_at > ?
             `+targetRuntimeSafety+`
         ) THEN 1 ELSE 0 END AS target_control_current
       FROM relay_assignment_migrations migration
       LEFT JOIN relay_assignments assignment
         ON assignment.user_id = migration.user_id
        AND assignment.relay_host_id = migration.relay_host_id
       WHERE migration.source_cell_id = ? AND migration.target_cell_id = ?
         AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
       ORDER BY migration.user_id, migration.relay_host_id`,
		[]any{s.now(), sourceCellID, targetCellID})
}

func migrationFromRow(identity AssignmentIdentity, row database.SqlRow) RelayAssignmentMigration {
	return RelayAssignmentMigration{
		UserID: identity.UserID, RelayHostID: identity.RelayHostID,
		SourceCellID: sqlText(row, "source_cell_id"), TargetCellID: sqlText(row, "target_cell_id"),
		PreviousEpoch: sqlInt(row, "previous_epoch"), AssignmentEpoch: sqlInt(row, "assignment_epoch"),
		ExpiresAt: sqlInt(row, "expires_at"), TargetRegisteredAt: optionalSQLInt(row, "target_registered_at"),
	}
}

func assertMigrationPair(row database.SqlRow, sourceCellID, targetCellID string) error {
	if sqlText(row, "source_cell_id") != sourceCellID || sqlText(row, "target_cell_id") != targetCellID {
		return errors.New("migration_pair_mismatch")
	}
	return nil
}

func assertCurrentMigrationAssignment(assignment *database.SqlRow, migrationRow database.SqlRow) error {
	if assignment == nil || sqlText(*assignment, "cell_id") != sqlText(migrationRow, "target_cell_id") ||
		sqlInt(*assignment, "assignment_epoch") != sqlInt(migrationRow, "assignment_epoch") {
		return errors.New("migration_assignment_mismatch")
	}
	return nil
}

func assertMigrationRecoveryMetadata(migrationRow database.SqlRow, incarnation, pin *database.SqlRow) error {
	if pin != nil && incarnation == nil {
		return errors.New("drain_migration_source_incarnation_mismatch")
	}
	if pin != nil && incarnation != nil &&
		(sqlText(*pin, "source_cell_id") != sqlText(migrationRow, "source_cell_id") ||
			sqlText(*pin, "target_cell_id") != sqlText(migrationRow, "target_cell_id") ||
			sqlText(*pin, "source_cell_incarnation") != sqlText(*incarnation, "source_cell_incarnation") ||
			sqlText(*pin, "target_cell_incarnation") != sqlText(*incarnation, "target_cell_incarnation") ||
			sqlInt(*pin, "source_request_units") != sqlInt(migrationRow, "source_request_units") ||
			sqlInt(*pin, "target_reserved_units") != sqlInt(migrationRow, "target_reserved_units")) {
		return errors.New("migration_activity_topology_mismatch")
	}
	return nil
}

func assertAssignmentActivityAccounting(assignment database.SqlRow, leases []database.SqlRow, migrationRow database.SqlRow) error {
	if sqlInt(migrationRow, "target_reserved_units") != sqlInt(migrationRow, "source_request_units")+1 {
		return errors.New("migration_activity_lease_shape_mismatch")
	}
	counts := emptyActivityCounts()
	for _, lease := range leases {
		kind, err := activityKindOf(lease)
		if err != nil {
			return err
		}
		units := sqlInt(lease, "request_units")
		if kind == ActivityMigration {
			if sqlText(lease, "activity_id") != migrationActivityID(sqlInt(migrationRow, "assignment_epoch")) ||
				sqlText(lease, "cell_id") != sqlText(migrationRow, "target_cell_id") ||
				units != sqlInt(migrationRow, "source_request_units") {
				return errors.New("migration_activity_lease_shape_mismatch")
			}
		} else if units != activityRequestUnits[kind] {
			return errors.New("migration_activity_lease_shape_mismatch")
		}
		switch kind {
		case ActivityControl:
			counts.Control++
		case ActivitySplice:
			counts.Splice++
		case ActivityInvite:
			counts.Invite++
		case ActivityInstall:
			counts.Install++
		case ActivityConfirmation:
			counts.Confirmation++
		case ActivityMigration:
			counts.Migration++
		}
	}
	return assertAssignmentActivityCounts(assignment, leases, 1)
}

func assertAssignmentActivityCounts(assignment database.SqlRow, leases []database.SqlRow, expectedMigrations int64) error {
	counts := activityCountsOf(leases)
	values := map[AssignmentActivityKind]int64{
		ActivityControl: counts.Control, ActivitySplice: counts.Splice, ActivityInvite: counts.Invite,
		ActivityInstall: counts.Install, ActivityConfirmation: counts.Confirmation, ActivityMigration: counts.Migration,
	}
	for kind, column := range activityColumn {
		if sqlInt(assignment, column) != values[kind] {
			return errors.New("migration_activity_accounting_mismatch")
		}
	}
	if counts.Migration != expectedMigrations {
		return errors.New("migration_activity_accounting_mismatch")
	}
	return nil
}

func assertCellReservationAccounting(ctx context.Context, transaction database.RelayDatabase, cells []database.SqlRow, cellIDs []string) error {
	unique := make([]string, 0, len(cellIDs))
	seen := make(map[string]bool)
	for _, cellID := range cellIDs {
		if !seen[cellID] {
			seen[cellID] = true
			unique = append(unique, cellID)
		}
	}
	placeholders := make([]string, len(unique))
	params := make([]any, len(unique))
	for index, cellID := range unique {
		placeholders[index] = "?"
		params[index] = cellID
	}
	rows, err := transaction.Query(ctx,
		`SELECT cell_id, COALESCE(SUM(request_units), 0) AS request_units
     FROM relay_assignment_activity_leases
     WHERE cell_id IN (`+strings.Join(placeholders, ", ")+`)
     GROUP BY cell_id`, params)
	if err != nil {
		return err
	}
	unitsByCell := make(map[string]int64, len(rows))
	for _, row := range rows {
		unitsByCell[sqlText(row, "cell_id")] = sqlInt(row, "request_units")
	}
	for _, cellID := range unique {
		var cell *database.SqlRow
		for index := range cells {
			if sqlText(cells[index], "cell_id") == cellID {
				cell = &cells[index]
				break
			}
		}
		if cell == nil || sqlInt(*cell, "reserved_requests") != unitsByCell[cellID] {
			return errors.New("migration_cell_reservation_accounting_mismatch")
		}
	}
	return nil
}

func deadSourceCompletionResult(row database.SqlRow, changed bool) DeadSourceCompletionResult {
	return DeadSourceCompletionResult{
		Changed: changed, AssignmentEpoch: sqlInt(row, "assignment_epoch"),
		SourceCellID: sqlText(row, "source_cell_id"), TargetCellID: sqlText(row, "target_cell_id"),
	}
}

func matchesExactCellSet(actual map[string]bool, expected []string) bool {
	expectedSet := make(map[string]bool, len(expected))
	for _, cellID := range expected {
		if expectedSet[cellID] {
			return false
		}
		expectedSet[cellID] = true
	}
	if len(actual) != len(expectedSet) {
		return false
	}
	for cellID := range actual {
		if !expectedSet[cellID] {
			return false
		}
	}
	return true
}

func migrationHasExactActiveTarget(row database.SqlRow, targetCellID string) bool {
	currentCellID := optionalSQLText(row, "current_cell_id")
	currentEpoch := optionalSQLInt(row, "current_assignment_epoch")
	return sqlInt(row, "target_control_active") == 1 && currentCellID != nil && *currentCellID == targetCellID &&
		currentEpoch != nil && *currentEpoch == sqlInt(row, "assignment_epoch")
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func cloneRow(row database.SqlRow) database.SqlRow {
	clone := make(database.SqlRow, len(row))
	for key, value := range row {
		clone[key] = value
	}
	return clone
}

func (s *RelayAssignmentStore) additionalActivityCellIDs(ctx context.Context, identity AssignmentIdentity, sourceCellID, currentTargetCellID string) ([]string, error) {
	rows, err := s.database.Query(ctx,
		`SELECT DISTINCT cell_id FROM relay_assignment_activity_leases
       WHERE user_id = ? AND relay_host_id = ?
         AND cell_id NOT IN (?, ?)
       ORDER BY cell_id`, []any{identity.UserID, identity.RelayHostID, sourceCellID, currentTargetCellID})
	if err != nil {
		return nil, err
	}
	result := make([]string, len(rows))
	for index, row := range rows {
		result[index] = sqlText(row, "cell_id")
	}
	return result, nil
}

func (s *RelayAssignmentStore) assertCellConnectionHeadroom(ctx context.Context, db database.RelayDatabase, cellID string) error {
	headroom, err := s.cellHasConnectionHeadroom(ctx, db, cellID)
	if err != nil {
		return err
	}
	if !headroom {
		return errors.New("relay_connection_headroom_exhausted")
	}
	return nil
}

// StartActiveCellEvacuations starts migrations for hosts holding units on a source.
func (s *RelayAssignmentStore) StartActiveCellEvacuations(ctx context.Context, sourceCellID, targetCellID string, limit int64) (int64, error) {
	if err := s.refuseReserveCell(ctx, sourceCellID, s.database); err != nil {
		return 0, err
	}
	if err := s.refuseReserveCell(ctx, targetCellID, s.database); err != nil {
		return 0, err
	}
	rows, err := s.database.Query(ctx,
		`SELECT user_id, relay_host_id FROM relay_assignments
       WHERE cell_id = ? AND
         (reserved_controls > 0 OR reserved_splices > 0 OR reserved_invites > 0 OR
          pending_installs > 0 OR pending_confirmations > 0 OR migration_leases > 0)
       ORDER BY user_id, relay_host_id LIMIT ?`, []any{sourceCellID, limit})
	if err != nil {
		return 0, err
	}
	var started int64
	for _, row := range rows {
		migration, err := s.StartEvacuation(ctx, AssignmentIdentity{
			UserID: sqlText(row, "user_id"), RelayHostID: sqlText(row, "relay_host_id"),
		}, targetCellID, sourceCellID)
		if err != nil {
			return 0, err
		}
		if migration != nil {
			started++
		}
	}
	return started, nil
}
