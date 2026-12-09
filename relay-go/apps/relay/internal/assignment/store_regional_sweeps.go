package assignment

// Port of the regional-rehome sweeps.

import (
	"context"
	"errors"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// CompleteReadyRegionalRehomes completes up to limit rehomes.
func (s *RelayAssignmentStore) CompleteReadyRegionalRehomes(ctx context.Context, limit int64) (int64, error) {
	now := s.now()
	quarantined := s.quarantinedRegionalRehomeAttemptIDs(now)
	exclusion := ""
	params := make([]any, 0)
	if len(quarantined) > 0 {
		placeholders := make([]string, len(quarantined))
		for index, attemptID := range quarantined {
			placeholders[index] = "?"
			params = append(params, attemptID)
		}
		exclusion = " AND attempt.attempt_id NOT IN (" + strings.Join(placeholders, ", ") + ")"
	}
	params = append(params, limit)
	candidates, err := s.database.Query(ctx,
		`SELECT attempt.attempt_id, attempt.user_id, attempt.relay_host_id,
         attempt.assignment_epoch
       FROM relay_region_rehome_attempts attempt
       JOIN relay_assignment_migrations migration
         ON migration.user_id = attempt.user_id
        AND migration.relay_host_id = attempt.relay_host_id
        AND migration.assignment_epoch = attempt.assignment_epoch
       WHERE attempt.completed_at IS NULL AND attempt.aborted_at IS NULL
         AND migration.target_registered_at IS NOT NULL
         AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
         AND NOT EXISTS (
           SELECT 1 FROM relay_assignment_activity_leases source_lease
           WHERE source_lease.user_id = attempt.user_id
             AND source_lease.relay_host_id = attempt.relay_host_id
             AND source_lease.cell_id = attempt.source_cell_id
         )`+exclusion+`
       ORDER BY attempt.created_at, attempt.attempt_id
       LIMIT ?`, params)
	if err != nil {
		return 0, err
	}
	var completed int64
	var inventoryBusy int64
	for _, candidate := range candidates {
		attemptID := sqlText(candidate, "attempt_id")
		changed, err := s.completeRegionalRehomeCandidate(ctx,
			AssignmentIdentity{UserID: sqlText(candidate, "user_id"), RelayHostID: sqlText(candidate, "relay_host_id")},
			sqlInt(candidate, "assignment_epoch"), now)
		if err != nil {
			if isDatabaseLockUnavailable(err) {
				inventoryBusy++
				continue
			}
			s.recordRegionalRehomeCandidateFailure("complete", attemptID, now, err)
			continue
		}
		if changed {
			completed++
		}
		s.quarantineDelete(attemptID)
	}
	warnSweepCellInventoryBusy("complete-ready-regional-rehomes", inventoryBusy)
	return completed, nil
}

func (s *RelayAssignmentStore) quarantineDelete(attemptID string) {
	s.quarantineMutex.Lock()
	delete(s.regionalRehomeCandidateQuarantine, attemptID)
	s.quarantineMutex.Unlock()
}

func (s *RelayAssignmentStore) recordRegionalRehomeCandidateFailure(operation, attemptID string, now int64, err error) {
	s.quarantineMutex.Lock()
	entry := s.regionalRehomeCandidateQuarantine[attemptID]
	entry.failures++
	if entry.failures >= regionalRehomeQuarantineFailures {
		entry.until = now + regionalRehomeQuarantineMS
	}
	delete(s.regionalRehomeCandidateQuarantine, attemptID)
	s.regionalRehomeCandidateQuarantine[attemptID] = entry
	if len(s.regionalRehomeCandidateQuarantine) > regionalRehomeQuarantineMemoryLimit {
		evict := ""
		for key, candidate := range s.regionalRehomeCandidateQuarantine {
			evict = key
			if candidate.until <= now {
				break
			}
		}
		delete(s.regionalRehomeCandidateQuarantine, evict)
	}
	s.quarantineMutex.Unlock()
	message := ""
	if err != nil {
		message = err.Error()
	}
	reason := "redacted"
	if validSlug(message) {
		reason = message
	}
	warnJSON(map[string]any{
		"event":     "orca_relay_regional_rehome_candidate_failed",
		"operation": operation, "attemptId": attemptID, "reason": reason,
	})
}

func validSlug(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_' {
			continue
		}
		return false
	}
	return true
}

func (s *RelayAssignmentStore) quarantinedRegionalRehomeAttemptIDs(now int64) []string {
	s.quarantineMutex.Lock()
	defer s.quarantineMutex.Unlock()
	excluded := make([]string, 0)
	for attemptID, entry := range s.regionalRehomeCandidateQuarantine {
		if entry.until > now {
			excluded = append(excluded, attemptID)
		}
		if int64(len(excluded)) >= regionalRehomeQuarantineExclusionLimit {
			break
		}
	}
	return excluded
}

// RefreshRegionalRehomeLeases refreshes up to limit attempts.
func (s *RelayAssignmentStore) RefreshRegionalRehomeLeases(ctx context.Context, limit int64) (int64, error) {
	now := s.now()
	quarantined := s.quarantinedRegionalRehomeAttemptIDs(now)
	exclusion := ""
	params := make([]any, 0)
	if len(quarantined) > 0 {
		placeholders := make([]string, len(quarantined))
		for index, attemptID := range quarantined {
			placeholders[index] = "?"
			params = append(params, attemptID)
		}
		exclusion = " AND attempt_id NOT IN (" + strings.Join(placeholders, ", ") + ")"
	}
	params = append(params, limit)
	candidates, err := s.database.Query(ctx,
		`SELECT attempt_id, user_id, relay_host_id, assignment_epoch
       FROM relay_region_rehome_attempts
       WHERE completed_at IS NULL AND aborted_at IS NULL`+exclusion+`
       ORDER BY updated_at, attempt_id LIMIT ?`, params)
	if err != nil {
		return 0, err
	}
	var refreshed int64
	for _, candidate := range candidates {
		identity := AssignmentIdentity{UserID: sqlText(candidate, "user_id"), RelayHostID: sqlText(candidate, "relay_host_id")}
		assignmentEpoch := sqlInt(candidate, "assignment_epoch")
		attemptID := sqlText(candidate, "attempt_id")
		changed, err := s.refreshOneRegionalRehome(ctx, identity, assignmentEpoch, now)
		if err != nil {
			if !isDatabaseLockUnavailable(err) {
				s.recordRegionalRehomeCandidateFailure("refresh", attemptID, now, err)
			}
			continue
		}
		if changed {
			refreshed++
		}
		s.quarantineDelete(attemptID)
	}
	return refreshed, nil
}

func (s *RelayAssignmentStore) refreshOneRegionalRehome(ctx context.Context, identity AssignmentIdentity, assignmentEpoch, now int64) (bool, error) {
	var changed bool
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		attemptRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_attempts
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		migrationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		var attempt, migration *database.SqlRow
		if len(attemptRows) > 0 {
			attempt = &attemptRows[0]
		}
		if len(migrationRows) > 0 {
			migration = &migrationRows[0]
		}
		if attempt != nil && optionalSQLInt(*attempt, "completed_at") == nil && optionalSQLInt(*attempt, "aborted_at") == nil {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_region_rehome_attempts SET updated_at = ? WHERE attempt_id = ?`,
				[]any{now, sqlText(*attempt, "attempt_id")}); err != nil {
				return err
			}
		}
		if assignment == nil || attempt == nil || migration == nil ||
			optionalSQLInt(*attempt, "completed_at") != nil || optionalSQLInt(*attempt, "aborted_at") != nil ||
			optionalSQLInt(*migration, "completed_at") != nil || optionalSQLInt(*migration, "aborted_at") != nil {
			return nil
		}
		attemptAgeMs := now - sqlInt(*attempt, "created_at")
		if attemptAgeMs >= regionalRehomeMaxRefreshMS {
			return nil
		}
		if optionalSQLInt(*migration, "target_registered_at") == nil && attemptAgeMs >= regionalRehomeUnregisteredRefreshMS {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_activity_leases
             SET expires_at = CASE WHEN expires_at < ? THEN expires_at ELSE ? END,
                 updated_at = ?
             WHERE user_id = ? AND relay_host_id = ?
               AND activity_id IN (?, ?)`,
				[]any{now, now, now, identity.UserID, identity.RelayHostID,
					pendingControlActivityID(assignmentEpoch), migrationActivityID(assignmentEpoch)}); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignment_migrations
             SET expires_at = CASE WHEN expires_at < ? THEN expires_at ELSE ? END,
                 updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
				[]any{now, now, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
				return err
			}
			return nil
		}
		leases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		protected := map[string]bool{
			pendingControlActivityID(assignmentEpoch): true,
			migrationActivityID(assignmentEpoch):      true,
		}
		protectedLeases := make([]database.SqlRow, 0)
		for _, lease := range leases {
			if protected[sqlText(lease, "activity_id")] {
				protectedLeases = append(protectedLeases, lease)
			}
		}
		if len(protectedLeases) == 0 {
			return nil
		}
		expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignment_activity_leases
           SET expires_at = ?, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ?
             AND activity_id IN (?, ?)`,
			[]any{expiresAt, now, identity.UserID, identity.RelayHostID,
				pendingControlActivityID(assignmentEpoch), migrationActivityID(assignmentEpoch)}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignment_migrations SET expires_at = ?, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{expiresAt, now, identity.UserID, identity.RelayHostID, assignmentEpoch}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET lease_expires_at =
             CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
             last_activity_at = ?
           WHERE user_id = ? AND relay_host_id = ?`,
			[]any{expiresAt, expiresAt, now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		changed = true
		return nil
	}, nil)
	return changed, err
}

func (s *RelayAssignmentStore) completeRegionalRehomeCandidate(ctx context.Context, identity AssignmentIdentity, assignmentEpoch, now int64) (bool, error) {
	changed := false
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		attemptRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_attempts
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		migrationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(attemptRows) == 0 || len(migrationRows) == 0 {
			return nil
		}
		attempt := attemptRows[0]
		migration := migrationRows[0]
		if optionalSQLInt(attempt, "completed_at") != nil || optionalSQLInt(attempt, "aborted_at") != nil ||
			optionalSQLInt(migration, "target_registered_at") == nil ||
			optionalSQLInt(migration, "completed_at") != nil || optionalSQLInt(migration, "aborted_at") != nil {
			return nil
		}
		sourceCellID := sqlText(attempt, "source_cell_id")
		targetCellID := sqlText(attempt, "target_cell_id")
		if assignment == nil || sqlText(*assignment, "cell_id") != targetCellID ||
			sqlInt(*assignment, "assignment_epoch") != assignmentEpoch ||
			sqlText(migration, "source_cell_id") != sourceCellID ||
			sqlText(migration, "target_cell_id") != targetCellID {
			return errors.New("regional_rehome_assignment_mismatch")
		}
		leases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if activityUnitsForCell(leases, sourceCellID) != 0 {
			return nil
		}
		if err := s.repairAssignmentActivityCounts(ctx, transaction, identity, sqlText(attempt, "attempt_id"), *assignment, leases, migration); err != nil {
			return err
		}
		cells, err := s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
		if err != nil {
			return err
		}
		admission, err := cellAdmissionStates(ctx, transaction)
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
		if target == nil || sqlInt(*target, "enabled") != 1 ||
			(admission[targetCellID] != CellAdmissionGeneral && admission[targetCellID] != CellAdmissionMigrationOnly) {
			return nil
		}
		runtimeRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{targetCellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimeRows) == 0 || sqlInt(runtimeRows[0], "ready") != 1 ||
			sqlInt(runtimeRows[0], "last_heartbeat_at") <= now-s.heartbeatTTLMs {
			return nil
		}
		targetRuntime := runtimeRows[0]
		targetActive := false
		for _, lease := range leases {
			if sqlText(lease, "cell_id") == targetCellID &&
				sqlText(lease, "activity_kind") == "control" &&
				!strings.HasPrefix(sqlText(lease, "activity_id"), "control-pending:") &&
				sqlInt(lease, "expires_at") > now &&
				sqlInt(lease, "updated_at") >= sqlInt(targetRuntime, "started_at") {
				targetActive = true
				break
			}
		}
		if !targetActive {
			return nil
		}
		if migrationLease := activityLeaseByID(leases, migrationActivityID(assignmentEpoch)); migrationLease != nil {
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
		if _, err := transaction.Query(ctx,
			`UPDATE relay_region_rehome_attempts SET completed_at = ?, updated_at = ?
         WHERE attempt_id = ?`, []any{now, now, sqlText(attempt, "attempt_id")}); err != nil {
			return err
		}
		changed = true
		return nil
	}, nil)
	return changed, err
}

func (s *RelayAssignmentStore) repairAssignmentActivityCounts(ctx context.Context, transaction database.RelayDatabase, identity AssignmentIdentity, attemptID string, assignment database.SqlRow, leases []database.SqlRow, migrationRow database.SqlRow) error {
	if err := assertAssignmentActivityAccounting(assignment, leases, migrationRow); err == nil {
		return nil
	} else if err.Error() != "migration_activity_accounting_mismatch" {
		return err
	}
	counts := activityCountsOf(leases)
	if _, err := transaction.Query(ctx,
		`UPDATE relay_assignments SET reserved_controls = ?, reserved_splices = ?,
         reserved_invites = ?, pending_installs = ?, pending_confirmations = ?,
         migration_leases = ?
       WHERE user_id = ? AND relay_host_id = ?`,
		[]any{counts.Control, counts.Splice, counts.Invite, counts.Install,
			counts.Confirmation, counts.Migration, identity.UserID, identity.RelayHostID}); err != nil {
		return err
	}
	repaired, err := s.assignmentRow(ctx, transaction, identity, false)
	if err != nil {
		return err
	}
	if repaired == nil {
		return errors.New("regional_rehome_assignment_mismatch")
	}
	if err := assertAssignmentActivityAccounting(*repaired, leases, migrationRow); err != nil {
		return err
	}
	warnJSON(map[string]any{"event": "orca_relay_regional_rehome_activity_counts_repaired", "attemptId": attemptID})
	return nil
}

// ReapRegionalRehomeAttempts settles attempts from migration outcomes.
func (s *RelayAssignmentStore) ReapRegionalRehomeAttempts(ctx context.Context) (int64, error) {
	now := s.now()
	completed, err := s.database.Query(ctx,
		`UPDATE relay_region_rehome_attempts
       SET completed_at = COALESCE(completed_at, ?), updated_at = ?
       WHERE completed_at IS NULL AND aborted_at IS NULL
         AND EXISTS (
           SELECT 1 FROM relay_assignment_migrations migration
           WHERE migration.user_id = relay_region_rehome_attempts.user_id
             AND migration.relay_host_id = relay_region_rehome_attempts.relay_host_id
             AND migration.assignment_epoch = relay_region_rehome_attempts.assignment_epoch
             AND migration.completed_at IS NOT NULL
         )`, []any{now, now})
	if err != nil {
		return 0, err
	}
	aborted, err := s.database.Query(ctx,
		`UPDATE relay_region_rehome_attempts
       SET aborted_at = COALESCE(aborted_at, ?), updated_at = ?
       WHERE completed_at IS NULL AND aborted_at IS NULL
         AND EXISTS (
           SELECT 1 FROM relay_assignment_migrations migration
           WHERE migration.user_id = relay_region_rehome_attempts.user_id
             AND migration.relay_host_id = relay_region_rehome_attempts.relay_host_id
             AND migration.assignment_epoch = relay_region_rehome_attempts.assignment_epoch
             AND migration.aborted_at IS NOT NULL
         )`, []any{now, now})
	if err != nil {
		return 0, err
	}
	if changesOf(aborted) > 0 {
		if _, err := s.DisableRegionalRehomeControl(ctx); err != nil {
			return 0, err
		}
	}
	return changesOf(completed) + changesOf(aborted), nil
}

// AbortUnarrivedRegionalRehomes rolls back unarrived attempts.
func (s *RelayAssignmentStore) AbortUnarrivedRegionalRehomes(ctx context.Context, limit int64) (int64, error) {
	return s.rollBackStalledRegionalRehomes(ctx, "abort-unarrived-regional-rehomes",
		RegionalRehomeArrivalWindowMS, RegionalRehomeAbortHostNotArrived, false, limit)
}

// AbortExpiredRegionalRehomes rolls back attempts a day old and disables rehoming.
func (s *RelayAssignmentStore) AbortExpiredRegionalRehomes(ctx context.Context, limit int64) (int64, error) {
	return s.rollBackStalledRegionalRehomes(ctx, "abort-expired-regional-rehomes",
		regionalRehomeMaxRefreshMS, RegionalRehomeAbortMaxRefreshExpired, true, limit)
}

func (s *RelayAssignmentStore) rollBackStalledRegionalRehomes(ctx context.Context, sweep string, minimumAttemptAgeMs int64, abortReason RegionalRehomeAbortReason, disableControl bool, limit int64) (int64, error) {
	now := s.now()
	dispatchedBefore := now - minimumAttemptAgeMs
	quarantined := s.quarantinedRegionalRehomeAttemptIDs(now)
	exclusion := ""
	params := []any{dispatchedBefore}
	if len(quarantined) > 0 {
		placeholders := make([]string, len(quarantined))
		for index, attemptID := range quarantined {
			placeholders[index] = "?"
			params = append(params, attemptID)
		}
		exclusion = " AND attempt_id NOT IN (" + strings.Join(placeholders, ", ") + ")"
	}
	params = append(params, limit)
	candidates, err := s.database.Query(ctx,
		`SELECT attempt_id, user_id, relay_host_id, assignment_epoch
       FROM relay_region_rehome_attempts
       WHERE completed_at IS NULL AND aborted_at IS NULL
         AND created_at <= ?`+exclusion+`
       ORDER BY created_at, attempt_id LIMIT ?`, params)
	if err != nil {
		return 0, err
	}
	var aborted, inventoryBusy int64
	for _, candidate := range candidates {
		identity := AssignmentIdentity{UserID: sqlText(candidate, "user_id"), RelayHostID: sqlText(candidate, "relay_host_id")}
		assignmentEpoch := sqlInt(candidate, "assignment_epoch")
		attemptID := sqlText(candidate, "attempt_id")
		changed, err := s.rollBackOneStalledRehome(ctx, identity, assignmentEpoch, dispatchedBefore, abortReason, disableControl, now)
		if err != nil {
			if isDatabaseLockUnavailable(err) {
				inventoryBusy++
			} else {
				s.recordRegionalRehomeCandidateFailure("abort", attemptID, now, err)
			}
			continue
		}
		if changed {
			aborted++
		}
		s.quarantineDelete(attemptID)
	}
	warnSweepCellInventoryBusy(sweep, inventoryBusy)
	return aborted, nil
}

func (s *RelayAssignmentStore) rollBackOneStalledRehome(ctx context.Context, identity AssignmentIdentity, assignmentEpoch, dispatchedBefore int64, abortReason RegionalRehomeAbortReason, disableControl bool, now int64) (bool, error) {
	changed := false
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		attemptRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_attempts
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		migrationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_migrations
             WHERE user_id = ? AND relay_host_id = ? AND assignment_epoch = ?`,
			[]any{identity.UserID, identity.RelayHostID, assignmentEpoch}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if assignment == nil || len(attemptRows) == 0 || len(migrationRows) == 0 {
			return nil
		}
		attempt := attemptRows[0]
		migration := migrationRows[0]
		if optionalSQLInt(attempt, "completed_at") != nil || optionalSQLInt(attempt, "aborted_at") != nil ||
			sqlInt(attempt, "created_at") > dispatchedBefore ||
			optionalSQLInt(migration, "completed_at") != nil || optionalSQLInt(migration, "aborted_at") != nil {
			return nil
		}
		sourceCellID := sqlText(attempt, "source_cell_id")
		targetCellID := sqlText(attempt, "target_cell_id")
		if sqlText(*assignment, "cell_id") != targetCellID || sqlInt(*assignment, "assignment_epoch") != assignmentEpoch {
			return errors.New("regional_rehome_assignment_mismatch")
		}
		leases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if activityUnitsForCell(leases, sourceCellID) > 0 {
			return nil
		}
		targetActive := false
		for _, lease := range leases {
			if sqlText(lease, "cell_id") == targetCellID &&
				sqlText(lease, "activity_kind") == "control" &&
				!strings.HasPrefix(sqlText(lease, "activity_id"), "control-pending:") &&
				sqlInt(lease, "expires_at") > now {
				targetActive = true
				break
			}
		}
		if targetActive {
			return nil
		}
		if err := s.lockControlConnectionReservations(ctx, transaction, identity, CellInventoryLockNoWait); err != nil {
			return err
		}
		cells, err := s.lockCellInventory(ctx, transaction, CellInventoryLockNoWait)
		if err != nil {
			return err
		}
		admission, err := cellAdmissionStates(ctx, transaction)
		if err != nil {
			return err
		}
		var source *database.SqlRow
		for index := range cells {
			if sqlText(cells[index], "cell_id") == sourceCellID {
				source = &cells[index]
				break
			}
		}
		if source == nil || sqlInt(*source, "enabled") != 1 || admission[sourceCellID] != CellAdmissionGeneral {
			return nil
		}
		live, err := s.cellIsLive(ctx, transaction, sourceCellID, now)
		if err != nil {
			return err
		}
		if !live {
			return nil
		}
		for _, activityID := range []string{pendingControlActivityID(assignmentEpoch), migrationActivityID(assignmentEpoch)} {
			if lease := activityLeaseByID(leases, activityID); lease != nil {
				if err := s.removeActivityLease(ctx, transaction, identity, *lease, now); err != nil {
					return err
				}
			}
		}
		if err := s.releaseSupersededControlConnectionReservations(ctx, transaction, identity, targetCellID, assignmentEpoch, now); err != nil {
			return err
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
		if _, err := transaction.Query(ctx,
			`UPDATE relay_region_rehome_attempts
           SET aborted_at = ?, abort_reason = ?, updated_at = ?
           WHERE attempt_id = ?`, []any{now, string(abortReason), now, sqlText(attempt, "attempt_id")}); err != nil {
			return err
		}
		if disableControl {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_region_rehome_control
             SET generation = generation + 1, enabled = 0, updated_at = ?
             WHERE control_id = 'global' AND enabled = 1`, []any{now}); err != nil {
				return err
			}
		}
		changed = true
		return nil
	}, nil)
	return changed, err
}
