package assignment

// Port of startRegionalRehomeCandidate, the target-row reservation, and the
// safety helpers around them.

import (
	"context"
	"sort"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type regionalRehomeCandidateInput struct {
	Identity         AssignmentIdentity
	SourceCellID     string
	AssignmentEpoch  int64
	PreferenceCutoff int64
	CooldownCutoff   int64
	DrainGraceMs     int64
	ProcessSafety    RegionalRehomeSafetySnapshot
	Worker           database.SqlRow
	Now              int64
	Skips            *[]RegionalRehomeCandidateSkip
	IdleRequest      relaycontract.IdleRegionalRehomeRequest
	CohortPercent    int64
	OnSafetyDisabled func(map[string]any)
}

type regionalRehomeCandidateAttempt struct {
	RegionalRehomeAttempt
	TargetReservedUnits int64
}

// RegionalRehomeCandidateSkip records why a candidate was refused.
type RegionalRehomeCandidateSkip struct {
	Reason      string
	CellID      *string
	SQLFailures *int64
	Reconnects  *int64
}

func (s *RelayAssignmentStore) startRegionalRehomeCandidate(ctx context.Context, transaction database.RelayDatabase, input regionalRehomeCandidateInput) (*regionalRehomeCandidateAttempt, error) {
	assignment, err := s.assignmentRow(ctx, transaction, input.Identity, false)
	if err != nil {
		return nil, err
	}
	skip := func(reason string, cellID *string) {
		*input.Skips = append(*input.Skips, RegionalRehomeCandidateSkip{Reason: reason, CellID: cellID})
	}
	if assignment == nil || sqlText(*assignment, "cell_id") != input.SourceCellID ||
		sqlInt(*assignment, "assignment_epoch") != input.AssignmentEpoch {
		skip("candidate_stale", nil)
		return nil, nil
	}
	preferenceRows, err := transaction.QueryLocked(ctx,
		`SELECT * FROM relay_region_decisions
         WHERE user_id = ? AND relay_host_id = ?`,
		[]any{input.Identity.UserID, input.Identity.RelayHostID}, database.RelayLockOptions{})
	if err != nil {
		return nil, err
	}
	if len(preferenceRows) == 0 {
		skip("candidate_stale", nil)
		return nil, nil
	}
	preference := preferenceRows[0]
	if sqlInt(preference, "observed_at") < input.PreferenceCutoff ||
		sqlInt(preference, "expires_at") <= input.Now ||
		sqlText(preference, "outcome") != "conclusive" ||
		sqlInt(preference, "policy_version") != 1 ||
		sqlInt(preference, "assignment_epoch") != input.AssignmentEpoch ||
		optionalSQLText(preference, "preferred_region") == nil ||
		sqlInt(preference, "cohort_bucket") >= input.CohortPercent {
		skip("candidate_stale", nil)
		return nil, nil
	}
	preferredRegionValue, err := relayRegion(preference, "preferred_region")
	if err != nil {
		return nil, err
	}
	activeMigrations, err := transaction.QueryLocked(ctx,
		`SELECT assignment_epoch FROM relay_assignment_migrations
       WHERE user_id = ? AND relay_host_id = ?
         AND completed_at IS NULL AND aborted_at IS NULL`,
		[]any{input.Identity.UserID, input.Identity.RelayHostID}, database.RelayLockOptions{})
	if err != nil {
		return nil, err
	}
	if len(activeMigrations) > 0 {
		skip("candidate_stale", nil)
		return nil, nil
	}
	recentAttempts, err := transaction.Query(ctx,
		`SELECT 1 FROM relay_region_rehome_attempts
       WHERE user_id = ? AND relay_host_id = ? AND created_at > ?
       LIMIT 1`, []any{input.Identity.UserID, input.Identity.RelayHostID, input.CooldownCutoff})
	if err != nil {
		return nil, err
	}
	if len(recentAttempts) > 0 {
		skip("host_cooldown", nil)
		return nil, nil
	}
	activityLeases, err := s.lockAssignmentActivities(ctx, transaction, input.Identity, false)
	if err != nil {
		return nil, err
	}
	if err := assertAssignmentActivityCounts(*assignment, activityLeases, 0); err != nil {
		return nil, err
	}
	if err := s.lockControlConnectionReservations(ctx, transaction, input.Identity, CellInventoryLockNoWait); err != nil {
		return nil, err
	}
	cells, err := transaction.Query(ctx, `SELECT * FROM relay_cells ORDER BY cell_id ASC`, nil)
	if err != nil {
		return nil, err
	}
	admission, err := cellAdmissionStates(ctx, transaction)
	if err != nil {
		return nil, err
	}
	regionRows, err := transaction.Query(ctx, `SELECT cell_id, region FROM relay_cell_regions`, nil)
	if err != nil {
		return nil, err
	}
	regions := make(map[string]relaycontract.RelayRegion, len(regionRows))
	for _, row := range regionRows {
		region, err := relayRegion(row, "region")
		if err != nil {
			return nil, err
		}
		regions[sqlText(row, "cell_id")] = region
	}
	runtimes, err := transaction.Query(ctx, `SELECT * FROM relay_cell_runtime ORDER BY cell_id`, nil)
	if err != nil {
		return nil, err
	}
	capabilities, err := transaction.Query(ctx, `SELECT * FROM relay_cell_capabilities ORDER BY cell_id`, nil)
	if err != nil {
		return nil, err
	}
	safetyRows, err := transaction.Query(ctx, `SELECT * FROM relay_cell_rehome_safety ORDER BY cell_id`, nil)
	if err != nil {
		return nil, err
	}
	find := func(rows []database.SqlRow, cellID string) *database.SqlRow {
		for index := range rows {
			if sqlText(rows[index], "cell_id") == cellID {
				return &rows[index]
			}
		}
		return nil
	}
	var source *database.SqlRow
	for index := range cells {
		if sqlText(cells[index], "cell_id") == input.SourceCellID {
			source = &cells[index]
			break
		}
	}
	sourceRuntime := find(runtimes, input.SourceCellID)
	sourceCapability := find(capabilities, input.SourceCellID)
	sourceSafety := find(safetyRows, input.SourceCellID)
	fleetSafety := regionalRehomeFleetSafetyFromInventory(cells, admission, regions, runtimes, capabilities, safetyRows, input.Now, s.heartbeatTTLMs)
	safetyFailure := regionalRehomeFleetSafetyFailure(input.ProcessSafety, fleetSafety, input.Now)
	if safetyFailure != nil {
		if *safetyFailure == "sql_failures" {
			input.OnSafetyDisabled(nil)
		} else {
			event, err := s.pauseRegionalRehomeForSafety(ctx, transaction, input.Worker, input.Now, *safetyFailure, fleetSafety)
			if err != nil {
				return nil, err
			}
			input.OnSafetyDisabled(event)
		}
		return nil, nil
	}
	if regions[input.SourceCellID] == preferredRegionValue {
		skip("candidate_stale", nil)
		return nil, nil
	}
	if source == nil || sqlInt(*source, "enabled") != 1 ||
		admission[input.SourceCellID] != CellAdmissionGeneral ||
		regions[input.SourceCellID] == "" || sourceRuntime == nil ||
		sqlInt(*sourceRuntime, "ready") != 1 ||
		sqlInt(*sourceRuntime, "last_heartbeat_at") <= input.Now-s.heartbeatTTLMs ||
		sourceCapability == nil ||
		sqlText(*sourceCapability, "cell_incarnation") != sqlText(*sourceRuntime, "cell_incarnation") ||
		sqlInt(*sourceCapability, "regional_rehome_protocol") < 3 ||
		sqlText(*sourceRuntime, "cell_incarnation") != input.IdleRequest.SourceCellIncarnation {
		cellID := input.SourceCellID
		skip("source_ineligible", &cellID)
		return nil, nil
	}
	if !regionalRehomeCellSafetyIsClean(sourceSafety, *sourceRuntime, input.Now) {
		*input.Skips = append(*input.Skips, cellUncleanSkip("source_unclean", input.SourceCellID, sourceSafety))
		return nil, nil
	}
	hostCapabilityRows, err := transaction.Query(ctx,
		`SELECT capability.* FROM relay_control_capabilities capability
       JOIN relay_assignment_activity_leases lease
         ON lease.user_id = capability.user_id AND lease.relay_host_id = capability.relay_host_id
        AND lease.activity_id = capability.activity_id
       WHERE capability.user_id = ? AND capability.relay_host_id = ?
         AND capability.cell_id = ? AND capability.assignment_epoch = ?
         AND capability.cell_incarnation = ? AND capability.idle_regional_rehome = 1
         AND lease.expires_at > ? AND lease.activity_kind = 'control'
       ORDER BY capability.generation DESC LIMIT 1`,
		[]any{input.Identity.UserID, input.Identity.RelayHostID, input.SourceCellID,
			input.AssignmentEpoch, sqlText(*sourceRuntime, "cell_incarnation"), input.Now})
	if err != nil {
		return nil, err
	}
	if len(hostCapabilityRows) == 0 ||
		sqlText(preference, "incumbent_region") != string(regions[input.SourceCellID]) ||
		sqlInt(hostCapabilityRows[0], "generation") != input.IdleRequest.SourceGeneration {
		skip("candidate_stale", nil)
		return nil, nil
	}
	sourceControlActive := false
	for _, lease := range activityLeases {
		if sqlText(lease, "cell_id") == input.SourceCellID &&
			sqlText(lease, "activity_kind") == "control" &&
			!strings.HasPrefix(sqlText(lease, "activity_id"), "control-pending:") &&
			sqlInt(lease, "expires_at") > input.Now &&
			sqlInt(lease, "updated_at") >= sqlInt(*sourceRuntime, "started_at") {
			sourceControlActive = true
			break
		}
	}
	if !sourceControlActive {
		cellID := input.SourceCellID
		skip("source_control_inactive", &cellID)
		return nil, nil
	}
	connectionHeadroom, err := s.connectionHeadroomByCell(ctx, transaction, nil)
	if err != nil {
		return nil, err
	}
	eligibleTargets := make([]database.SqlRow, 0)
	for _, row := range cells {
		cellID := sqlText(row, "cell_id")
		runtime := find(runtimes, cellID)
		capability := find(capabilities, cellID)
		if cellID != input.SourceCellID && sqlInt(row, "enabled") == 1 &&
			admission[cellID] == CellAdmissionGeneral && regions[cellID] == preferredRegionValue &&
			runtime != nil && sqlInt(*runtime, "ready") == 1 &&
			sqlInt(*runtime, "last_heartbeat_at") > input.Now-s.heartbeatTTLMs &&
			capability != nil && sqlText(*capability, "cell_incarnation") == sqlText(*runtime, "cell_incarnation") &&
			sqlInt(*capability, "regional_rehome_protocol") >= 3 &&
			cellID == input.IdleRequest.TargetCellID {
			eligibleTargets = append(eligibleTargets, row)
		}
	}
	targetIsClean := func(row database.SqlRow) bool {
		cellID := sqlText(row, "cell_id")
		runtime := find(runtimes, cellID)
		if runtime == nil {
			return false
		}
		return regionalRehomeCellSafetyIsClean(find(safetyRows, cellID), *runtime, input.Now)
	}
	targetCandidates := make([]database.SqlRow, 0)
	for _, row := range eligibleTargets {
		if !targetIsClean(row) {
			continue
		}
		if value, present := connectionHeadroom[sqlText(row, "cell_id")]; present && !value {
			continue
		}
		targetCandidates = append(targetCandidates, row)
	}
	if len(targetCandidates) == 0 {
		unclean := make([]database.SqlRow, 0)
		for _, row := range eligibleTargets {
			if !targetIsClean(row) {
				unclean = append(unclean, row)
			}
		}
		for _, row := range unclean {
			cellID := sqlText(row, "cell_id")
			*input.Skips = append(*input.Skips, cellUncleanSkip("target_unclean", cellID, find(safetyRows, cellID)))
		}
		if len(unclean) == 0 {
			reason := "no_eligible_target"
			if len(eligibleTargets) > 0 {
				reason = "no_target_headroom"
			}
			skip(reason, nil)
		}
		return nil, nil
	}
	sort.SliceStable(targetCandidates, func(left, right int) bool {
		leftID := sqlText(targetCandidates[left], "cell_id")
		rightID := sqlText(targetCandidates[right], "cell_id")
		leftRuntime := find(runtimes, leftID)
		rightRuntime := find(runtimes, rightID)
		leftLoad := float64(sqlInt(targetCandidates[left], "reserved_requests")+sqlInt(*leftRuntime, "observed_requests")) /
			float64(sqlInt(targetCandidates[left], "capacity_requests"))
		rightLoad := float64(sqlInt(targetCandidates[right], "reserved_requests")+sqlInt(*rightRuntime, "observed_requests")) /
			float64(sqlInt(targetCandidates[right], "capacity_requests"))
		if leftLoad != rightLoad {
			return leftLoad < rightLoad
		}
		return leftID < rightID
	})
	sourceRequestUnits := activityUnitsForCell(activityLeases, input.SourceCellID)
	targetReservedUnits := sourceRequestUnits + 1
	var target *database.SqlRow
	for index := range targetCandidates {
		if sqlInt(targetCandidates[index], "reserved_requests")+targetReservedUnits <= sqlInt(targetCandidates[index], "capacity_requests") {
			target = &targetCandidates[index]
			break
		}
	}
	if target == nil {
		skip("no_target_headroom", nil)
		return nil, nil
	}
	targetCellID := sqlText(*target, "cell_id")
	targetRuntime := find(runtimes, targetCellID)
	if targetRuntime == nil {
		skip("no_target_headroom", nil)
		return nil, nil
	}
	previousEpoch := sqlInt(*assignment, "assignment_epoch")
	assignmentEpoch := previousEpoch + 1
	expiresAt := input.Now + relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs
	if _, err := transaction.Query(ctx,
		`UPDATE relay_assignments SET cell_id = ?, assignment_epoch = ?,
         reserved_controls = reserved_controls + 1,
         migration_leases = migration_leases + 1,
         lease_expires_at = ?, last_activity_at = ?
       WHERE user_id = ? AND relay_host_id = ?`,
		[]any{targetCellID, assignmentEpoch, expiresAt, input.Now, input.Identity.UserID, input.Identity.RelayHostID}); err != nil {
		return nil, err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_assignment_activity_leases
       (user_id, relay_host_id, activity_id, activity_kind, cell_id,
        request_units, expires_at, updated_at)
       VALUES (?, ?, ?, 'control', ?, 1, ?, ?),
              (?, ?, ?, 'migration', ?, ?, ?, ?)`,
		[]any{input.Identity.UserID, input.Identity.RelayHostID, pendingControlActivityID(assignmentEpoch),
			targetCellID, expiresAt, input.Now,
			input.Identity.UserID, input.Identity.RelayHostID, migrationActivityID(assignmentEpoch),
			targetCellID, sourceRequestUnits, expiresAt, input.Now}); err != nil {
		return nil, err
	}
	if err := s.insertControlConnectionReservation(ctx, transaction, input.Identity, targetCellID, assignmentEpoch, expiresAt, input.Now); err != nil {
		return nil, err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_assignment_migrations
       (user_id, relay_host_id, source_cell_id, target_cell_id,
        previous_epoch, assignment_epoch, source_request_units,
        target_reserved_units, expires_at, target_registered_at,
        completed_at, aborted_at, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, ?, ?)`,
		[]any{input.Identity.UserID, input.Identity.RelayHostID, input.SourceCellID,
			targetCellID, previousEpoch, assignmentEpoch, sourceRequestUnits,
			targetReservedUnits, expiresAt, input.Now, input.Now}); err != nil {
		return nil, err
	}
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_assignment_migration_incarnations
       (user_id, relay_host_id, assignment_epoch, source_cell_incarnation,
        target_cell_incarnation)
       VALUES (?, ?, ?, ?, ?)`,
		[]any{input.Identity.UserID, input.Identity.RelayHostID, assignmentEpoch,
			sqlText(*sourceRuntime, "cell_incarnation"), sqlText(*targetRuntime, "cell_incarnation")}); err != nil {
		return nil, err
	}
	attemptID := input.IdleRequest.AttemptID
	if _, err := transaction.Query(ctx,
		`INSERT INTO relay_region_rehome_attempts
       (attempt_id, user_id, relay_host_id, preferred_region,
        source_cell_id, source_cell_incarnation, target_cell_id,
        target_cell_incarnation, previous_epoch, assignment_epoch,
        drain_grace_ms, send_attempts, last_send_attempt_at,
        drain_receipt_at, drain_outcome, completed_at, aborted_at,
        created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, NULL,
         NULL, NULL, NULL, NULL, ?, ?)`,
		[]any{attemptID, input.Identity.UserID, input.Identity.RelayHostID, string(preferredRegionValue),
			input.SourceCellID, sqlText(*sourceRuntime, "cell_incarnation"), targetCellID,
			sqlText(*targetRuntime, "cell_incarnation"), previousEpoch, assignmentEpoch,
			input.DrainGraceMs, input.Now, input.Now}); err != nil {
		return nil, err
	}
	if _, err := transaction.Query(ctx,
		`UPDATE relay_region_rehome_attempts SET source_generation = ? WHERE attempt_id = ?`,
		[]any{input.IdleRequest.SourceGeneration, attemptID}); err != nil {
		return nil, err
	}
	return &regionalRehomeCandidateAttempt{
		RegionalRehomeAttempt: RegionalRehomeAttempt{
			UserID: input.Identity.UserID, RelayHostID: input.Identity.RelayHostID,
			AttemptID: attemptID, PreferredRegion: preferredRegionValue,
			SourceCellID: input.SourceCellID, SourceCellURL: sqlText(*source, "cell_url"),
			SourceCellIncarnation: sqlText(*sourceRuntime, "cell_incarnation"),
			TargetCellID:          targetCellID, TargetCellIncarnation: sqlText(*targetRuntime, "cell_incarnation"),
			PreviousEpoch: previousEpoch, AssignmentEpoch: assignmentEpoch,
			DrainGraceMs: input.DrainGraceMs,
		},
		TargetReservedUnits: targetReservedUnits,
	}, nil
}

type identityAndEpoch struct {
	Identity        AssignmentIdentity
	AssignmentEpoch int64
	CellID          string
	Units           int64
	Now             int64
}

func (s *RelayAssignmentStore) reserveRegionalRehomeTargetRow(ctx context.Context, db database.RelayDatabase, input identityAndEpoch) (RegionalRehomeTargetDeferral, error) {
	lockClause := ""
	if db.Dialect() != "sqlite" {
		lockClause = "FOR UPDATE OF cell, admission NOWAIT"
	}
	rows, err := db.QueryLocked(ctx,
		`WITH target AS (
           SELECT cell.cell_id FROM relay_cells cell
           JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
           WHERE cell.cell_id = ? AND cell.enabled = 1
             AND admission.admission_state = 'general'
           `+lockClause+`
         )
         UPDATE relay_cells SET reserved_requests = reserved_requests + ?, updated_at = ?
         WHERE cell_id IN (SELECT cell_id FROM target)
           AND reserved_requests + ? <= capacity_requests
           AND (
             NOT EXISTS (SELECT 1 FROM relay_cell_connection_limits WHERE cell_id = ?)
             OR EXISTS (
               SELECT 1 FROM relay_cell_connection_limits limits
               JOIN relay_cell_connection_snapshots snapshot ON snapshot.cell_id = limits.cell_id
               JOIN relay_cell_runtime runtime ON runtime.cell_id = limits.cell_id
               WHERE limits.cell_id = ?
                 AND snapshot.snapshot_at > ?
                 AND snapshot.cell_incarnation = runtime.cell_incarnation
                 AND snapshot.enforced_connection_units
                   + (SELECT COUNT(*) FROM relay_control_connection_reservations reservation
                      WHERE reservation.cell_id = limits.cell_id
                        AND reservation.state IN ('reserved', 'late-arrival-debt', 'claimed')
                        AND NOT (reservation.user_id = ? AND reservation.relay_host_id = ?
                          AND reservation.assignment_epoch = ?))
                   + limits.unobserved_bound
                   < `+EffectiveHardCapSQL+` - ?
             )
           )
         RETURNING cell_id`,
		[]any{input.CellID, input.Units, input.Now, input.Units, input.CellID, input.CellID,
			input.Now - s.heartbeatTTLMs, input.Identity.UserID, input.Identity.RelayHostID,
			input.AssignmentEpoch, relaycontract.RELAY_ADMISSION_BUDGETS.ReservedHostControls},
		database.RelayLockOptions{FailIfUnavailable: true, LockClauseInStatement: true,
			MeasureHoldMs: true, HoldSite: database.CellLockHoldRehomeTargetRow})
	if err != nil {
		if isDatabaseLockUnavailable(err) {
			return RegionalRehomeTargetRowBusy, nil
		}
		return "", err
	}
	if len(rows) > 0 {
		return "reserved", nil
	}
	return RegionalRehomeTargetNotAdmitting, nil
}

func (s *RelayAssignmentStore) pauseRegionalRehomeForSafety(ctx context.Context, transaction database.RelayDatabase, worker database.SqlRow, now int64, reason string, fleetSafety RegionalRehomeFleetSafety) (map[string]any, error) {
	event, err := s.disableRegionalRehomeForSafety(ctx, transaction, now, reason, fleetSafety)
	if err != nil {
		return nil, err
	}
	if err := s.incrementRegionalRehomeWorkerFailure(ctx, transaction, worker, now); err != nil {
		return nil, err
	}
	return event, nil
}

func (s *RelayAssignmentStore) disableRegionalRehomeForSafety(ctx context.Context, db database.RelayDatabase, now int64, reason string, fleetSafety RegionalRehomeFleetSafety) (map[string]any, error) {
	rows, err := db.Query(ctx,
		`UPDATE relay_region_rehome_control
       SET generation = generation + 1, enabled = 0, updated_at = ?
       WHERE control_id = 'global' AND enabled = 1
       RETURNING generation`, []any{now})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return map[string]any{
		"event": "orca_relay_regional_rehome_safety_disabled", "reason": reason,
		"controlGeneration": sqlInt(rows[0], "generation"), "now": now,
		"requiredCells": fleetSafety.RequiredCells, "missingCells": fleetSafety.MissingCells,
		"observedAt": fleetSafety.ObservedAt, "sqlFailures": fleetSafety.SQLFailures,
		"reconnects": fleetSafety.Reconnects, "maxReconnects": fleetSafety.MaxReconnects,
		"controlActivityRecoveryFailures": fleetSafety.ControlActivityRecoveryFailures,
		"databasePoolWaiting":             fleetSafety.DatabasePoolWaiting,
		"databasePoolWaitersMax":          fleetSafety.DatabasePoolWaitersMax,
		"databasePoolWaitMsMax":           fleetSafety.DatabasePoolWaitMsMax,
	}, nil
}

func (s *RelayAssignmentStore) markRegionalRehomeDispatchClaimed(ctx context.Context, db database.RelayDatabase, attemptID string, now, intervalMs int64) error {
	if _, err := db.Query(ctx,
		`UPDATE relay_region_rehome_attempts
       SET send_attempts = send_attempts + 1, last_send_attempt_at = ?, updated_at = ?
       WHERE attempt_id = ?`, []any{now, now, attemptID}); err != nil {
		return err
	}
	_, err := db.Query(ctx,
		`UPDATE relay_region_rehome_worker_state
       SET next_dispatch_at = ?, updated_at = ? WHERE worker_id = 'global'`, []any{now + intervalMs, now})
	return err
}

func (s *RelayAssignmentStore) incrementRegionalRehomeWorkerFailure(ctx context.Context, db database.RelayDatabase, worker database.SqlRow, now int64) error {
	failures := sqlInt(worker, "consecutive_failures") + 1
	spent := failures >= regionalRehomeFailureBudget
	pausedUntil := int64(0)
	if spent {
		pausedUntil = now + 5*60_000
	}
	if _, err := db.Query(ctx,
		`UPDATE relay_region_rehome_worker_state
       SET consecutive_failures = ?, paused_until = ?, updated_at = ?
       WHERE worker_id = 'global'`, []any{failures, pausedUntil, now}); err != nil {
		return err
	}
	if !spent {
		return nil
	}
	rows, err := db.Query(ctx,
		`UPDATE relay_region_rehome_control
       SET generation = generation + 1, enabled = 0, updated_at = ?
       WHERE control_id = 'global' AND enabled = 1
       RETURNING generation`, []any{now})
	if err != nil || len(rows) == 0 {
		return err
	}
	warnJSON(map[string]any{
		"event":               "orca_relay_regional_rehome_failure_budget_disabled",
		"controlGeneration":   sqlInt(rows[0], "generation"),
		"consecutiveFailures": failures, "now": now,
	})
	return nil
}

func regionalRehomeCellSafetyIsClean(safety *database.SqlRow, runtime database.SqlRow, now int64) bool {
	if safety == nil {
		return false
	}
	return sqlText(*safety, "cell_incarnation") == sqlText(runtime, "cell_incarnation") &&
		sqlInt(*safety, "observed_at") > now-60_000 &&
		sqlInt(*safety, "sql_failures") <= RegionalRehomeSQLFailuresPerCellLimit &&
		sqlInt(*safety, "reconnects") <= RegionalRehomeReconnectsPerCellLimit &&
		sqlInt(*safety, "control_activity_recovery_failures") == 0 &&
		!RegionalRehomePoolPressure(sqlInt(*safety, "database_pool_waiters_max"), sqlInt(*safety, "database_pool_wait_ms_max"))
}

func cellUncleanSkip(reason string, cellID string, safety *database.SqlRow) RegionalRehomeCandidateSkip {
	skip := RegionalRehomeCandidateSkip{Reason: reason, CellID: &cellID}
	if safety != nil {
		sqlFailures := sqlInt(*safety, "sql_failures")
		reconnects := sqlInt(*safety, "reconnects")
		skip.SQLFailures = &sqlFailures
		skip.Reconnects = &reconnects
	}
	return skip
}

func regionalRehomeFleetSafetyFailure(processSafety RegionalRehomeSafetySnapshot, fleetSafety RegionalRehomeFleetSafety, now int64) *string {
	if fleetSafety.MaxReconnects > RegionalRehomeReconnectsPerCellLimit {
		value := "elevated_reconnects"
		return &value
	}
	return RegionalRehomeSafetyFailure(CombineRegionalRehomeSafety(processSafety, fleetSafety.RegionalRehomeSafetySnapshot), now, fleetSafety.RequiredCells)
}

func regionalRehomeFleetSafetyFromInventory(cells []database.SqlRow, admission map[string]CellAdmissionState, regions map[string]relaycontract.RelayRegion, runtimes, capabilities, safetyRows []database.SqlRow, now, heartbeatTTLMs int64) RegionalRehomeFleetSafety {
	capabilityByCell := make(map[string]database.SqlRow, len(capabilities))
	for _, row := range capabilities {
		capabilityByCell[sqlText(row, "cell_id")] = row
	}
	runtimeByCell := make(map[string]database.SqlRow, len(runtimes))
	for _, row := range runtimes {
		runtimeByCell[sqlText(row, "cell_id")] = row
	}
	safetyByCell := make(map[string]database.SqlRow, len(safetyRows))
	for _, row := range safetyRows {
		safetyByCell[sqlText(row, "cell_id")] = row
	}
	required := make([]database.SqlRow, 0)
	for _, row := range cells {
		cellID := sqlText(row, "cell_id")
		capability, present := capabilityByCell[cellID]
		if sqlInt(row, "enabled") == 1 && admission[cellID] == CellAdmissionGeneral &&
			regions[cellID] != "" && present && sqlInt(capability, "regional_rehome_protocol") >= 1 {
			required = append(required, row)
		}
	}
	valid := make([]database.SqlRow, 0)
	for _, row := range required {
		cellID := sqlText(row, "cell_id")
		runtime, hasRuntime := runtimeByCell[cellID]
		safety, hasSafety := safetyByCell[cellID]
		if !hasRuntime || sqlInt(runtime, "ready") != 1 ||
			sqlInt(runtime, "last_heartbeat_at") <= now-heartbeatTTLMs ||
			!hasSafety || sqlText(safety, "cell_incarnation") != sqlText(runtime, "cell_incarnation") ||
			sqlInt(safety, "observed_at") <= now-60_000 {
			continue
		}
		valid = append(valid, safety)
	}
	missing := int64(0)
	if len(required) == 0 {
		missing = 1
	} else {
		missing = int64(len(required) - len(valid))
	}
	result := RegionalRehomeFleetSafety{RequiredCells: int64(len(required)), MissingCells: missing}
	if missing > 0 {
		result.ObservedAt = 0
	} else if len(valid) > 0 {
		observedAt := sqlInt(valid[0], "observed_at")
		for _, row := range valid[1:] {
			if value := sqlInt(row, "observed_at"); value < observedAt {
				observedAt = value
			}
		}
		result.ObservedAt = observedAt
	}
	for _, row := range valid {
		result.SQLFailures += sqlInt(row, "sql_failures")
		result.Reconnects += sqlInt(row, "reconnects")
		if value := sqlInt(row, "reconnects"); value > result.MaxReconnects {
			result.MaxReconnects = value
		}
		result.ControlActivityRecoveryFailures += sqlInt(row, "control_activity_recovery_failures")
		result.DatabasePoolWaiting = maxInt64(result.DatabasePoolWaiting, sqlInt(row, "database_pool_waiting"))
		result.DatabasePoolWaitersMax = maxInt64(result.DatabasePoolWaitersMax, sqlInt(row, "database_pool_waiters_max"))
		result.DatabasePoolWaitMsMax = maxInt64(result.DatabasePoolWaitMsMax, sqlInt(row, "database_pool_wait_ms_max"))
	}
	return result
}
