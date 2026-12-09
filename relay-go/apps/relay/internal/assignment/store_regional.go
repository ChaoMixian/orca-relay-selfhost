package assignment

// Port of regional rehome control/selection/commit methods.

import (
	"context"
	"errors"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// SelectIdleRegionalRehomeCandidates selects candidates for the poller.
func (s *RelayAssignmentStore) SelectIdleRegionalRehomeCandidates(ctx context.Context, processSafety *RegionalRehomeSafetySnapshot) ([]IdleRegionalRehomeCandidate, error) {
	now := s.now()
	gated := func(gate RegionalRehomePollGate) ([]IdleRegionalRehomeCandidate, error) {
		s.regionalRehomePollTelemetry.Record(RegionalRehomePollRecord{Now: now, Gate: gate, Candidates: 0})
		return []IdleRegionalRehomeCandidate{}, nil
	}
	if processSafety == nil {
		return gated(RegionalRehomePollProcessSafetyUnavailable)
	}
	if s.regionalRehomeCohortPercent == 0 {
		return gated(RegionalRehomePollCohortZero)
	}
	controls, err := s.database.Query(ctx,
		`SELECT enabled, not_before, preference_max_age_ms, host_cooldown_ms
       FROM relay_region_rehome_control WHERE control_id = 'global'`, nil)
	if err != nil {
		return nil, err
	}
	if len(controls) == 0 || sqlInt(controls[0], "enabled") != 1 || sqlInt(controls[0], "not_before") > now {
		return gated(RegionalRehomePollControlClosed)
	}
	control := controls[0]
	workers, err := s.database.Query(ctx,
		`SELECT paused_until, next_dispatch_at FROM relay_region_rehome_worker_state
       WHERE worker_id = 'global'`, nil)
	if err != nil {
		return nil, err
	}
	if len(workers) > 0 && (sqlInt(workers[0], "paused_until") > now || sqlInt(workers[0], "next_dispatch_at") > now) {
		return gated(RegionalRehomePollBudgetClosed)
	}
	fleetSafety, err := s.readRegionalRehomeFleetSafety(ctx, s.database, now)
	if err != nil {
		return nil, err
	}
	combined := CombineRegionalRehomeSafety(*processSafety, fleetSafety.RegionalRehomeSafetySnapshot)
	s.regionalMutex.Lock()
	breach := NextRegionalRehomeSQLFailuresBreach(s.regionalRehomeSQLFailuresBreach, combined.SQLFailures, now)
	s.regionalRehomeSQLFailuresBreach = breach
	s.regionalMutex.Unlock()
	if breach != nil && RegionalRehomeSQLFailuresSustained(breach) {
		event, err := s.disableRegionalRehomeForSafety(ctx, s.database, now, "sql_failures", fleetSafety)
		if err != nil {
			return nil, err
		}
		if event != nil {
			event["sustainedMs"] = now - breach.Since
			warnJSON(event)
		}
		s.regionalMutex.Lock()
		s.regionalRehomeSQLFailuresBreach = nil
		s.regionalMutex.Unlock()
		return gated(RegionalRehomePollFleetSafety)
	}
	if regionalRehomeFleetSafetyFailure(*processSafety, fleetSafety, now) != nil {
		return gated(RegionalRehomePollFleetSafety)
	}
	startedAt := performanceNow()
	headroom, err := s.connectionHeadroomByCell(ctx, s.database, nil)
	if err != nil {
		return nil, err
	}
	s.regionalMutex.Lock()
	cursor := s.idleRegionalCandidateCursor
	s.regionalMutex.Unlock()
	selection, err := SelectIdleRegionalRehomes(ctx, IdleRehomeSelectionInput{
		Database: s.database, Now: now, HeartbeatTTLMs: s.heartbeatTTLMs,
		CohortPercent:      s.regionalRehomeCohortPercent,
		PreferenceMaxAgeMs: sqlInt(control, "preference_max_age_ms"),
		HostCooldownMs:     sqlInt(control, "host_cooldown_ms"),
		Cursor:             cursor, DirectorRegion: s.regionalRehomeDirectorRegion,
		ConnectionHeadroom: headroom, CellIsClean: regionalRehomeCellSafetyIsClean,
	})
	if err != nil {
		return nil, err
	}
	s.regionalMutex.Lock()
	s.idleRegionalCandidateCursor = selection.Cursor
	s.regionalMutex.Unlock()
	selectionMs := performanceNow() - startedAt
	s.regionalRehomePollTelemetry.Record(RegionalRehomePollRecord{
		Now: now, Gate: RegionalRehomePollOpen, Candidates: int64(len(selection.Candidates)),
		SelectionMs: &selectionMs, SkippedOffRegionSourceCells: selection.SkippedOffRegionSourceCells,
	})
	reserveCells, err := s.ReserveModeCells(ctx, s.database)
	if err != nil {
		return nil, err
	}
	if reserveCells == nil {
		return []IdleRegionalRehomeCandidate{}, nil
	}
	filtered := make([]IdleRegionalRehomeCandidate, 0, len(selection.Candidates))
	for _, candidate := range selection.Candidates {
		if reserveCells[candidate.SourceCellID] || reserveCells[candidate.TargetCellID] ||
			candidate.SourceCellID == EdgeCellID || candidate.TargetCellID == EdgeCellID {
			continue
		}
		filtered = append(filtered, candidate)
	}
	return filtered, nil
}

type RegionalRehomeTargetDeferral string

const (
	RegionalRehomeTargetNotAdmitting RegionalRehomeTargetDeferral = "target-not-admitting"
	RegionalRehomeTargetRowBusy      RegionalRehomeTargetDeferral = "target-row-busy"
)

type regionalRehomeTargetDeferred struct{}

func (e *regionalRehomeTargetDeferred) Error() string { return "regional_rehome_target_deferred" }

// CommitIdleRegionalRehome commits one idle regional rehome.
func (s *RelayAssignmentStore) CommitIdleRegionalRehome(ctx context.Context, request relaycontract.IdleRegionalRehomeRequest, processSafety *RegionalRehomeSafetySnapshot, cohortPercent int64) (relaycontract.IdleRegionalRehomeCommit, error) {
	prior, err := s.ReconcileIdleRegionalRehome(ctx, request)
	if err != nil {
		return relaycontract.IdleRegionalRehomeCommit{}, err
	}
	if prior != "not-committed" {
		outcome := relaycontract.IdleRegionalRehomeOutcome(prior)
		return relaycontract.IdleRegionalRehomeCommit{Outcome: outcome}, nil
	}
	if processSafety == nil {
		reason := relaycontract.IdleRegionalRehomeDeferDirectorSafetyStale
		return relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}, nil
	}
	if cohortPercent <= 0 || cohortPercent > 100 {
		reason := relaycontract.IdleRegionalRehomeDeferCohortClosed
		return relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}, nil
	}
	var safetyDisable map[string]any
	safetyPaused := false
	var targetDeferral *RegionalRehomeTargetDeferral
	result := relaycontract.IdleRegionalRehomeCommit{}
	err = s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		safetyDisable = nil
		safetyPaused = false
		targetDeferral = nil
		now := s.now()
		controlRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_control WHERE control_id = 'global'`,
			nil, database.RelayLockOptions{FailIfUnavailable: true})
		if err != nil {
			return err
		}
		if len(controlRows) == 0 || sqlInt(controlRows[0], "enabled") != 1 || sqlInt(controlRows[0], "not_before") > now {
			reason := relaycontract.IdleRegionalRehomeDeferControlClosed
			result = relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}
			return nil
		}
		control := controlRows[0]
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_region_rehome_worker_state
         (worker_id, next_dispatch_at, paused_until, consecutive_failures, updated_at)
         VALUES ('global', 0, 0, 0, ?) ON CONFLICT (worker_id) DO NOTHING`, []any{now}); err != nil {
			return err
		}
		workerRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_worker_state WHERE worker_id = 'global'`,
			nil, database.RelayLockOptions{FailIfUnavailable: true})
		if err != nil {
			return err
		}
		if len(workerRows) == 0 {
			return errors.New("regional_rehome_worker_missing")
		}
		worker := workerRows[0]
		if sqlInt(worker, "paused_until") > now || sqlInt(worker, "next_dispatch_at") > now {
			reason := relaycontract.IdleRegionalRehomeDeferBudgetClosed
			result = relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}
			return nil
		}
		openRows, err := transaction.Query(ctx,
			`SELECT COUNT(*) AS count FROM relay_assignment_migrations
         WHERE completed_at IS NULL AND aborted_at IS NULL`, nil)
		if err != nil {
			return err
		}
		if len(openRows) > 0 && sqlInt(openRows[0], "count") >= RegionalRehomeConcurrentLimit {
			reason := relaycontract.IdleRegionalRehomeDeferConcurrencyLimit
			result = relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}
			return nil
		}
		skips := make([]RegionalRehomeCandidateSkip, 0)
		attempt, err := s.startRegionalRehomeCandidate(ctx, transaction, regionalRehomeCandidateInput{
			Identity:     AssignmentIdentity{UserID: request.UserID, RelayHostID: request.RelayHostID},
			SourceCellID: request.SourceCellID, AssignmentEpoch: request.SourceAssignmentEpoch,
			PreferenceCutoff: now - sqlInt(control, "preference_max_age_ms"),
			CooldownCutoff:   now - sqlInt(control, "host_cooldown_ms"),
			DrainGraceMs:     0, ProcessSafety: *processSafety, Worker: worker, Now: now,
			Skips: &skips, IdleRequest: request, CohortPercent: cohortPercent,
			OnSafetyDisabled: func(event map[string]any) {
				safetyDisable = event
				safetyPaused = true
			},
		})
		if err != nil {
			return err
		}
		if attempt == nil {
			reason := relaycontract.IdleRegionalRehomeDeferCandidateIneligible
			if safetyPaused {
				reason = relaycontract.IdleRegionalRehomeDeferFleetSafety
			}
			result = relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}
			return nil
		}
		rate := sqlInt(control, "rate_per_minute")
		interval := int64(60_000)
		if rate > 0 {
			interval = 60_000 / rate
			if 60_000%rate != 0 {
				interval++
			}
		}
		if err := s.markRegionalRehomeDispatchClaimed(ctx, transaction, request.AttemptID, now, interval); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_region_rehome_attempts SET drain_receipt_at = ?, drain_outcome = 'accepted'
         WHERE attempt_id = ?`, []any{now, request.AttemptID}); err != nil {
			return err
		}
		target, err := s.reserveRegionalRehomeTargetRow(ctx, transaction, identityAndEpoch{
			Identity:        AssignmentIdentity{UserID: request.UserID, RelayHostID: request.RelayHostID},
			AssignmentEpoch: attempt.AssignmentEpoch, CellID: attempt.TargetCellID,
			Units: attempt.TargetReservedUnits, Now: now,
		})
		if err != nil {
			return err
		}
		if target != "reserved" {
			value := target
			targetDeferral = &value
			return &regionalRehomeTargetDeferred{}
		}
		result = relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeCommitted}
		return nil
	}, nil)
	if err != nil {
		var deferred *regionalRehomeTargetDeferred
		if !errors.As(err, &deferred) {
			return relaycontract.IdleRegionalRehomeCommit{}, err
		}
		cause := any(nil)
		if targetDeferral != nil {
			cause = string(*targetDeferral)
		}
		warnJSON(map[string]any{
			"event": "orca_relay_idle_rehome_target_deferred", "attemptId": request.AttemptID,
			"targetCellId": request.TargetCellID, "cause": cause,
		})
		reason := relaycontract.IdleRegionalRehomeDeferCandidateIneligible
		return relaycontract.IdleRegionalRehomeCommit{Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred, Reason: &reason}, nil
	}
	if safetyDisable != nil {
		warnJSON(safetyDisable)
	}
	return result, nil
}

// ReconcileIdleRegionalRehome classifies a repeated commit.
func (s *RelayAssignmentStore) ReconcileIdleRegionalRehome(ctx context.Context, request relaycontract.IdleRegionalRehomeRequest) (string, error) {
	result := ""
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, AssignmentIdentity{UserID: request.UserID, RelayHostID: request.RelayHostID}, false)
		if err != nil {
			return err
		}
		attempts, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_attempts WHERE attempt_id = ?`,
			[]any{request.AttemptID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(attempts) > 0 {
			attempt := attempts[0]
			if sqlText(attempt, "user_id") == request.UserID &&
				sqlText(attempt, "relay_host_id") == request.RelayHostID &&
				sqlText(attempt, "source_cell_id") == request.SourceCellID &&
				sqlText(attempt, "source_cell_incarnation") == request.SourceCellIncarnation &&
				sqlInt(attempt, "previous_epoch") == request.SourceAssignmentEpoch &&
				sqlInt(attempt, "source_generation") == request.SourceGeneration &&
				sqlText(attempt, "target_cell_id") == request.TargetCellID &&
				optionalSQLInt(attempt, "aborted_at") == nil {
				result = "committed"
			} else {
				result = "stale"
			}
			return nil
		}
		if assignment == nil || sqlText(*assignment, "cell_id") != request.SourceCellID ||
			sqlInt(*assignment, "assignment_epoch") != request.SourceAssignmentEpoch {
			result = "stale"
			return nil
		}
		controls, err := transaction.Query(ctx,
			`SELECT capability.generation, capability.cell_incarnation
         FROM relay_control_capabilities capability
         JOIN relay_assignment_activity_leases lease
           ON lease.user_id = capability.user_id AND lease.relay_host_id = capability.relay_host_id
          AND lease.activity_id = capability.activity_id
         WHERE capability.user_id = ? AND capability.relay_host_id = ?
           AND capability.cell_id = ? AND capability.assignment_epoch = ?
           AND lease.activity_kind = 'control' AND lease.expires_at > ?
         ORDER BY capability.generation DESC LIMIT 1`,
			[]any{request.UserID, request.RelayHostID, request.SourceCellID, request.SourceAssignmentEpoch, s.now()})
		if err != nil {
			return err
		}
		if len(controls) > 0 && sqlInt(controls[0], "generation") == request.SourceGeneration &&
			sqlText(controls[0], "cell_incarnation") == request.SourceCellIncarnation {
			result = "not-committed"
		} else {
			result = "stale"
		}
		return nil
	}, nil)
	return result, err
}

// PreviewRegionalRehomeEligibility previews eligibility.
func (s *RelayAssignmentStore) PreviewRegionalRehomeEligibility(ctx context.Context, processSafety *RegionalRehomeSafetySnapshot) (RegionCorrectionPreview, error) {
	now := s.now()
	fleetSafety, err := s.readRegionalRehomeFleetSafety(ctx, s.database, now)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	var globalFailure *string
	if processSafety == nil {
		value := "process-safety-unavailable"
		globalFailure = &value
	} else {
		globalFailure = regionalRehomeFleetSafetyFailure(*processSafety, fleetSafety, now)
	}
	headroom, err := s.connectionHeadroomByCell(ctx, s.database, nil)
	if err != nil {
		return RegionCorrectionPreview{}, err
	}
	return PreviewRegionalRehomeEligibility(ctx, PreviewRegionalRehomeEligibilityInput{
		Database: s.database, Now: now, HeartbeatTTLMs: s.heartbeatTTLMs,
		CohortPercent: s.regionalRehomeCohortPercent, GlobalSafetyFailure: globalFailure,
		DirectorRegion: s.regionalRehomeDirectorRegion, ConnectionHeadroom: headroom,
		CellIsClean: regionalRehomeCellSafetyIsClean,
	})
}

// InspectRegionalRehomeControl returns the control row.
func (s *RelayAssignmentStore) InspectRegionalRehomeControl(ctx context.Context) (RegionalRehomeControl, error) {
	now := s.now()
	var control RegionalRehomeControl
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.initializeRegionalRehomeControl(ctx, transaction, now); err != nil {
			return err
		}
		rows, err := transaction.Query(ctx,
			`SELECT * FROM relay_region_rehome_control WHERE control_id = 'global'`, nil)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			return errors.New("regional_rehome_control_missing")
		}
		control = regionalRehomeControlFromRow(rows[0])
		return nil
	}, nil)
	return control, err
}

// ApplyRegionalRehomeControl updates the control row.
func (s *RelayAssignmentStore) ApplyRegionalRehomeControl(ctx context.Context, input ApplyRegionalRehomeControlInput) (RegionalRehomeControl, error) {
	if input.ExpectedGeneration < 0 {
		return RegionalRehomeControl{}, errors.New("invalid_regional_rehome_generation")
	}
	if input.NotBefore < 0 {
		return RegionalRehomeControl{}, errors.New("invalid_regional_rehome_not_before")
	}
	if input.RatePerMinute < 1 || input.RatePerMinute > 120 {
		return RegionalRehomeControl{}, errors.New("invalid_regional_rehome_rate")
	}
	if input.PreferenceMaxAgeMs < 60_000 || input.PreferenceMaxAgeMs > 30*24*60*60_000 {
		return RegionalRehomeControl{}, errors.New("invalid_regional_rehome_preference_age")
	}
	if input.HostCooldownMs < 60_000 || input.HostCooldownMs > 30*24*60*60_000 {
		return RegionalRehomeControl{}, errors.New("invalid_regional_rehome_host_cooldown")
	}
	if input.DrainGraceMs < 60_000 || input.DrainGraceMs > 60*60_000 {
		return RegionalRehomeControl{}, errors.New("invalid_regional_rehome_drain_grace")
	}
	now := s.now()
	var control RegionalRehomeControl
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if err := s.initializeRegionalRehomeControl(ctx, transaction, now); err != nil {
			return err
		}
		currentRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_region_rehome_control WHERE control_id = 'global'`, nil, database.RelayLockOptions{})
		if err != nil || len(currentRows) == 0 {
			return err
		}
		current := currentRows[0]
		if sqlInt(current, "generation") != input.ExpectedGeneration {
			return errors.New("regional_rehome_generation_mismatch")
		}
		if input.Enabled && input.NotBefore < sqlInt(current, "observation_started_at")+regionalRehomeObservationMS {
			return errors.New("regional_rehome_observation_window_incomplete")
		}
		enabled := int64(0)
		if input.Enabled {
			enabled = 1
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_region_rehome_control
         SET generation = generation + 1, enabled = ?, not_before = ?,
             rate_per_minute = ?, preference_max_age_ms = ?, host_cooldown_ms = ?,
             drain_grace_ms = ?, updated_at = ?
         WHERE control_id = 'global'`,
			[]any{enabled, input.NotBefore, input.RatePerMinute, input.PreferenceMaxAgeMs,
				input.HostCooldownMs, input.DrainGraceMs, now}); err != nil {
			return err
		}
		if input.Enabled {
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_region_rehome_worker_state
           (worker_id, next_dispatch_at, paused_until, consecutive_failures, updated_at)
           VALUES ('global', 0, 0, 0, ?)
           ON CONFLICT (worker_id) DO UPDATE
             SET paused_until = 0, consecutive_failures = 0,
                 updated_at = excluded.updated_at`, []any{now}); err != nil {
				return err
			}
		}
		rows, err := transaction.Query(ctx,
			`SELECT * FROM relay_region_rehome_control WHERE control_id = 'global'`, nil)
		if err != nil || len(rows) == 0 {
			return err
		}
		control = regionalRehomeControlFromRow(rows[0])
		return nil
	}, nil)
	return control, err
}

// ApplyRegionalRehomeControlInput is the control update.
type ApplyRegionalRehomeControlInput struct {
	ExpectedGeneration int64
	Enabled            bool
	NotBefore          int64
	RatePerMinute      int64
	PreferenceMaxAgeMs int64
	HostCooldownMs     int64
	DrainGraceMs       int64
}

// DisableRegionalRehomeControl disables the operator switch.
func (s *RelayAssignmentStore) DisableRegionalRehomeControl(ctx context.Context) (bool, error) {
	rows, err := s.database.Query(ctx,
		`UPDATE relay_region_rehome_control
       SET generation = generation + 1, enabled = 0, updated_at = ?
       WHERE control_id = 'global' AND enabled = 1`, []any{s.now()})
	if err != nil {
		return false, err
	}
	return changesOf(rows) == 1, nil
}

func (s *RelayAssignmentStore) initializeRegionalRehomeControl(ctx context.Context, db database.RelayDatabase, now int64) error {
	_, err := db.Query(ctx,
		`INSERT INTO relay_region_rehome_control
       (control_id, generation, enabled, observation_started_at, not_before,
        rate_per_minute, preference_max_age_ms, host_cooldown_ms, drain_grace_ms,
        updated_at)
       VALUES ('global', 0, 0, ?, 0, 10, ?, ?, ?, ?)
       ON CONFLICT (control_id) DO NOTHING`,
		[]any{now, 24 * 60 * 60_000, database.RegionalRehomeDefaultHostCooldownMS, 60 * 60_000, now})
	return err
}

// RegionalRehomeFleetSafety reads fleet safety.
func (s *RelayAssignmentStore) RegionalRehomeFleetSafety(ctx context.Context) (RegionalRehomeFleetSafety, error) {
	return s.readRegionalRehomeFleetSafety(ctx, s.database, s.now())
}

func (s *RelayAssignmentStore) readRegionalRehomeFleetSafety(ctx context.Context, db database.RelayDatabase, now int64) (RegionalRehomeFleetSafety, error) {
	rows, err := db.Query(ctx,
		`SELECT runtime.ready, runtime.last_heartbeat_at,
              safety.cell_id AS safety_cell_id, safety.observed_at,
              safety.sql_failures, safety.reconnects,
              safety.control_activity_recovery_failures,
              safety.database_pool_waiting, safety.database_pool_waiters_max,
              safety.database_pool_wait_ms_max
       FROM relay_cells cell
       JOIN relay_cell_admission admission ON admission.cell_id = cell.cell_id
       JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
       LEFT JOIN relay_cell_runtime runtime ON runtime.cell_id = cell.cell_id
       LEFT JOIN relay_cell_capabilities capability ON capability.cell_id = cell.cell_id
       LEFT JOIN relay_cell_rehome_safety safety
         ON safety.cell_id = runtime.cell_id
        AND safety.cell_incarnation = runtime.cell_incarnation
       WHERE cell.enabled = 1 AND admission.admission_state = 'general'
         AND capability.regional_rehome_protocol >= 1`, nil)
	if err != nil {
		return RegionalRehomeFleetSafety{}, err
	}
	valid := make([]database.SqlRow, 0)
	for _, row := range rows {
		safetyCellID := optionalSQLText(row, "safety_cell_id")
		heartbeat := optionalSQLInt(row, "last_heartbeat_at")
		if sqlInt(row, "ready") != 1 || heartbeat == nil || *heartbeat <= now-s.heartbeatTTLMs ||
			safetyCellID == nil || sqlInt(row, "observed_at") <= now-60_000 {
			continue
		}
		valid = append(valid, row)
	}
	missingCells := int64(0)
	if len(rows) == 0 {
		missingCells = 1
	} else {
		missingCells = int64(len(rows) - len(valid))
	}
	result := RegionalRehomeFleetSafety{RequiredCells: int64(len(rows)), MissingCells: missingCells}
	if missingCells > 0 {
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
	return result, nil
}

func regionalRehomeControlFromRow(row database.SqlRow) RegionalRehomeControl {
	return RegionalRehomeControl{
		Generation: sqlInt(row, "generation"), Enabled: sqlInt(row, "enabled") == 1,
		ObservationStartedAt: sqlInt(row, "observation_started_at"), NotBefore: sqlInt(row, "not_before"),
		RatePerMinute: sqlInt(row, "rate_per_minute"), PreferenceMaxAgeMs: sqlInt(row, "preference_max_age_ms"),
		HostCooldownMs: sqlInt(row, "host_cooldown_ms"), DrainGraceMs: sqlInt(row, "drain_grace_ms"),
	}
}
