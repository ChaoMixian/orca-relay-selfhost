package assignment

// Port of activity, control-renewal, and region-correction store methods.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// ChangeActivity applies a ±1 counter change.
func (s *RelayAssignmentStore) ChangeActivity(ctx context.Context, identity AssignmentIdentity, kind AssignmentActivityKind, delta int64) error {
	return s.activityQueue.Run(ctx, identity, func() error {
		column, present := activityColumn[kind]
		if !present {
			return errors.New("invalid_activity_kind")
		}
		now := s.now()
		return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
			rows, err := transaction.QueryLocked(ctx,
				`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
				[]any{identity.UserID, identity.RelayHostID}, database.RelayLockOptions{})
			if err != nil || len(rows) == 0 {
				return err
			}
			row := rows[0]
			before := sqlInt(row, column)
			after := before + delta
			if after < 0 {
				after = 0
			}
			if _, err := transaction.Query(ctx,
				`UPDATE relay_assignments SET `+column+` = ?, lease_expires_at = ?, last_activity_at = ?
           WHERE user_id = ? AND relay_host_id = ?`,
				[]any{after, now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs, now, identity.UserID, identity.RelayHostID}); err != nil {
				return err
			}
			requestDelta := activityRequestUnits[kind] * (after - before)
			if requestDelta != 0 {
				return s.adjustCellReservationAtomically(ctx, transaction, sqlText(row, "cell_id"), requestDelta)
			}
			return nil
		}, nil)
	})
}

// AcquireActivity acquires or renews one lease.
func (s *RelayAssignmentStore) AcquireActivity(ctx context.Context, identity AssignmentIdentity, input AcquireActivityInput) error {
	if err := validateActivityID(input.ActivityID); err != nil {
		return err
	}
	return s.activityQueue.Run(ctx, identity, func() error {
		now := s.now()
		return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
			assignment, err := s.assignmentRow(ctx, transaction, identity, false)
			if err != nil {
				return err
			}
			if assignment == nil {
				return errors.New("assignment_not_found")
			}
			assignmentCellID := sqlText(*assignment, "cell_id")
			if input.CellID != assignmentCellID {
				migrationRows, err := transaction.QueryLocked(ctx,
					`SELECT assignment_epoch FROM relay_assignment_migrations
               WHERE user_id = ? AND relay_host_id = ?
                 AND source_cell_id = ? AND target_cell_id = ?
                 AND assignment_epoch = ?
                 AND completed_at IS NULL AND aborted_at IS NULL`,
					[]any{identity.UserID, identity.RelayHostID, input.CellID, assignmentCellID,
						sqlInt(*assignment, "assignment_epoch")}, database.RelayLockOptions{})
				if err != nil {
					return err
				}
				if len(migrationRows) == 0 {
					return errors.New("activity_cell_not_authoritative")
				}
			}
			activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
			if err != nil {
				return err
			}
			existing := activityLeaseByID(activityLeases, input.ActivityID)
			expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
			if input.ExpiresAt != nil {
				expiresAt = *input.ExpiresAt
			}
			if expiresAt < 0 || expiresAt > maxSafeInteger || expiresAt <= now {
				return errors.New("invalid_activity_expiry")
			}
			if existing != nil && sqlText(*existing, "activity_kind") == string(input.Kind) &&
				sqlText(*existing, "cell_id") == input.CellID {
				if _, err := transaction.Query(ctx,
					`UPDATE relay_assignment_activity_leases SET expires_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
					[]any{expiresAt, now, identity.UserID, identity.RelayHostID, input.ActivityID}); err != nil {
					return err
				}
				return s.touchAssignment(ctx, transaction, identity, expiresAt, now)
			}
			units := activityRequestUnits[input.Kind]
			if existing != nil {
				if _, err := s.lockCellRows(ctx, transaction, []string{sqlText(*existing, "cell_id"), input.CellID}, CellInventoryLockRequest, nil); err != nil {
					return err
				}
				if err := s.removeActivityLease(ctx, transaction, identity, *existing, now); err != nil {
					return err
				}
				if err := s.adjustCellReservationAtomically(ctx, transaction, input.CellID, units); err != nil {
					return err
				}
			}
			if err := s.adjustActivityCount(ctx, transaction, identity, input.Kind, 1, expiresAt, now); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_assignment_activity_leases
           (user_id, relay_host_id, activity_id, activity_kind, cell_id,
            request_units, expires_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				[]any{identity.UserID, identity.RelayHostID, input.ActivityID, string(input.Kind),
					input.CellID, units, expiresAt, now}); err != nil {
				return err
			}
			if existing == nil {
				return s.commitCellReservationAtomically(ctx, transaction, input.CellID, units)
			}
			return nil
		}, nil)
	})
}

// AcquireActivityInput is acquire's input.
type AcquireActivityInput struct {
	ActivityID string
	Kind       AssignmentActivityKind
	CellID     string
	ExpiresAt  *int64
}

// ReleaseActivity releases one lease.
func (s *RelayAssignmentStore) ReleaseActivity(ctx context.Context, identity AssignmentIdentity, activityID string) (bool, error) {
	if err := validateActivityID(activityID); err != nil {
		return false, err
	}
	released := false
	err := s.activityQueue.Run(ctx, identity, func() error {
		now := s.now()
		return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
			if _, err := s.assignmentRow(ctx, transaction, identity, false); err != nil {
				return err
			}
			activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
			if err != nil {
				return err
			}
			existing := activityLeaseByID(activityLeases, activityID)
			if existing == nil {
				return nil
			}
			if _, err := transaction.Query(ctx,
				`DELETE FROM relay_assignment_activity_leases
           WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
				[]any{identity.UserID, identity.RelayHostID, activityID}); err != nil {
				return err
			}
			kind, err := activityKindOf(*existing)
			if err != nil {
				return err
			}
			if err := s.adjustActivityCount(ctx, transaction, identity, kind, -1, now, now); err != nil {
				return err
			}
			if err := s.commitCellReservationAtomically(ctx, transaction, sqlText(*existing, "cell_id"), -sqlInt(*existing, "request_units")); err != nil {
				return err
			}
			released = true
			return nil
		}, nil)
	})
	return released, err
}

// ActivateControl activates a control lease.
func (s *RelayAssignmentStore) ActivateControl(ctx context.Context, identity AssignmentIdentity, input ControlActivationInput) (string, error) {
	result, err := s.activateControlOnce(ctx, identity, input, false)
	return result.ActivityID, err
}

// ActivateControlDeferringCell activates and returns the deferred reservation delta.
func (s *RelayAssignmentStore) ActivateControlDeferringCell(ctx context.Context, identity AssignmentIdentity, input ControlActivationInput) (ControlActivationResult, error) {
	return s.activateControlOnce(ctx, identity, input, true)
}

// ControlActivationInput is activation's input.
type ControlActivationInput struct {
	CellID                       string
	AssignmentEpoch              int64
	Generation                   int64
	IdleRegionalRehome           bool
	CellIncarnation              *string
	ConnectionInclusionWatermark *int64
}

// ControlActivationResult is activation's result.
type ControlActivationResult struct {
	ActivityID       string
	ReservationDelta int64
}

// CommitCellReservationDelta writes an unguarded cell reservation delta.
func (s *RelayAssignmentStore) CommitCellReservationDelta(ctx context.Context, cellID string, delta int64) error {
	if delta == 0 {
		return nil
	}
	_, err := s.database.Query(ctx,
		`UPDATE relay_cells SET reserved_requests =
         CASE WHEN reserved_requests + ? < 0 THEN 0 ELSE reserved_requests + ? END,
         updated_at = ?
       WHERE cell_id = ?`, []any{delta, delta, s.now(), cellID})
	return err
}

func (s *RelayAssignmentStore) activateControlOnce(ctx context.Context, identity AssignmentIdentity, input ControlActivationInput, deferCell bool) (ControlActivationResult, error) {
	activityID := fmt.Sprintf("control:%s:%d", input.CellID, input.Generation)
	if err := validateActivityID(activityID); err != nil {
		return ControlActivationResult{}, err
	}
	var result ControlActivationResult
	err := s.activityQueue.Run(ctx, identity, func() error {
		now := s.now()
		return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
			assignment, err := s.assignmentRow(ctx, transaction, identity, false)
			if err != nil {
				return err
			}
			if assignment == nil || sqlText(*assignment, "cell_id") != input.CellID ||
				sqlInt(*assignment, "assignment_epoch") != input.AssignmentEpoch {
				return errors.New("wrong_assignment")
			}
			expiresAt := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs
			activityLeases, err := s.lockAssignmentActivities(ctx, transaction, identity, false)
			if err != nil {
				return err
			}
			existing := activityLeaseByID(activityLeases, activityID)
			pendingID := pendingControlActivityID(input.AssignmentEpoch)
			pending := activityLeaseByID(activityLeases, pendingID)
			retainedActivityID := activityID
			if existing == nil && pending != nil && sqlText(*pending, "cell_id") == input.CellID {
				retainedActivityID = pendingID
			}
			removed, err := s.removeSupersededSameCellControls(ctx, transaction, identity, activityLeases, input.CellID, retainedActivityID, now)
			if err != nil {
				return err
			}
			reservationDelta := -removed
			if existing != nil {
				if _, err := transaction.Query(ctx,
					`UPDATE relay_assignment_activity_leases SET expires_at = ?, updated_at = ?
             WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
					[]any{expiresAt, now, identity.UserID, identity.RelayHostID, activityID}); err != nil {
					return err
				}
				if err := s.touchAssignment(ctx, transaction, identity, expiresAt, now); err != nil {
					return err
				}
			} else if pending != nil && sqlText(*pending, "cell_id") == input.CellID {
				if _, err := transaction.Query(ctx,
					`UPDATE relay_assignment_activity_leases
               SET activity_id = ?, expires_at = ?, updated_at = ?
               WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
					[]any{activityID, expiresAt, now, identity.UserID, identity.RelayHostID, pendingID}); err != nil {
					return err
				}
				if err := s.touchAssignment(ctx, transaction, identity, expiresAt, now); err != nil {
					return err
				}
			} else {
				reservationDelta += activityRequestUnits[ActivityControl]
				if err := s.adjustActivityCount(ctx, transaction, identity, ActivityControl, 1, expiresAt, now); err != nil {
					return err
				}
				if _, err := transaction.Query(ctx,
					`INSERT INTO relay_assignment_activity_leases
               (user_id, relay_host_id, activity_id, activity_kind, cell_id,
                request_units, expires_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
					[]any{identity.UserID, identity.RelayHostID, activityID, "control",
						input.CellID, 1, expiresAt, now}); err != nil {
					return err
				}
			}
			if err := s.claimControlConnectionReservation(ctx, transaction, identity, input.CellID, input.AssignmentEpoch, activityID, input.ConnectionInclusionWatermark, now); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`DELETE FROM relay_control_capabilities WHERE user_id = ? AND relay_host_id = ?
           AND NOT EXISTS (SELECT 1 FROM relay_assignment_activity_leases lease
             WHERE lease.user_id = relay_control_capabilities.user_id
               AND lease.relay_host_id = relay_control_capabilities.relay_host_id
               AND lease.activity_id = relay_control_capabilities.activity_id)`,
				[]any{identity.UserID, identity.RelayHostID}); err != nil {
				return err
			}
			cellIncarnation := ""
			if input.CellIncarnation != nil {
				cellIncarnation = *input.CellIncarnation
			}
			idleRehome := int64(0)
			if input.IdleRegionalRehome && input.CellIncarnation != nil {
				idleRehome = 1
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_control_capabilities
           (user_id, relay_host_id, activity_id, cell_id, cell_incarnation, assignment_epoch, generation, finish_existing, idle_regional_rehome)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (user_id, relay_host_id, activity_id) DO UPDATE SET
             cell_incarnation = excluded.cell_incarnation, assignment_epoch = excluded.assignment_epoch,
             generation = excluded.generation, finish_existing = excluded.finish_existing, idle_regional_rehome = excluded.idle_regional_rehome`,
				[]any{identity.UserID, identity.RelayHostID, activityID, input.CellID, cellIncarnation,
					input.AssignmentEpoch, input.Generation, 0, idleRehome}); err != nil {
				return err
			}
			if reservationDelta != 0 && !deferCell {
				if err := s.commitCellReservationAtomically(ctx, transaction, input.CellID, reservationDelta); err != nil {
					return err
				}
			}
			result = ControlActivationResult{ActivityID: activityID}
			if deferCell {
				result.ReservationDelta = reservationDelta
			}
			return nil
		}, nil)
	})
	return result, err
}

// RenewControlActivity renews one control lease, throwing the outcome.
func (s *RelayAssignmentStore) RenewControlActivity(ctx context.Context, identity AssignmentIdentity, input RenewControlInput) error {
	if err := validateActivityID(input.ActivityID); err != nil {
		return err
	}
	now := s.now()
	if !controlRenewalExpiryIsValid(input.ExpiresAt, now) {
		return errors.New("invalid_activity_expiry")
	}
	startedAt := performanceNow()
	outcome := ControlRenewalDatabaseError
	defer func() {
		if s.recordControlRenewal != nil {
			s.recordControlRenewal(performanceNow()-startedAt, outcome)
		}
	}()
	request := ControlRenewalRequest{Identity: identity, ActivityID: input.ActivityID, CellID: input.CellID, ExpiresAt: input.ExpiresAt}
	var err error
	outcome, err = s.renewOneControlActivity(ctx, request, now, "general")
	if err != nil {
		outcome = controlRenewalOutcomeOfError(err)
		return err
	}
	if outcome != ControlRenewalRenewed {
		return errors.New(string(outcome))
	}
	return nil
}

// RenewControlInput is renewal's input.
type RenewControlInput struct {
	ActivityID string
	CellID     string
	ExpiresAt  int64
}

// RenewControlActivities renews a batch, one outcome per input row.
func (s *RelayAssignmentStore) RenewControlActivities(ctx context.Context, rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error) {
	now := s.now()
	outcomes := make([]ControlRenewalOutcome, len(rows))
	accepted := make([]ControlRenewalRequest, 0, len(rows))
	indexes := make([]int, 0, len(rows))
	for index, row := range rows {
		if rejection := controlRenewalRejection(row, now); rejection != "" {
			outcomes[index] = rejection
			continue
		}
		accepted = append(accepted, row)
		indexes = append(indexes, index)
	}
	startedAt := performanceNow()
	defer func() {
		if s.recordControlRenewal == nil {
			return
		}
		duration := performanceNow() - startedAt
		for _, outcome := range outcomes {
			s.recordControlRenewal(duration, outcome)
		}
	}()
	if len(accepted) == 0 {
		return outcomes, nil
	}
	results, err := s.executeControlRenewals(ctx, accepted, now)
	if err != nil {
		if len(rows) == 1 {
			outcomes[indexes[0]] = controlRenewalOutcomeOfError(err)
			return outcomes, err
		}
		results = make([]ControlRenewalOutcome, len(accepted))
		for index := range results {
			results[index] = ControlRenewalDatabaseError
		}
	}
	for position, index := range indexes {
		if position < len(results) {
			outcomes[index] = results[position]
		}
	}
	return outcomes, nil
}

func (s *RelayAssignmentStore) executeControlRenewals(ctx context.Context, rows []ControlRenewalRequest, now int64) ([]ControlRenewalOutcome, error) {
	if len(rows) == 1 {
		outcome, err := s.renewOneControlActivity(ctx, rows[0], now, "priority")
		return []ControlRenewalOutcome{outcome}, err
	}
	if s.database.Dialect() != "postgres" {
		outcomes := make([]ControlRenewalOutcome, 0, len(rows))
		for _, row := range rows {
			outcome, err := s.renewOneControlActivity(ctx, row, now, "general")
			if err != nil {
				outcome = ControlRenewalDatabaseError
			}
			outcomes = append(outcomes, outcome)
		}
		return outcomes, nil
	}
	ordered := OrderedControlRenewalRows(rows)
	outcomes := make([]ControlRenewalOutcome, len(rows))
	queryRows, err := s.priorityQuery(ctx, ControlRenewalBatchSQL, ControlRenewalBatchParams(ordered, now))
	if err == nil {
		parsed, parseErr := ReadControlRenewalOutcomes(queryRows, len(ordered))
		if parseErr == nil {
			for position := range ordered {
				outcomes[position] = parsed[position]
			}
			return outcomes, nil
		}
		err = parseErr
	}
	warnJSON(map[string]any{
		"event":   "orca_relay_control_renewal_batch_failed",
		"rows":    len(ordered),
		"message": err.Error(),
	})
	if database.IsPostgresPoolConnectFailure(err) || database.IsPostgresReadTimeout(err) {
		for index := range outcomes {
			outcomes[index] = ControlRenewalDatabaseError
		}
		return outcomes, nil
	}
	type renewalResult struct {
		index   int
		outcome ControlRenewalOutcome
	}
	results := make(chan renewalResult, len(ordered))
	for index, row := range ordered {
		go func(index int, row ControlRenewalRequest) {
			outcome, err := s.renewOneControlActivity(ctx, row, now, "general")
			if err != nil {
				outcome = ControlRenewalDatabaseError
			}
			results <- renewalResult{index: index, outcome: outcome}
		}(index, row)
	}
	for range ordered {
		result := <-results
		outcomes[result.index] = result.outcome
	}
	return outcomes, nil
}

func (s *RelayAssignmentStore) priorityQuery(ctx context.Context, sqlTextValue string, params []any) ([]database.SqlRow, error) {
	return s.database.QueryPriority(ctx, sqlTextValue, params)
}

func (s *RelayAssignmentStore) renewOneControlActivity(ctx context.Context, row ControlRenewalRequest, now int64, lane string) (ControlRenewalOutcome, error) {
	if s.database.Dialect() == "postgres" {
		params := ControlRenewalBatchParams([]ControlRenewalRequest{row}, now)
		var rows []database.SqlRow
		var err error
		if lane == "priority" {
			rows, err = s.priorityQuery(ctx, ControlRenewalBatchSQL, params)
		} else {
			rows, err = s.database.Query(ctx, ControlRenewalBatchSQL, params)
		}
		if err != nil {
			return "", err
		}
		outcomes, err := ReadControlRenewalOutcomes(rows, 1)
		if err != nil {
			return "", err
		}
		return outcomes[0], nil
	}
	outcome, err := s.renewTransactionalControlActivity(ctx, row.Identity, row, now)
	if err != nil {
		if ControlRenewalStatementOutcomes[ControlRenewalOutcome(err.Error())] {
			return ControlRenewalOutcome(err.Error()), nil
		}
		return "", err
	}
	return outcome, nil
}

func (s *RelayAssignmentStore) renewTransactionalControlActivity(ctx context.Context, identity AssignmentIdentity, input ControlRenewalRequest, now int64) (ControlRenewalOutcome, error) {
	var outcome ControlRenewalOutcome
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		assignment, err := s.assignmentRow(ctx, transaction, identity, false)
		if err != nil {
			return err
		}
		if assignment == nil {
			outcome = ControlRenewalAssignmentNotFound
			return nil
		}
		assignmentCellID := sqlText(*assignment, "cell_id")
		if input.CellID != assignmentCellID {
			migrations, err := transaction.QueryLocked(ctx,
				`SELECT assignment_epoch FROM relay_assignment_migrations
             WHERE user_id = ? AND relay_host_id = ?
               AND source_cell_id = ? AND target_cell_id = ?
               AND assignment_epoch = ?
               AND completed_at IS NULL AND aborted_at IS NULL`,
				[]any{identity.UserID, identity.RelayHostID, input.CellID, assignmentCellID,
					sqlInt(*assignment, "assignment_epoch")}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(migrations) == 0 {
				outcome = ControlRenewalActivityCellNotAuthoritative
				return nil
			}
		}
		leases, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_assignment_activity_leases
           WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
			[]any{identity.UserID, identity.RelayHostID, input.ActivityID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(leases) == 0 {
			outcome = ControlRenewalControlActivityNotFound
			return nil
		}
		lease := leases[0]
		if sqlText(lease, "activity_kind") != "control" || sqlText(lease, "cell_id") != input.CellID {
			outcome = ControlRenewalControlActivityMoved
			return nil
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignment_activity_leases SET
           expires_at = CASE WHEN expires_at > ? THEN expires_at ELSE ? END,
           updated_at = CASE WHEN updated_at > ? THEN updated_at ELSE ? END
         WHERE user_id = ? AND relay_host_id = ? AND activity_id = ?`,
			[]any{input.ExpiresAt, input.ExpiresAt, now, now, identity.UserID, identity.RelayHostID, input.ActivityID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_assignments SET
           lease_expires_at = CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
           last_activity_at = CASE WHEN last_activity_at > ? THEN last_activity_at ELSE ? END
         WHERE user_id = ? AND relay_host_id = ?`,
			[]any{input.ExpiresAt, input.ExpiresAt, now, now, identity.UserID, identity.RelayHostID}); err != nil {
			return err
		}
		outcome = ControlRenewalRenewed
		return nil
	}, nil)
	return outcome, err
}

func controlRenewalExpiryIsValid(expiresAt, now int64) bool {
	maximum := now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs + relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs*2
	return expiresAt > 0 && expiresAt <= maximum && expiresAt > now
}

func controlRenewalOutcomeOfError(err error) ControlRenewalOutcome {
	if err == nil {
		return ControlRenewalDatabaseError
	}
	outcome := ControlRenewalOutcome(err.Error())
	if ControlRenewalStatementOutcomes[outcome] {
		return outcome
	}
	return ControlRenewalDatabaseError
}

func controlRenewalRejection(row ControlRenewalRequest, now int64) ControlRenewalOutcome {
	if err := validateActivityID(row.ActivityID); err != nil {
		return ControlRenewalInvalidActivityID
	}
	if !controlRenewalExpiryIsValid(row.ExpiresAt, now) {
		return ControlRenewalInvalidActivityExpiry
	}
	return ""
}

// ExchangeRegionCorrection handles a region correction request.
func (s *RelayAssignmentStore) ExchangeRegionCorrection(ctx context.Context, identity AssignmentIdentity, request relaycontract.RegionCorrectionRequest, assignmentEpoch int64) (relaycontract.RegionCorrectionResponse, error) {
	return ExchangeRegionCorrection(ctx, s.database, identity, request, assignmentEpoch, s.now())
}

// RegionCorrectionOutcomes reads grouped regional outcomes.
func (s *RelayAssignmentStore) RegionCorrectionOutcomes(ctx context.Context) ([]RegionCorrectionOutcomeRow, error) {
	return ReadRegionCorrectionOutcomes(ctx, s.database, s.now())
}

// PreviewRegionCorrection groups decisions by reason.
func (s *RelayAssignmentStore) PreviewRegionCorrection(ctx context.Context) (map[string]int64, error) {
	return PreviewRegionCorrection(ctx, s.database, s.now())
}

// RegionRehomeSwitch reads the operator switch.
func (s *RelayAssignmentStore) RegionRehomeSwitch(ctx context.Context) (*ReserveRehomeSwitchState, error) {
	rows, err := s.database.Query(ctx,
		`SELECT enabled, not_before FROM relay_region_rehome_control WHERE control_id = 'global'`, nil)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &ReserveRehomeSwitchState{Enabled: sqlInt(rows[0], "enabled") == 1, NotBefore: sqlInt(rows[0], "not_before")}, nil
}

var _ = time.Now
