package assignment

// Port of heartbeat, regional status, and cell-fence methods.

import (
	"context"
	"errors"
	"strconv"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// RecordCellHeartbeat records a cell heartbeat.
func (s *RelayAssignmentStore) RecordCellHeartbeat(ctx context.Context, input CellHeartbeat) error {
	now := s.now()
	var inclusionWatermark *int64
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		configuredRows, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(configuredRows) == 0 {
			return errors.New("cell_not_found")
		}
		configured := configuredRows[0]
		if sqlText(configured, "cell_url") != input.CellURL {
			return errors.New("cell_origin_mismatch")
		}
		region, err := s.cellRegion(ctx, transaction, input.CellID)
		if err != nil {
			return err
		}
		inputRegion := relaycontract.RELAY_DEFAULT_REGION
		if input.Region != nil {
			inputRegion = *input.Region
		}
		if region != inputRegion {
			return errors.New("cell_region_mismatch")
		}
		currentRows, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(currentRows) > 0 {
			current := currentRows[0]
			sameIncarnation := sqlText(current, "cell_incarnation") == input.CellIncarnation
			if (sameIncarnation && input.StartedAt != sqlInt(current, "started_at")) ||
				(!sameIncarnation && input.StartedAt <= sqlInt(current, "started_at")) {
				return errors.New("stale_cell_incarnation")
			}
		}
		connectionLimit, err := lockCellConnectionLimit(ctx, transaction, input.CellID)
		if err != nil {
			return err
		}
		if connectionLimit != nil {
			reported := reportedHardCapWithinLimit(*connectionLimit, struct {
				ConnectionHardCap         *int64
				ConnectionUnobservedBound *int64
			}{input.ConnectionHardCap, input.ConnectionUnobservedBound})
			if input.TotalConnections == nil || input.InFlightConnections == nil ||
				input.ReservedConnectionUnits == nil || input.EnforcedConnectionUnits == nil ||
				*input.EnforcedConnectionUnits != *input.TotalConnections+*input.InFlightConnections+*input.ReservedConnectionUnits ||
				reported == nil {
				return errors.New("cell_connection_telemetry_mismatch")
			}
			if err := recordReportedHardCap(ctx, transaction, *connectionLimit, input.CellID, *reported); err != nil {
				return err
			}
		} else if input.TotalConnections != nil || input.InFlightConnections != nil ||
			input.ReservedConnectionUnits != nil || input.EnforcedConnectionUnits != nil ||
			input.ConnectionInclusionWatermark != nil || input.ConnectionHardCap != nil ||
			input.ConnectionUnobservedBound != nil {
			return errors.New("cell_connection_limit_not_configured")
		}
		ready := int64(0)
		if input.Ready {
			ready = 1
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_runtime
         (cell_id, cell_url, cell_incarnation, started_at, ready,
          observed_requests, last_heartbeat_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_url = excluded.cell_url,
           cell_incarnation = excluded.cell_incarnation,
           started_at = excluded.started_at,
           ready = excluded.ready,
           observed_requests = excluded.observed_requests,
           last_heartbeat_at = excluded.last_heartbeat_at,
           updated_at = excluded.updated_at`,
			[]any{input.CellID, input.CellURL, input.CellIncarnation, input.StartedAt, ready,
				input.ObservedRequests, now, now}); err != nil {
			return err
		}
		if !s.requireLiveCells {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_cells SET observed_requests = ?, last_heartbeat_at = ?, updated_at = ?
           WHERE cell_id = ?`, []any{input.ObservedRequests, now, now, input.CellID}); err != nil {
				return err
			}
		}
		if connectionLimit != nil {
			snapshotRows, err := transaction.QueryLocked(ctx,
				`SELECT * FROM relay_cell_connection_snapshots WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			previousWatermark := int64(-1)
			if len(snapshotRows) > 0 && sqlText(snapshotRows[0], "cell_incarnation") == input.CellIncarnation {
				previousWatermark = sqlInt(snapshotRows[0], "inclusion_watermark")
			}
			watermark := previousWatermark + 1
			if input.ConnectionInclusionWatermark != nil {
				watermark = *input.ConnectionInclusionWatermark
			}
			if input.ConnectionInclusionWatermark != nil && watermark <= previousWatermark {
				return errors.New("stale_connection_snapshot")
			}
			inclusionWatermark = &watermark
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_cell_connection_runtime
           (cell_id, cell_incarnation, total_connections, in_flight_connections,
            reserved_connection_units, enforced_connection_units, last_heartbeat_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (cell_id) DO UPDATE SET
             cell_incarnation = excluded.cell_incarnation,
             total_connections = excluded.total_connections,
             in_flight_connections = excluded.in_flight_connections,
             reserved_connection_units = excluded.reserved_connection_units,
             enforced_connection_units = excluded.enforced_connection_units,
             last_heartbeat_at = excluded.last_heartbeat_at,
             updated_at = excluded.updated_at`,
				[]any{input.CellID, input.CellIncarnation, *input.TotalConnections, *input.InFlightConnections,
					*input.ReservedConnectionUnits, *input.EnforcedConnectionUnits, now, now}); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx,
				`INSERT INTO relay_cell_connection_snapshots
           (cell_id, cell_incarnation, inclusion_watermark, total_connections,
            in_flight_connections, reserved_connection_units,
            enforced_connection_units, snapshot_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT (cell_id) DO UPDATE SET
             cell_incarnation = excluded.cell_incarnation,
             inclusion_watermark = excluded.inclusion_watermark,
             total_connections = excluded.total_connections,
             in_flight_connections = excluded.in_flight_connections,
             reserved_connection_units = excluded.reserved_connection_units,
             enforced_connection_units = excluded.enforced_connection_units,
             snapshot_at = excluded.snapshot_at`,
				[]any{input.CellID, input.CellIncarnation, watermark, *input.TotalConnections,
					*input.InFlightConnections, *input.ReservedConnectionUnits, *input.EnforcedConnectionUnits, now}); err != nil {
				return err
			}
		}
		if _, err := transaction.Query(ctx, `DELETE FROM relay_cell_fences WHERE cell_id = ?`, []any{input.CellID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx, `DELETE FROM relay_cell_committed_fences WHERE cell_id = ?`, []any{input.CellID}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx, `DELETE FROM relay_cell_legacy_fence_adoptions WHERE cell_id = ?`, []any{input.CellID}); err != nil {
			return err
		}
		return nil
	}, nil)
	if err != nil {
		return err
	}
	if inclusionWatermark != nil {
		return s.releaseHeartbeatConnectionReservationDebt(ctx, input.CellID, input.CellIncarnation, *inclusionWatermark, now)
	}
	return nil
}

// RecordCellRegionalRehomeStatus records capability and safety.
func (s *RelayAssignmentStore) RecordCellRegionalRehomeStatus(ctx context.Context, input CellRegionalRehomeStatus) error {
	now := s.now()
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		runtimeRows, err := transaction.QueryLocked(ctx,
			`SELECT cell_incarnation FROM relay_cell_runtime WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimeRows) == 0 || sqlText(runtimeRows[0], "cell_incarnation") != input.CellIncarnation {
			return errors.New("stale_cell_incarnation")
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_capabilities
         (cell_id, cell_incarnation, regional_rehome_protocol, last_heartbeat_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_incarnation = excluded.cell_incarnation,
           regional_rehome_protocol = excluded.regional_rehome_protocol,
           last_heartbeat_at = excluded.last_heartbeat_at`,
			[]any{input.CellID, input.CellIncarnation, input.RegionalRehomeProtocol, now}); err != nil {
			return err
		}
		safety := input.Safety
		_, err = transaction.Query(ctx,
			`INSERT INTO relay_cell_rehome_safety
         (cell_id, cell_incarnation, observed_at, sql_failures, reconnects,
          control_activity_recovery_failures, database_pool_waiting,
          database_pool_waiters_max, database_pool_wait_ms_max)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_incarnation = excluded.cell_incarnation,
           observed_at = excluded.observed_at,
           sql_failures = excluded.sql_failures,
           reconnects = excluded.reconnects,
           control_activity_recovery_failures =
             excluded.control_activity_recovery_failures,
           database_pool_waiting = excluded.database_pool_waiting,
           database_pool_waiters_max = excluded.database_pool_waiters_max,
           database_pool_wait_ms_max = excluded.database_pool_wait_ms_max`,
			[]any{input.CellID, input.CellIncarnation, safety.ObservedAt, safety.SQLFailures,
				safety.Reconnects, safety.ControlActivityRecoveryFailures, safety.DatabasePoolWaiting,
				safety.DatabasePoolWaitersMax, safety.DatabasePoolWaitMsMax})
		return err
	}, nil)
}

func (s *RelayAssignmentStore) releaseHeartbeatConnectionReservationDebt(ctx context.Context, cellID, cellIncarnation string, inclusionWatermark, now int64) error {
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		runtimeRows, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		snapshotRows, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_connection_snapshots WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimeRows) == 0 || len(snapshotRows) == 0 ||
			sqlText(runtimeRows[0], "cell_incarnation") != cellIncarnation ||
			sqlText(snapshotRows[0], "cell_incarnation") != cellIncarnation ||
			sqlInt(snapshotRows[0], "inclusion_watermark") != inclusionWatermark {
			return nil
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_control_connection_reservations
         SET state = 'released', released_at = ?, updated_at = ?
         WHERE cell_id = ? AND state = 'claimed'
           AND inclusion_watermark IS NOT NULL
           AND inclusion_watermark <= ?`, []any{now, now, cellID, inclusionWatermark}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_control_connection_reservations
         SET state = 'released', released_at = ?, updated_at = ?
         WHERE reservation_id IN (
           SELECT duplicate.reservation_id
           FROM relay_control_connection_reservations duplicate
           WHERE duplicate.cell_id = ?
             AND duplicate.state = 'late-arrival-debt'
             AND duplicate.claim_activity_id IS NULL
             AND duplicate.timeout_at <= ?
             AND EXISTS (
               SELECT 1
               FROM relay_control_connection_reservations retained
               WHERE retained.user_id = duplicate.user_id
                 AND retained.relay_host_id = duplicate.relay_host_id
                 AND retained.assignment_epoch = duplicate.assignment_epoch
                 AND retained.cell_id = duplicate.cell_id
                 AND retained.state = 'late-arrival-debt'
                 AND retained.claim_activity_id IS NULL
                 AND retained.timeout_at <= ?
                 AND (
                   retained.created_at < duplicate.created_at OR
                   (
                     retained.created_at = duplicate.created_at AND
                     retained.reservation_id < duplicate.reservation_id
                   )
                 )
             )
        )`, []any{now, now, cellID, now, now}); err != nil {
			return err
		}
		_, err = transaction.Query(ctx,
			`UPDATE relay_control_connection_reservations
         SET state = 'released', released_at = ?, updated_at = ?
         WHERE cell_id = ? AND state = 'late-arrival-debt'
           AND claim_activity_id IS NULL AND timeout_at <= ?
           AND EXISTS (
             SELECT 1 FROM relay_assignments assignment
             WHERE assignment.user_id =
                 relay_control_connection_reservations.user_id
               AND assignment.relay_host_id =
                 relay_control_connection_reservations.relay_host_id
               AND assignment.assignment_epoch >
                 relay_control_connection_reservations.assignment_epoch
           )
           AND EXISTS (
             SELECT 1 FROM relay_assignment_migrations migration
             WHERE migration.user_id =
                 relay_control_connection_reservations.user_id
               AND migration.relay_host_id =
                 relay_control_connection_reservations.relay_host_id
               AND migration.assignment_epoch =
                 relay_control_connection_reservations.assignment_epoch
               AND migration.target_cell_id =
                 relay_control_connection_reservations.cell_id
               AND migration.aborted_at IS NOT NULL
           )`, []any{now, now, cellID, now})
		return err
	}, nil)
}

// AttestCellFence attests a cell fence.
func (s *RelayAssignmentStore) AttestCellFence(ctx context.Context, cellID, cellIncarnation string) (int64, error) {
	now := s.now()
	var expiresAt int64
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(cells) == 0 {
			return errors.New("cell_not_found")
		}
		if sqlInt(cells[0], "enabled") != 0 {
			return errors.New("cell_fence_admission_enabled")
		}
		runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimes) == 0 || sqlText(runtimes[0], "cell_incarnation") != cellIncarnation ||
			sqlInt(runtimes[0], "last_heartbeat_at") > now-s.heartbeatTTLMs {
			return errors.New("cell_fence_runtime_not_stale")
		}
		expiresAt = now + cellFenceTTLMS
		_, err = transaction.Query(ctx,
			`INSERT INTO relay_cell_fences
         (cell_id, cell_incarnation, attested_at, expires_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_incarnation = excluded.cell_incarnation,
           attested_at = excluded.attested_at,
           expires_at = excluded.expires_at`,
			[]any{cellID, cellIncarnation, now, expiresAt})
		return err
	}, nil)
	return expiresAt, err
}

// AdoptLegacyCellFence adopts a legacy fence.
func (s *RelayAssignmentStore) AdoptLegacyCellFence(ctx context.Context, cellID, cellIncarnation string) (int64, error) {
	now := s.now()
	var expiresAt int64
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(cells) == 0 {
			return errors.New("cell_not_found")
		}
		if sqlInt(cells[0], "enabled") != 0 {
			return errors.New("cell_fence_admission_enabled")
		}
		runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimes) == 0 || sqlText(runtimes[0], "cell_incarnation") != cellIncarnation ||
			sqlInt(runtimes[0], "last_heartbeat_at") > now-s.heartbeatTTLMs {
			return errors.New("cell_fence_runtime_not_stale")
		}
		attempts, err := transaction.QueryLocked(ctx,
			`SELECT attempt_id FROM relay_cell_fence_attempts
           WHERE cell_id = ? ORDER BY created_at DESC LIMIT 1`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(attempts) > 0 {
			return errors.New("legacy_cell_fence_attempt_exists")
		}
		expiresAt = now + cellFenceTTLMS
		_, err = transaction.Query(ctx,
			`INSERT INTO relay_cell_fences
         (cell_id, cell_incarnation, attested_at, expires_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_incarnation = excluded.cell_incarnation,
           attested_at = excluded.attested_at,
           expires_at = excluded.expires_at`,
			[]any{cellID, cellIncarnation, now, expiresAt})
		return err
	}, nil)
	return expiresAt, err
}

// CommitLegacyCellFenceAdoption commits a legacy fence adoption.
func (s *RelayAssignmentStore) CommitLegacyCellFenceAdoption(ctx context.Context, cellID, cellIncarnation string) error {
	now := s.now()
	return s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(cells) == 0 {
			return errors.New("cell_not_found")
		}
		if sqlInt(cells[0], "enabled") != 0 {
			return errors.New("cell_fence_admission_enabled")
		}
		runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		fences, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_fences WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		attempts, err := transaction.QueryLocked(ctx,
			`SELECT attempt_id FROM relay_cell_fence_attempts
           WHERE cell_id = ? ORDER BY created_at DESC LIMIT 1`, []any{cellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(attempts) > 0 {
			return errors.New("legacy_cell_fence_attempt_exists")
		}
		if len(runtimes) == 0 || len(fences) == 0 ||
			sqlText(runtimes[0], "cell_incarnation") != cellIncarnation ||
			sqlText(fences[0], "cell_incarnation") != cellIncarnation ||
			sqlInt(runtimes[0], "last_heartbeat_at") > now-s.heartbeatTTLMs ||
			sqlInt(fences[0], "attested_at") < sqlInt(runtimes[0], "last_heartbeat_at") ||
			sqlInt(fences[0], "expires_at") <= now {
			return errors.New("legacy_cell_fence_not_active")
		}
		_, err = transaction.Query(ctx,
			`INSERT INTO relay_cell_legacy_fence_adoptions
         (cell_id, cell_incarnation, attested_at, expires_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_incarnation = excluded.cell_incarnation,
           attested_at = excluded.attested_at,
           expires_at = excluded.expires_at`,
			[]any{cellID, cellIncarnation, now, sqlInt(fences[0], "expires_at")})
		return err
	}, nil)
}

// PrepareCellFenceAttempt prepares a fence attempt.
func (s *RelayAssignmentStore) PrepareCellFenceAttempt(ctx context.Context, input CellFenceAttemptEvidence) (CellFenceAttempt, error) {
	now := s.now()
	var attempt CellFenceAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		createdAt := now
		cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(cells) == 0 {
			return errors.New("cell_not_found")
		}
		if sqlInt(cells[0], "enabled") != 0 {
			return errors.New("cell_fence_admission_enabled")
		}
		runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimes) == 0 || sqlText(runtimes[0], "cell_incarnation") != input.CellIncarnation {
			return errors.New("cell_fence_runtime_mismatch")
		}
		existingRows, err := transaction.QueryLocked(ctx,
			cellFenceAttemptSelect+`
           WHERE attempts.cell_id = ? ORDER BY attempts.created_at DESC LIMIT 1`,
			[]any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(existingRows) > 0 {
			existing := cellFenceAttemptFromRow(existingRows[0])
			if existing.CompletedAt == nil && existing.AbortedAt == nil {
				if err := assertCellFenceAttemptBase(existingRows[0], input); err != nil {
					return err
				}
				attempt = existing
				return nil
			}
			createdAt = maxInt64(now, existing.CreatedAt+1)
		} else {
			fences, err := transaction.QueryLocked(ctx,
				`SELECT cell_id FROM relay_cell_fences
             WHERE cell_id = ? AND cell_incarnation = ? AND expires_at > ?`,
				[]any{input.CellID, input.CellIncarnation, now}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(fences) > 0 {
				return errors.New("cell_fence_already_attested")
			}
		}
		expiresAt := createdAt + cellFenceAttemptTTLMS
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_fence_attempts
         (attempt_id, environment, cell_id, cell_incarnation, mig_name, instance_group,
          generation_identity, fence_commit, plan_sha256, gce_operation, created_at,
          expires_at, apply_started_at, completed_at, aborted_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, NULL, NULL, NULL)`,
			[]any{input.AttemptID, input.Environment, input.CellID, input.CellIncarnation,
				input.MigName, input.InstanceGroup, input.GenerationIdentity, input.FenceCommit,
				input.PlanSha256, createdAt, expiresAt}); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_fence_plan_bindings
         (attempt_id, plan_object_name, plan_object_generation, var_file_sha256,
          terraform_state_lineage, terraform_state_serial,
          terraform_state_object_generation, terraform_state_object_sha256,
          request_reason)
         VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?)`,
			[]any{input.AttemptID, input.PlanObjectName, input.VarFileSha256,
				input.TerraformStateLineage, input.TerraformStateSerial,
				input.TerraformStateObjectGeneration, input.TerraformStateObjectSha256,
				input.RequestReason}); err != nil {
			return err
		}
		prepared := input
		prepared.PlanObjectGeneration = nil
		attempt = CellFenceAttempt{
			CellFenceAttemptEvidence: prepared,
			CreatedAt:                createdAt,
			ExpiresAt:                expiresAt,
		}
		return nil
	}, nil)
	return attempt, err
}

// BindCellFencePlanGeneration binds a plan generation.
func (s *RelayAssignmentStore) BindCellFencePlanGeneration(ctx context.Context, input CellFenceAttemptEvidence, planObjectGeneration string) (CellFenceAttempt, error) {
	now := s.now()
	var attempt CellFenceAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		row, err := lockedCellFenceAttempt(ctx, transaction, input.AttemptID)
		if err != nil {
			return err
		}
		if err := assertCellFenceAttemptBase(row, input); err != nil {
			return err
		}
		if sqlInt(row, "expires_at") <= now {
			return errors.New("cell_fence_attempt_expired")
		}
		if row["apply_started_at"] != nil {
			return errors.New("cell_fence_apply_already_started")
		}
		if row["completed_at"] != nil || row["aborted_at"] != nil {
			return errors.New("cell_fence_attempt_terminal")
		}
		existing := optionalSQLText(row, "plan_object_generation")
		if existing != nil && *existing != planObjectGeneration {
			return errors.New("cell_fence_plan_generation_mismatch")
		}
		if existing == nil {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_cell_fence_plan_bindings
           SET plan_object_generation = ? WHERE attempt_id = ?`,
				[]any{planObjectGeneration, input.AttemptID}); err != nil {
				return err
			}
			row["plan_object_generation"] = planObjectGeneration
		}
		attempt = cellFenceAttemptFromRow(row)
		return nil
	}, nil)
	return attempt, err
}

// StartCellFenceApply starts an apply invocation.
func (s *RelayAssignmentStore) StartCellFenceApply(ctx context.Context, input CellFenceAttemptEvidence, invocationID, requestReason string) (CellFenceAttempt, CellFenceApplyInvocation, error) {
	now := s.now()
	var attempt CellFenceAttempt
	var invocation CellFenceApplyInvocation
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if requestReason != input.RequestReason+"/"+invocationID {
			return errors.New("cell_fence_invocation_mismatch")
		}
		row, err := lockedCellFenceAttempt(ctx, transaction, input.AttemptID)
		if err != nil {
			return err
		}
		if err := assertActiveCellFenceAttempt(row, input, now); err != nil {
			return err
		}
		existingRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_fence_apply_invocations WHERE invocation_id = ?`,
			[]any{invocationID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(existingRows) > 0 {
			existing := existingRows[0]
			if sqlText(existing, "attempt_id") != input.AttemptID ||
				sqlText(existing, "request_reason") != requestReason {
				return errors.New("cell_fence_invocation_mismatch")
			}
			attempt = cellFenceAttemptFromRow(row)
			invocation = cellFenceInvocationFromRow(existing)
			return nil
		}
		if row["apply_started_at"] == nil {
			if _, err := transaction.Query(ctx,
				`UPDATE relay_cell_fence_attempts SET apply_started_at = ? WHERE attempt_id = ?`,
				[]any{now, input.AttemptID}); err != nil {
				return err
			}
			row["apply_started_at"] = now
		}
		if _, err := transaction.Query(ctx,
			`INSERT INTO relay_cell_fence_apply_invocations
         (invocation_id, attempt_id, request_reason, started_at, gce_operation)
         VALUES (?, ?, ?, ?, NULL)`,
			[]any{invocationID, input.AttemptID, requestReason, now}); err != nil {
			return err
		}
		attempt = cellFenceAttemptFromRow(row)
		invocation = CellFenceApplyInvocation{InvocationID: invocationID, RequestReason: requestReason, StartedAt: now}
		return nil
	}, nil)
	return attempt, invocation, err
}

// RecordCellFenceOperation records a GCE operation.
func (s *RelayAssignmentStore) RecordCellFenceOperation(ctx context.Context, input CellFenceAttemptEvidence, invocationID, requestReason, gceOperation string) (CellFenceAttempt, CellFenceApplyInvocation, error) {
	now := s.now()
	var attempt CellFenceAttempt
	var invocation CellFenceApplyInvocation
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if requestReason != input.RequestReason+"/"+invocationID {
			return errors.New("cell_fence_invocation_mismatch")
		}
		row, err := lockedCellFenceAttempt(ctx, transaction, input.AttemptID)
		if err != nil {
			return err
		}
		if err := assertActiveCellFenceAttempt(row, input, now); err != nil {
			return err
		}
		if row["apply_started_at"] == nil {
			return errors.New("cell_fence_apply_not_started")
		}
		invocationRows, err := transaction.QueryLocked(ctx,
			`SELECT * FROM relay_cell_fence_apply_invocations WHERE invocation_id = ?`,
			[]any{invocationID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(invocationRows) == 0 || sqlText(invocationRows[0], "attempt_id") != input.AttemptID ||
			sqlText(invocationRows[0], "request_reason") != requestReason {
			return errors.New("cell_fence_invocation_mismatch")
		}
		invocationRow := invocationRows[0]
		if existing := optionalSQLText(invocationRow, "gce_operation"); existing != nil && *existing != gceOperation {
			return errors.New("cell_fence_operation_mismatch")
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_fence_apply_invocations
         SET gce_operation = ? WHERE invocation_id = ?`, []any{gceOperation, invocationID}); err != nil {
			return err
		}
		invocationRow["gce_operation"] = gceOperation
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_fence_attempts SET gce_operation = ? WHERE attempt_id = ?`,
			[]any{gceOperation, input.AttemptID}); err != nil {
			return err
		}
		row["gce_operation"] = gceOperation
		attempt = cellFenceAttemptFromRow(row)
		invocation = cellFenceInvocationFromRow(invocationRow)
		return nil
	}, nil)
	return attempt, invocation, err
}

// CellFenceAttempt reads the latest attempt and its invocations.
func (s *RelayAssignmentStore) CellFenceAttempt(ctx context.Context, cellID string) (*CellFenceAttempt, error) {
	rows, err := s.database.Query(ctx,
		cellFenceAttemptSelect+`
       WHERE attempts.cell_id = ? ORDER BY attempts.created_at DESC LIMIT 1`, []any{cellID})
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	attempt := cellFenceAttemptFromRow(rows[0])
	invocations, err := s.database.Query(ctx,
		`SELECT * FROM relay_cell_fence_apply_invocations
       WHERE attempt_id = ? ORDER BY started_at, invocation_id`, []any{attempt.AttemptID})
	if err != nil {
		return nil, err
	}
	for _, row := range invocations {
		attempt.ApplyInvocations = append(attempt.ApplyInvocations, cellFenceInvocationFromRow(row))
	}
	return &attempt, nil
}

// AbortCellFenceAttempt aborts an attempt.
func (s *RelayAssignmentStore) AbortCellFenceAttempt(ctx context.Context, input CellFenceAttemptEvidence) (CellFenceAttempt, error) {
	var attempt CellFenceAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		row, err := lockedCellFenceAttempt(ctx, transaction, input.AttemptID)
		if err != nil {
			return err
		}
		if err := assertCellFenceAttemptBase(row, input); err != nil {
			return err
		}
		if row["completed_at"] != nil {
			return errors.New("cell_fence_attempt_completed")
		}
		if row["aborted_at"] != nil {
			return errors.New("cell_fence_attempt_aborted")
		}
		if row["apply_started_at"] != nil || row["gce_operation"] != nil {
			return errors.New("cell_fence_apply_may_have_started")
		}
		abortedAt := s.now()
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_fence_attempts SET aborted_at = ? WHERE attempt_id = ?`,
			[]any{abortedAt, input.AttemptID}); err != nil {
			return err
		}
		row["aborted_at"] = abortedAt
		attempt = cellFenceAttemptFromRow(row)
		return nil
	}, nil)
	return attempt, err
}

// AttestCellFenceAttempt completes an attempt and attests the fence.
func (s *RelayAssignmentStore) AttestCellFenceAttempt(ctx context.Context, input CellFenceAttemptEvidence, gceOperation string) (int64, CellFenceAttempt, error) {
	now := s.now()
	var expiresAt int64
	var attempt CellFenceAttempt
	err := s.database.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		attemptRow, err := lockedCellFenceAttempt(ctx, transaction, input.AttemptID)
		if err != nil {
			return err
		}
		if err := assertCellFenceAttemptEvidence(attemptRow, input); err != nil {
			return err
		}
		if attemptRow["completed_at"] != nil {
			if optionalSQLText(attemptRow, "gce_operation") == nil || *optionalSQLText(attemptRow, "gce_operation") != gceOperation {
				return errors.New("cell_fence_operation_not_attested")
			}
			cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(cells) == 0 {
				return errors.New("cell_not_found")
			}
			if sqlInt(cells[0], "enabled") != 0 {
				return errors.New("cell_fence_admission_enabled")
			}
			runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
			if err != nil {
				return err
			}
			if len(runtimes) == 0 || sqlText(runtimes[0], "cell_incarnation") != input.CellIncarnation ||
				sqlInt(runtimes[0], "last_heartbeat_at") > now-s.heartbeatTTLMs {
				return errors.New("cell_fence_runtime_not_stale")
			}
			expiresAt = now + cellFenceTTLMS
			if err := s.writeCellFence(ctx, transaction, input.CellID, input.CellIncarnation, now, expiresAt); err != nil {
				return err
			}
			if err := s.recordCommittedCellFence(ctx, transaction, input.CellID, input.CellIncarnation, input.AttemptID, now, expiresAt); err != nil {
				return err
			}
			attempt = cellFenceAttemptFromRow(attemptRow)
			return nil
		}
		if err := assertActiveCellFenceAttempt(attemptRow, input, now); err != nil {
			return err
		}
		if attemptRow["apply_started_at"] == nil || optionalSQLText(attemptRow, "gce_operation") == nil ||
			*optionalSQLText(attemptRow, "gce_operation") != gceOperation {
			return errors.New("cell_fence_operation_not_attested")
		}
		cells, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cells WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(cells) == 0 {
			return errors.New("cell_not_found")
		}
		if sqlInt(cells[0], "enabled") != 0 {
			return errors.New("cell_fence_admission_enabled")
		}
		runtimes, err := transaction.QueryLocked(ctx, `SELECT * FROM relay_cell_runtime WHERE cell_id = ?`, []any{input.CellID}, database.RelayLockOptions{})
		if err != nil {
			return err
		}
		if len(runtimes) == 0 || sqlText(runtimes[0], "cell_incarnation") != input.CellIncarnation ||
			sqlInt(runtimes[0], "last_heartbeat_at") > now-s.heartbeatTTLMs {
			return errors.New("cell_fence_runtime_not_stale")
		}
		expiresAt = now + cellFenceTTLMS
		if err := s.writeCellFence(ctx, transaction, input.CellID, input.CellIncarnation, now, expiresAt); err != nil {
			return err
		}
		if err := s.recordCommittedCellFence(ctx, transaction, input.CellID, input.CellIncarnation, input.AttemptID, now, expiresAt); err != nil {
			return err
		}
		if _, err := transaction.Query(ctx,
			`UPDATE relay_cell_fence_attempts SET completed_at = ? WHERE attempt_id = ?`,
			[]any{now, input.AttemptID}); err != nil {
			return err
		}
		attemptRow["completed_at"] = now
		attempt = cellFenceAttemptFromRow(attemptRow)
		return nil
	}, nil)
	return expiresAt, attempt, err
}

func (s *RelayAssignmentStore) writeCellFence(ctx context.Context, db database.RelayDatabase, cellID, incarnation string, attestedAt, expiresAt int64) error {
	_, err := db.Query(ctx,
		`INSERT INTO relay_cell_fences
         (cell_id, cell_incarnation, attested_at, expires_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (cell_id) DO UPDATE SET
           cell_incarnation = excluded.cell_incarnation,
           attested_at = excluded.attested_at,
           expires_at = excluded.expires_at`,
		[]any{cellID, incarnation, attestedAt, expiresAt})
	return err
}

func (s *RelayAssignmentStore) recordCommittedCellFence(ctx context.Context, db database.RelayDatabase, cellID, incarnation, attemptID string, attestedAt, expiresAt int64) error {
	_, err := db.Query(ctx,
		`INSERT INTO relay_cell_committed_fences
       (cell_id, attempt_id, cell_incarnation, attested_at, expires_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (cell_id) DO UPDATE SET
         attempt_id = excluded.attempt_id,
         cell_incarnation = excluded.cell_incarnation,
         attested_at = excluded.attested_at,
         expires_at = excluded.expires_at`,
		[]any{cellID, attemptID, incarnation, attestedAt, expiresAt})
	return err
}

func (s *RelayAssignmentStore) cellHasCommittedFence(ctx context.Context, db database.RelayDatabase, cellID string, now int64) (bool, error) {
	rows, err := db.Query(ctx,
		`SELECT committed.cell_id
       FROM relay_cell_committed_fences committed
       JOIN relay_cell_fence_attempts attempt
         ON attempt.attempt_id = committed.attempt_id
       JOIN relay_cell_fences fence ON fence.cell_id = committed.cell_id
       JOIN relay_cell_runtime runtime ON runtime.cell_id = committed.cell_id
       JOIN relay_cells cell ON cell.cell_id = committed.cell_id
       WHERE committed.cell_id = ?
         AND attempt.completed_at IS NOT NULL
         AND attempt.aborted_at IS NULL
         AND cell.enabled = 0
         AND committed.cell_incarnation = runtime.cell_incarnation
         AND fence.cell_incarnation = committed.cell_incarnation
         AND committed.attested_at >= runtime.last_heartbeat_at
         AND committed.expires_at > ?
         AND fence.expires_at > ?`, []any{cellID, now, now})
	if err != nil {
		return false, err
	}
	return len(rows) == 1, nil
}

func (s *RelayAssignmentStore) cellHasActiveFence(ctx context.Context, cellID string) (bool, error) {
	rows, err := s.database.Query(ctx,
		`SELECT fence.cell_id FROM relay_cell_fences fence
       JOIN relay_cells cell ON cell.cell_id = fence.cell_id
       JOIN relay_cell_runtime runtime ON runtime.cell_id = fence.cell_id
       WHERE fence.cell_id = ? AND cell.enabled = 0
         AND fence.cell_incarnation = runtime.cell_incarnation
         AND fence.attested_at >= runtime.last_heartbeat_at
         AND fence.expires_at > ?`, []any{cellID, s.now()})
	if err != nil {
		return false, err
	}
	return len(rows) == 1, nil
}

func (s *RelayAssignmentStore) requireCellFence(ctx context.Context, db database.RelayDatabase, cellID string, runtime *database.SqlRow, now int64) error {
	fences, err := db.QueryLocked(ctx, `SELECT * FROM relay_cell_fences WHERE cell_id = ?`, []any{cellID}, database.RelayLockOptions{})
	if err != nil {
		return err
	}
	if len(fences) == 0 || runtime == nil ||
		sqlText(fences[0], "cell_incarnation") != sqlText(*runtime, "cell_incarnation") ||
		sqlInt(fences[0], "attested_at") < sqlInt(*runtime, "last_heartbeat_at") ||
		sqlInt(fences[0], "expires_at") <= now {
		return errors.New("cell_fence_attestation_missing")
	}
	return nil
}

func lockedCellFenceAttempt(ctx context.Context, transaction database.RelayDatabase, attemptID string) (database.SqlRow, error) {
	rows, err := transaction.QueryLocked(ctx, cellFenceAttemptSelect+` WHERE attempts.attempt_id = ?`,
		[]any{attemptID}, database.RelayLockOptions{})
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, errors.New("cell_fence_attempt_not_found")
	}
	return rows[0], nil
}

func cellFenceAttemptFromRow(row database.SqlRow) CellFenceAttempt {
	environment := sqlText(row, "environment")
	return CellFenceAttempt{
		CellFenceAttemptEvidence: CellFenceAttemptEvidence{
			AttemptID: sqlText(row, "attempt_id"), Environment: environment,
			CellID: sqlText(row, "cell_id"), CellIncarnation: sqlText(row, "cell_incarnation"),
			MigName: sqlText(row, "mig_name"), InstanceGroup: sqlText(row, "instance_group"),
			GenerationIdentity: sqlText(row, "generation_identity"), FenceCommit: sqlText(row, "fence_commit"),
			PlanSha256: sqlText(row, "plan_sha256"), PlanObjectName: sqlText(row, "plan_object_name"),
			PlanObjectGeneration:           optionalSQLText(row, "plan_object_generation"),
			VarFileSha256:                  sqlText(row, "var_file_sha256"),
			TerraformStateLineage:          sqlText(row, "terraform_state_lineage"),
			TerraformStateSerial:           sqlInt(row, "terraform_state_serial"),
			TerraformStateObjectGeneration: sqlText(row, "terraform_state_object_generation"),
			TerraformStateObjectSha256:     sqlText(row, "terraform_state_object_sha256"),
			RequestReason:                  sqlText(row, "request_reason"),
		},
		GceOperation:   optionalSQLText(row, "gce_operation"),
		CreatedAt:      sqlInt(row, "created_at"),
		ExpiresAt:      sqlInt(row, "expires_at"),
		ApplyStartedAt: optionalSQLInt(row, "apply_started_at"),
		CompletedAt:    optionalSQLInt(row, "completed_at"),
		AbortedAt:      optionalSQLInt(row, "aborted_at"),
	}
}

func cellFenceInvocationFromRow(row database.SqlRow) CellFenceApplyInvocation {
	return CellFenceApplyInvocation{
		InvocationID: sqlText(row, "invocation_id"), RequestReason: sqlText(row, "request_reason"),
		StartedAt: sqlInt(row, "started_at"), GceOperation: optionalSQLText(row, "gce_operation"),
	}
}

func assertCellFenceAttemptBase(row database.SqlRow, input CellFenceAttemptEvidence) error {
	fields := []struct{ input, column string }{
		{input.AttemptID, "attempt_id"}, {input.Environment, "environment"},
		{input.CellID, "cell_id"}, {input.CellIncarnation, "cell_incarnation"},
		{input.MigName, "mig_name"}, {input.InstanceGroup, "instance_group"},
		{input.GenerationIdentity, "generation_identity"}, {input.FenceCommit, "fence_commit"},
		{input.PlanSha256, "plan_sha256"}, {input.PlanObjectName, "plan_object_name"},
		{input.VarFileSha256, "var_file_sha256"}, {input.TerraformStateLineage, "terraform_state_lineage"},
		{input.TerraformStateObjectGeneration, "terraform_state_object_generation"},
		{input.TerraformStateObjectSha256, "terraform_state_object_sha256"},
		{input.RequestReason, "request_reason"},
	}
	for _, field := range fields {
		if field.input != sqlText(row, field.column) {
			return errors.New("cell_fence_attempt_evidence_mismatch")
		}
	}
	if input.TerraformStateSerial != sqlInt(row, "terraform_state_serial") {
		return errors.New("cell_fence_attempt_evidence_mismatch")
	}
	return nil
}

func assertCellFenceAttemptEvidence(row database.SqlRow, input CellFenceAttemptEvidence) error {
	if err := assertCellFenceAttemptBase(row, input); err != nil {
		return err
	}
	current := optionalSQLText(row, "plan_object_generation")
	if input.PlanObjectGeneration == nil || current == nil || *input.PlanObjectGeneration != *current {
		return errors.New("cell_fence_attempt_evidence_mismatch")
	}
	return nil
}

func assertActiveCellFenceAttempt(row database.SqlRow, input CellFenceAttemptEvidence, now int64) error {
	if err := assertCellFenceAttemptEvidence(row, input); err != nil {
		return err
	}
	if sqlInt(row, "expires_at") <= now && row["apply_started_at"] == nil {
		return errors.New("cell_fence_attempt_expired")
	}
	if row["completed_at"] != nil {
		return errors.New("cell_fence_attempt_completed")
	}
	if row["aborted_at"] != nil {
		return errors.New("cell_fence_attempt_aborted")
	}
	return nil
}

var _ = strconv.Itoa
var _ = relaycontract.RELAY_DEFAULT_REGION
