package controlleases

// Port of cloud/apps/relay/src/control-leases/control-renewal-statement.ts.

import (
	"errors"
	"sort"
	"strconv"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// AssignmentIdentity is a host identity.
type AssignmentIdentity struct {
	UserID      string
	RelayHostID string
}

// ControlRenewalOutcome is one renewal result.
type ControlRenewalOutcome string

const (
	ControlRenewalRenewed                      ControlRenewalOutcome = "renewed"
	ControlRenewalAssignmentNotFound           ControlRenewalOutcome = "assignment_not_found"
	ControlRenewalActivityCellNotAuthoritative ControlRenewalOutcome = "activity_cell_not_authoritative"
	ControlRenewalControlActivityNotFound      ControlRenewalOutcome = "control_activity_not_found"
	ControlRenewalControlActivityMoved         ControlRenewalOutcome = "control_activity_moved"
	// Contended assignment is retryable, never grounds to close control: next
	// tick is 15s away with a 105s lease.
	ControlRenewalAssignmentLockUnavailable ControlRenewalOutcome = "assignment_lock_unavailable"
	// Decided per row before the statement runs, so one malformed request cannot
	// cost the rest of the batch its renewal.
	ControlRenewalInvalidActivityID     ControlRenewalOutcome = "invalid_activity_id"
	ControlRenewalInvalidActivityExpiry ControlRenewalOutcome = "invalid_activity_expiry"
	ControlRenewalDatabaseError         ControlRenewalOutcome = "database_error"
)

// CONTROL_RENEWAL_STATEMENT_OUTCOMES are outcomes the statement itself can
// report.
var CONTROL_RENEWAL_STATEMENT_OUTCOMES = map[ControlRenewalOutcome]struct{}{
	ControlRenewalRenewed:                      {},
	ControlRenewalAssignmentNotFound:           {},
	ControlRenewalActivityCellNotAuthoritative: {},
	ControlRenewalControlActivityNotFound:      {},
	ControlRenewalControlActivityMoved:         {},
	ControlRenewalAssignmentLockUnavailable:    {},
}

// ControlRenewalRequest is one row to renew.
type ControlRenewalRequest struct {
	Identity   AssignmentIdentity
	ActivityID string
	CellID     string
	ExpiresAt  int64
}

// OrderedControlRenewalRows sorts by (user_id, relay_host_id), the primary key
// of relay_assignments. The same order is repeated as the statement's ORDER BY
// so it holds whether the planner walks the primary-key index or sorts under
// the LockRows node.
func OrderedControlRenewalRows(rows []ControlRenewalRequest) []ControlRenewalRequest {
	ordered := append([]ControlRenewalRequest{}, rows...)
	sort.SliceStable(ordered, func(left, right int) bool {
		if ordered[left].Identity.UserID != ordered[right].Identity.UserID {
			return ordered[left].Identity.UserID < ordered[right].Identity.UserID
		}
		return ordered[left].Identity.RelayHostID < ordered[right].Identity.RelayHostID
	})
	return ordered
}

// CONTROL_RENEWAL_BATCH_SQL renews unnested rows like single-host logic: lock
// assignment, authorize current/forward-source cell, lock lease, extend
// expiries and report. Unlocked present_assignment distinguishes missing
// (close) from SKIP LOCKED (retry).
const CONTROL_RENEWAL_BATCH_SQL = `WITH renewal_input AS MATERIALIZED (
           SELECT
             renewal.ordinality AS row_index,
             renewal.user_id,
             renewal.relay_host_id,
             renewal.activity_id,
             renewal.cell_id,
             renewal.expires_at
           FROM unnest(?::text[], ?::text[], ?::text[], ?::text[], ?::bigint[])
             WITH ORDINALITY AS renewal(
               user_id, relay_host_id, activity_id, cell_id, expires_at, ordinality
             )
         ), present_assignment AS MATERIALIZED (
           SELECT input.row_index
           FROM renewal_input input
           JOIN relay_assignments assignment
             ON assignment.user_id = input.user_id
            AND assignment.relay_host_id = input.relay_host_id
         ), assignment_state AS MATERIALIZED (
           SELECT input.row_index, assignment.cell_id, assignment.assignment_epoch
           FROM renewal_input input
           JOIN relay_assignments assignment
             ON assignment.user_id = input.user_id
            AND assignment.relay_host_id = input.relay_host_id
           ORDER BY assignment.user_id, assignment.relay_host_id
           FOR UPDATE OF assignment SKIP LOCKED
         ), migration_state AS MATERIALIZED (
           SELECT locked.row_index
           FROM assignment_state locked
           JOIN renewal_input input ON input.row_index = locked.row_index
           JOIN relay_assignment_migrations migration
             ON migration.user_id = input.user_id
            AND migration.relay_host_id = input.relay_host_id
            AND migration.source_cell_id = input.cell_id
            AND migration.target_cell_id = locked.cell_id
            AND migration.assignment_epoch = locked.assignment_epoch
            AND migration.completed_at IS NULL AND migration.aborted_at IS NULL
           ORDER BY migration.user_id, migration.relay_host_id
           FOR UPDATE OF migration
         ), authorization_state AS MATERIALIZED (
           SELECT locked.row_index
           FROM assignment_state locked
           JOIN renewal_input input ON input.row_index = locked.row_index
           WHERE locked.cell_id = input.cell_id
              OR EXISTS (
                SELECT 1 FROM migration_state moving
                WHERE moving.row_index = locked.row_index
              )
         ), lease_state AS MATERIALIZED (
           SELECT authorized.row_index, lease.activity_kind, lease.cell_id
           FROM authorization_state authorized
           JOIN renewal_input input ON input.row_index = authorized.row_index
           JOIN relay_assignment_activity_leases lease
             ON lease.user_id = input.user_id
            AND lease.relay_host_id = input.relay_host_id
            AND lease.activity_id = input.activity_id
           ORDER BY lease.user_id, lease.relay_host_id, lease.activity_id
           FOR UPDATE OF lease
         ), renewed_lease AS (
           UPDATE relay_assignment_activity_leases lease
           SET expires_at = GREATEST(lease.expires_at, input.expires_at),
               updated_at = GREATEST(lease.updated_at, ?)
           FROM lease_state state
           JOIN renewal_input input ON input.row_index = state.row_index
           WHERE lease.user_id = input.user_id
             AND lease.relay_host_id = input.relay_host_id
             AND lease.activity_id = input.activity_id
             AND state.activity_kind = 'control' AND state.cell_id = input.cell_id
           RETURNING state.row_index
         ), renewed_assignment AS (
           -- Grouped per host: an UPDATE whose FROM offers a target row more than
           -- once applies one source row and returns one, so two leases on one
           -- host would leave the assignment carrying the wrong expiry. The
           -- aggregate hands it exactly one row, carrying the later expiry.
           UPDATE relay_assignments assignment
           SET lease_expires_at = GREATEST(assignment.lease_expires_at, renewed.expires_at),
               last_activity_at = GREATEST(assignment.last_activity_at, ?)
           FROM (
             SELECT input.user_id, input.relay_host_id, MAX(input.expires_at) AS expires_at
             FROM renewed_lease renewed
             JOIN renewal_input input ON input.row_index = renewed.row_index
             GROUP BY input.user_id, input.relay_host_id
           ) renewed
           WHERE assignment.user_id = renewed.user_id
             AND assignment.relay_host_id = renewed.relay_host_id
           RETURNING renewed.user_id
         )
         SELECT input.row_index, CASE
           WHEN NOT EXISTS (
             SELECT 1 FROM present_assignment present
             WHERE present.row_index = input.row_index
           ) THEN 'assignment_not_found'
           WHEN NOT EXISTS (
             SELECT 1 FROM assignment_state locked WHERE locked.row_index = input.row_index
           ) THEN 'assignment_lock_unavailable'
           WHEN NOT EXISTS (
             SELECT 1 FROM authorization_state authorized
             WHERE authorized.row_index = input.row_index
           ) THEN 'activity_cell_not_authoritative'
           WHEN NOT EXISTS (
             SELECT 1 FROM lease_state state WHERE state.row_index = input.row_index
           ) THEN 'control_activity_not_found'
           WHEN EXISTS (
             SELECT 1 FROM lease_state state
             WHERE state.row_index = input.row_index
               AND (state.activity_kind <> 'control' OR state.cell_id <> input.cell_id)
           ) THEN 'control_activity_moved'
           -- Read from renewed_lease, which has one row per input row. The
           -- assignment update collapses to one row per host, so it cannot answer
           -- for a host that brought two leases to the same batch.
           WHEN EXISTS (
             SELECT 1 FROM renewed_lease renewed
             WHERE renewed.row_index = input.row_index
           ) THEN 'renewed'
           ELSE 'control_activity_not_found'
         END AS outcome
         FROM renewal_input input
         ORDER BY input.row_index`

// ControlRenewalBatchParams builds the statement parameters.
func ControlRenewalBatchParams(rows []ControlRenewalRequest, now int64) []any {
	userIDs := make([]string, len(rows))
	relayHostIDs := make([]string, len(rows))
	activityIDs := make([]string, len(rows))
	cellIDs := make([]string, len(rows))
	expiresAts := make([]int64, len(rows))
	for index, row := range rows {
		userIDs[index] = row.Identity.UserID
		relayHostIDs[index] = row.Identity.RelayHostID
		activityIDs[index] = row.ActivityID
		cellIDs[index] = row.CellID
		expiresAts[index] = row.ExpiresAt
	}
	return []any{userIDs, relayHostIDs, activityIDs, cellIDs, expiresAts, now, now}
}

// ReadControlRenewalOutcomes reads rows ordered by row_index, which is the
// 1-based position in the statement's parameter arrays.
func ReadControlRenewalOutcomes(rows []database.SqlRow, expected int) ([]ControlRenewalOutcome, error) {
	if len(rows) != expected {
		return nil, errors.New("missing_control_renewal_outcome")
	}
	outcomes := make([]ControlRenewalOutcome, len(rows))
	for position, row := range rows {
		rowIndex, ok := rowInteger(row["row_index"])
		if !ok || rowIndex != int64(position+1) {
			return nil, errors.New("misordered_control_renewal_outcome")
		}
		value, ok := row["outcome"].(string)
		if !ok {
			return nil, errors.New("invalid_control_renewal_outcome")
		}
		outcome := ControlRenewalOutcome(value)
		if _, valid := CONTROL_RENEWAL_STATEMENT_OUTCOMES[outcome]; !valid {
			return nil, errors.New("invalid_control_renewal_outcome")
		}
		outcomes[position] = outcome
	}
	return outcomes, nil
}

func rowInteger(value any) (int64, bool) {
	switch typed := value.(type) {
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case float64:
		if typed != float64(int64(typed)) {
			return 0, false
		}
		return int64(typed), true
	case string:
		parsed, err := strconv.ParseInt(typed, 10, 64)
		if err != nil {
			return 0, false
		}
		return parsed, true
	case []byte:
		parsed, err := strconv.ParseInt(string(typed), 10, 64)
		if err != nil {
			return 0, false
		}
		return parsed, true
	}
	return 0, false
}
