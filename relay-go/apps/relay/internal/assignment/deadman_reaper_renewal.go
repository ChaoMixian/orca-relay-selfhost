package assignment

// Port of cloud/apps/relay/src/cell/reservations/cell-dead-man-trip-slot.ts,
// credentials/heap-window-reaper.ts, and control-leases/control-renewal-statement.ts.

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

const DeadManSlotHoldMS int64 = 10 * 60_000

// DeadManTripInput is the claim input.
type DeadManTripInput struct {
	CellID          string
	CellIncarnation string
	Slots           int64
	Now             int64
}

// ClaimDeadManTripSlot claims a dead-man trip slot.
func ClaimDeadManTripSlot(ctx context.Context, db database.RelayDatabase, input DeadManTripInput) (bool, error) {
	var claimed bool
	var err error
	err = db.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
		if transaction.Dialect() == "postgres" {
			lockRows, err := transaction.Query(ctx,
				`SELECT pg_try_advisory_xact_lock(hashtext('orca-relay'), hashtext('dead-man-trip-slots')) AS locked`, nil)
			if err != nil {
				return err
			}
			locked := false
			if len(lockRows) > 0 {
				switch value := lockRows[0]["locked"].(type) {
				case bool:
					locked = value
				case string:
					locked = value == "true" || value == "t"
				case int64:
					locked = value != 0
				}
			}
			if !locked {
				claimed = false
				return nil
			}
		}
		claimed, err = database.CommitWithFinalWrite(ctx, transaction,
			`INSERT INTO relay_cell_admit_effective (cell_id, cell_incarnation, mode, updated_at)
       SELECT ?, ?, 'db', ?
       WHERE (
         SELECT count(*) FROM relay_cell_admit_effective e
         JOIN relay_cell_admit_modes m ON m.cell_id = e.cell_id AND m.admit_mode = 'reserve'
         WHERE e.mode = 'db' AND e.cell_id <> ? AND e.updated_at > ?
       ) < ?
       ON CONFLICT (cell_id) DO UPDATE SET
         cell_incarnation = excluded.cell_incarnation,
         mode = excluded.mode,
         updated_at = excluded.updated_at
       RETURNING cell_id`,
			[]any{input.CellID, input.CellIncarnation, input.Now, input.CellID, input.Now - DeadManSlotHoldMS, input.Slots})
		return err
	}, nil)
	return claimed, err
}

// HeapWindowReapBudget bounds one reap tick.
type HeapWindowReapBudget struct {
	PagesPerStatement int
	MaxPagesPerTick   int
	MaxRowsPerTick    int64
	BudgetMs          int64
}

// HeapWindowReaper deletes retained rows in bounded TID windows.
type HeapWindowReaper struct {
	table     string
	predicate string
	budget    HeapWindowReapBudget
	random    func() float64
	clock     func() float64
	nextPage  *int64
}

// NewHeapWindowReaper constructs a reaper.
func NewHeapWindowReaper(table, predicate string, budget HeapWindowReapBudget) *HeapWindowReaper {
	return &HeapWindowReaper{
		table: table, predicate: predicate, budget: budget,
		random: rand.Float64,
		clock:  func() float64 { return float64(time.Since(processStart)) / float64(time.Millisecond) },
	}
}

// Reap runs one bounded reap tick.
func (r *HeapWindowReaper) Reap(ctx context.Context, db database.RelayDatabase, params []any) (int64, error) {
	if db.Dialect() != "postgres" {
		rows, err := db.Query(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (
             SELECT rowid FROM %s WHERE %s
             LIMIT %d
           )`, r.table, r.table, r.predicate, r.budget.MaxRowsPerTick), params)
		if err != nil {
			return 0, err
		}
		return changesOf(rows), nil
	}
	pages, err := heapPages(ctx, db, r.table)
	if err != nil {
		return 0, err
	}
	if pages == 0 {
		return 0, nil
	}
	page := int64(math.Floor(r.random() * float64(pages)))
	if r.nextPage != nil {
		page = *r.nextPage
	}
	startedAt := r.clock()
	var scanned, deleted int64
	for scanned < int64(r.budget.MaxPagesPerTick) &&
		deleted < r.budget.MaxRowsPerTick &&
		r.clock()-startedAt < float64(r.budget.BudgetMs) {
		if page >= pages {
			page = 0
		}
		end := minInt64(page+int64(r.budget.PagesPerStatement), pages)
		batchParams := make([]any, 0, 2+len(params))
		batchParams = append(batchParams, fmt.Sprintf("(%d,0)", page), fmt.Sprintf("(%d,0)", end))
		batchParams = append(batchParams, params...)
		rows, err := db.Query(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE ctid = ANY(ARRAY(
             SELECT ctid FROM %s
             WHERE ctid >= CAST(? AS tid) AND ctid < CAST(? AS tid) AND %s
             FOR UPDATE SKIP LOCKED
           ))`, r.table, r.table, r.predicate), batchParams)
		if err != nil {
			return 0, err
		}
		deleted += changesOf(rows)
		scanned += end - page
		page = end
	}
	r.nextPage = &page
	return deleted, nil
}

func heapPages(ctx context.Context, db database.RelayDatabase, table string) (int64, error) {
	rows, err := db.Query(ctx,
		`SELECT pg_relation_size(CAST(? AS regclass)) / current_setting('block_size')::bigint
         AS pages`, []any{table})
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	if value, ok := integerValue(rows[0]["pages"]); ok {
		return value, nil
	}
	return 0, nil
}

// ChangesOf reports a write's row count.
func changesOf(rows []database.SqlRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	value, ok := integerValue(rows[0]["changes"])
	if !ok {
		return 0
	}
	return value
}

// ControlRenewalOutcome is one renewal outcome.
type ControlRenewalOutcome string

const (
	ControlRenewalRenewed                      ControlRenewalOutcome = "renewed"
	ControlRenewalAssignmentNotFound           ControlRenewalOutcome = "assignment_not_found"
	ControlRenewalActivityCellNotAuthoritative ControlRenewalOutcome = "activity_cell_not_authoritative"
	ControlRenewalControlActivityNotFound      ControlRenewalOutcome = "control_activity_not_found"
	ControlRenewalControlActivityMoved         ControlRenewalOutcome = "control_activity_moved"
	ControlRenewalAssignmentLockUnavailable    ControlRenewalOutcome = "assignment_lock_unavailable"
	ControlRenewalInvalidActivityID            ControlRenewalOutcome = "invalid_activity_id"
	ControlRenewalInvalidActivityExpiry        ControlRenewalOutcome = "invalid_activity_expiry"
	ControlRenewalDatabaseError                ControlRenewalOutcome = "database_error"
)

// ControlRenewalStatementOutcomes is the set the statement itself can report.
var ControlRenewalStatementOutcomes = map[ControlRenewalOutcome]bool{
	ControlRenewalRenewed:                      true,
	ControlRenewalAssignmentNotFound:           true,
	ControlRenewalActivityCellNotAuthoritative: true,
	ControlRenewalControlActivityNotFound:      true,
	ControlRenewalControlActivityMoved:         true,
	ControlRenewalAssignmentLockUnavailable:    true,
}

// ControlRenewalRequest is one renewal.
type ControlRenewalRequest struct {
	Identity   AssignmentIdentity
	ActivityID string
	CellID     string
	ExpiresAt  int64
}

// OrderedControlRenewalRows sorts rows by primary-key order.
func OrderedControlRenewalRows(rows []ControlRenewalRequest) []ControlRenewalRequest {
	ordered := append([]ControlRenewalRequest{}, rows...)
	sortControlRenewalRows(ordered)
	return ordered
}

func sortControlRenewalRows(rows []ControlRenewalRequest) {
	// Insertion sort is enough for the small flush batches and keeps the
	// comparator's exact localeCompare semantics (byte order here).
	for index := 1; index < len(rows); index++ {
		current := rows[index]
		position := index - 1
		for position >= 0 && compareControlRenewal(rows[position], current) > 0 {
			rows[position+1] = rows[position]
			position--
		}
		rows[position+1] = current
	}
}

func compareControlRenewal(left, right ControlRenewalRequest) int {
	if left.Identity.UserID != right.Identity.UserID {
		return stringsCompare(left.Identity.UserID, right.Identity.UserID)
	}
	return stringsCompare(left.Identity.RelayHostID, right.Identity.RelayHostID)
}

func stringsCompare(left, right string) int {
	if left < right {
		return -1
	}
	if left > right {
		return 1
	}
	return 0
}

// ControlRenewalBatchSQL is the batch renewal statement.
const ControlRenewalBatchSQL = `WITH renewal_input AS MATERIALIZED (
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

// ControlRenewalBatchParams builds the statement's parameter arrays.
func ControlRenewalBatchParams(rows []ControlRenewalRequest, now int64) []any {
	userIDs := make([]string, len(rows))
	hostIDs := make([]string, len(rows))
	activityIDs := make([]string, len(rows))
	cellIDs := make([]string, len(rows))
	expires := make([]int64, len(rows))
	for index, row := range rows {
		userIDs[index] = row.Identity.UserID
		hostIDs[index] = row.Identity.RelayHostID
		activityIDs[index] = row.ActivityID
		cellIDs[index] = row.CellID
		expires[index] = row.ExpiresAt
	}
	return []any{userIDs, hostIDs, activityIDs, cellIDs, expires, now, now}
}

// ReadControlRenewalOutcomes parses the batch result.
func ReadControlRenewalOutcomes(rows []database.SqlRow, expected int) ([]ControlRenewalOutcome, error) {
	if len(rows) != expected {
		return nil, fmt.Errorf("missing_control_renewal_outcome")
	}
	outcomes := make([]ControlRenewalOutcome, expected)
	for position, row := range rows {
		index, ok := integerValue(row["row_index"])
		if !ok || index != int64(position+1) {
			return nil, fmt.Errorf("misordered_control_renewal_outcome")
		}
		outcomeValue, ok := row["outcome"].(string)
		outcome := ControlRenewalOutcome(outcomeValue)
		if !ok || !ControlRenewalStatementOutcomes[outcome] {
			return nil, fmt.Errorf("invalid_control_renewal_outcome")
		}
		outcomes[position] = outcome
	}
	return outcomes, nil
}
