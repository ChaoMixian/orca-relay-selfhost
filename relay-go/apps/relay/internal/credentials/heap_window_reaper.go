package credentials

// Port of cloud/apps/relay/src/credentials/heap-window-reaper.ts.

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// HeapWindowReapBudget mirrors the TypeScript budget shape.
type HeapWindowReapBudget struct {
	// Pages one DELETE may visit, so its row locks and WAL stay a few hundred rows.
	PagesPerStatement int64
	// Pages one tick may visit while it finds nothing to delete.
	MaxPagesPerTick int64
	// Rows one tick deletes before it stops; this is what paces a backlog over days.
	MaxRowsPerTick int64
	BudgetMs       float64
}

// HeapWindowReaper bounds an unindexed retention delete by physical pages.
// Unindexed retention LIMIT scans restart at page 0 and worsen as the head
// empties; TID windows bound each statement's pages.
type HeapWindowReaper struct {
	table     string
	predicate string
	budget    HeapWindowReapBudget
	random    func() float64
	clock     func() float64
	nextPage  *int64
}

// NewHeapWindowReaper builds a reaper; nil random/clock use package defaults.
func NewHeapWindowReaper(table, predicate string, budget HeapWindowReapBudget, random func() float64, clock func() float64) *HeapWindowReaper {
	if random == nil {
		random = rand.Float64
	}
	if clock == nil {
		clock = defaultHeapClock
	}
	return &HeapWindowReaper{
		table:     table,
		predicate: predicate,
		budget:    budget,
		random:    random,
		clock:     clock,
	}
}

func defaultHeapClock() float64 {
	return float64(time.Now().UnixNano()) / 1e6
}

// Reap deletes one budgeted window from the table.
func (r *HeapWindowReaper) Reap(ctx context.Context, db database.RelayDatabase, params []any) (int64, error) {
	if db.Dialect() != "postgres" {
		rows, err := db.Query(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE rowid IN (
             SELECT rowid FROM %s WHERE %s
             LIMIT %d
           )`, r.table, r.table, r.predicate, r.budget.MaxRowsPerTick),
			params)
		if err != nil {
			return 0, err
		}
		return Changes(rows), nil
	}
	pages, err := heapPages(ctx, db, r.table)
	if err != nil {
		return 0, err
	}
	if pages == 0 {
		return 0, nil
	}
	// A random first page: every director runs this sweep, and walks that all
	// start at page 0 after a rollout would read the same pages in lockstep.
	var page int64
	if r.nextPage != nil {
		page = *r.nextPage
	} else {
		page = int64(math.Floor(r.random() * float64(pages)))
	}
	startedAt := r.clock()
	var scanned int64
	var deleted int64
	for scanned < r.budget.MaxPagesPerTick &&
		deleted < r.budget.MaxRowsPerTick &&
		r.clock()-startedAt < r.budget.BudgetMs {
		if page >= pages {
			page = 0
		}
		end := min(page+r.budget.PagesPerStatement, pages)
		// SKIP LOCKED defers busy rows; ANY(TID array) guarantees TID scan while
		// IN may hash-join a full sequential scan.
		batchParams := make([]any, 0, len(params)+2)
		batchParams = append(batchParams, fmt.Sprintf("(%d,0)", page), fmt.Sprintf("(%d,0)", end))
		batchParams = append(batchParams, params...)
		rows, queryErr := db.Query(ctx,
			fmt.Sprintf(`DELETE FROM %s WHERE ctid = ANY(ARRAY(
             SELECT ctid FROM %s
             WHERE ctid >= CAST(? AS tid) AND ctid < CAST(? AS tid) AND %s
             FOR UPDATE SKIP LOCKED
           ))`, r.table, r.table, r.predicate),
			batchParams)
		if queryErr != nil {
			return 0, queryErr
		}
		deleted += Changes(rows)
		scanned += end - page
		page = end
	}
	r.nextPage = &page
	return deleted, nil
}

func heapPages(ctx context.Context, db database.RelayDatabase, table string) (int64, error) {
	rows, err := db.Query(ctx,
		`SELECT pg_relation_size(CAST(? AS regclass)) / current_setting('block_size')::bigint
         AS pages`,
		[]any{table})
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	value, ok := rows[0]["pages"]
	if !ok || value == nil {
		return 0, nil
	}
	return number(rows[0], "pages")
}

// Changes reads the affected-row count a write statement returned.
func Changes(rows []database.SqlRow) int64 {
	if len(rows) == 0 {
		return 0
	}
	value, ok := rows[0]["changes"]
	if !ok || value == nil {
		return 0
	}
	change, err := number(rows[0], "changes")
	if err != nil {
		return 0
	}
	return change
}
