package database

import (
	"context"
	"database/sql"
	"strings"
	"sync"
	"time"
)

// sqliteExecutor is the subset shared by *sql.DB and *sql.Conn.
type sqliteExecutor interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// SqliteTransaction is one SQLite transaction handle.
type SqliteTransaction struct {
	executor sqliteExecutor
	held     *measuredHoldMoment
}

// Dialect implements RelayDatabase.
func (t *SqliteTransaction) Dialect() string { return "sqlite" }

// ConsumeHold reports the measured hold, if any.
func (t *SqliteTransaction) ConsumeHold() (MeasuredHold, bool) {
	if t.held == nil {
		return MeasuredHold{}, false
	}
	hold := MeasuredHold{HoldMs: durationMs(t.held.startedAt), Site: t.held.Site}
	t.held = nil
	return hold, true
}

func (t *SqliteTransaction) noteHeld(options RelayLockOptions) {
	if options.MeasureHoldMs && t.held == nil {
		site := options.HoldSite
		if site == "" {
			site = CellLockHoldInventory
		}
		t.held = &measuredHoldMoment{startedAt: time.Now(), Site: site}
	}
}

func sqliteQuery(ctx context.Context, executor sqliteExecutor, sqlText string, params []any) ([]SqlRow, error) {
	if returnsRows(sqlText) {
		rows, err := executor.QueryContext(ctx, sqlText, params...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		columns, err := rows.Columns()
		if err != nil {
			return nil, err
		}
		result := make([]SqlRow, 0)
		for rows.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for index := range values {
				pointers[index] = &values[index]
			}
			if err := rows.Scan(pointers...); err != nil {
				return nil, err
			}
			row := make(SqlRow, len(columns))
			for index, column := range columns {
				row[column] = values[index]
			}
			result = append(result, row)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return result, nil
	}
	result, err := executor.ExecContext(ctx, sqlText, params...)
	if err != nil {
		return nil, err
	}
	changes, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	return []SqlRow{{"changes": changes}}, nil
}

// Query implements RelayDatabase.
func (t *SqliteTransaction) Query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	return sqliteQuery(ctx, t.executor, sqlText, params)
}

// QueryPriority implements RelayDatabase; SQLite has one connection.
func (t *SqliteTransaction) QueryPriority(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	return t.Query(ctx, sqlText, params)
}

// QueryLocked implements RelayDatabase.
func (t *SqliteTransaction) QueryLocked(ctx context.Context, sqlText string, params []any, options RelayLockOptions) ([]SqlRow, error) {
	rows, err := t.Query(ctx, sqlText, params)
	if err != nil {
		return nil, err
	}
	t.noteHeld(options)
	return rows, nil
}

// Transaction implements RelayDatabase; SQLite nests by reusing the handle.
func (t *SqliteTransaction) Transaction(ctx context.Context, operation func(ctx context.Context, transaction RelayDatabase) error, _ *RelayTransactionOptions) error {
	return operation(ctx, t)
}

// CommitWithFinal outside PostgreSQL falls back to a plain query.
func (t *SqliteTransaction) CommitWithFinal(ctx context.Context, sqlText string, params []any) (bool, error) {
	rows, err := t.Query(ctx, sqlText, params)
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}

// Close implements RelayDatabase.
func (t *SqliteTransaction) Close() error { return nil }

// SqliteDatabase is the single-connection SQLite implementation.
type SqliteDatabase struct {
	db    *sql.DB
	mu    sync.Mutex
	holds *CellInventoryHoldSamples
}

// NewSqliteDatabase wraps an open SQLite handle.
func NewSqliteDatabase(db *sql.DB) *SqliteDatabase {
	return &SqliteDatabase{db: db, holds: &CellInventoryHoldSamples{}}
}

// Dialect implements RelayDatabase.
func (d *SqliteDatabase) Dialect() string { return "sqlite" }

// ConsumeHoldCounts reads and resets the measured hold interval.
func (d *SqliteDatabase) ConsumeHoldCounts() CellInventoryHoldCounts {
	return d.holds.ConsumeCounts()
}

// Query implements RelayDatabase.
func (d *SqliteDatabase) Query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return sqliteQuery(ctx, d.db, sqlText, params)
}

// QueryPriority implements RelayDatabase; SQLite has one connection.
func (d *SqliteDatabase) QueryPriority(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	return d.Query(ctx, sqlText, params)
}

// QueryLocked implements RelayDatabase.
func (d *SqliteDatabase) QueryLocked(ctx context.Context, sqlText string, params []any, options RelayLockOptions) ([]SqlRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	_ = options
	return sqliteQuery(ctx, d.db, sqlText, params)
}

// Transaction implements RelayDatabase.
func (d *SqliteDatabase) Transaction(ctx context.Context, operation func(ctx context.Context, transaction RelayDatabase) error, _ *RelayTransactionOptions) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	connection, err := d.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer connection.Close()
	if _, err := connection.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	transaction := &SqliteTransaction{executor: connection}
	if err := operation(ctx, transaction); err != nil {
		_, _ = connection.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if _, err := connection.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = connection.ExecContext(ctx, "ROLLBACK")
		return err
	}
	recordMeasuredHold(d.holds, transaction)
	return nil
}

// CommitWithFinal outside PostgreSQL falls back to a plain query.
func (d *SqliteDatabase) CommitWithFinal(ctx context.Context, sqlText string, params []any) (bool, error) {
	rows, err := d.Query(ctx, sqlText, params)
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}

// Close implements RelayDatabase.
func (d *SqliteDatabase) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.db.Close()
}

func splitSchemaStatements(statements string) []string {
	parts := strings.Split(statements, ";")
	result := make([]string, 0, len(parts))
	for _, statement := range parts {
		if trimmed := strings.TrimSpace(statement); trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}
