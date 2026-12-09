package edgeapp

// Local database surface for the edge's credential store. This is the subset
// of apps/relay/internal/database the store uses (Query and Transaction), kept
// in this app because Go's internal rule forbids importing another app's
// internal packages.

import (
	"context"
	"database/sql"
	"errors"
	"math/rand"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SqlRow is one result row.
type SqlRow = map[string]any

// RelayTransactionOptions tunes transaction reporting.
type RelayTransactionOptions struct {
	ReportRetries *bool
}

// RelayDatabase is the database surface the credential store uses.
type RelayDatabase interface {
	Dialect() string
	Query(ctx context.Context, sql string, params []any) ([]SqlRow, error)
	Transaction(ctx context.Context, operation func(ctx context.Context, transaction RelayDatabase) error, options *RelayTransactionOptions) error
	Close() error
}

var (
	returnsRowsPrefix    = regexp.MustCompile(`(?i)^\s*(select|with)`)
	returnsRowsReturning = regexp.MustCompile(`(?i)returning`)
)

func returnsRows(sqlText string) bool {
	return returnsRowsPrefix.MatchString(sqlText) || returnsRowsReturning.MatchString(sqlText)
}

func normalizeParams(params []any) []any {
	out := make([]any, len(params))
	for index, value := range params {
		switch typed := value.(type) {
		case bool:
			if typed {
				out[index] = int64(1)
			} else {
				out[index] = int64(0)
			}
		default:
			out[index] = value
		}
	}
	return out
}

// SqliteDatabase is a single-connection SQLite implementation.
type SqliteDatabase struct {
	db *sql.DB
	mu sync.Mutex
}

// NewSqliteDatabase wraps an open SQLite handle.
func NewSqliteDatabase(db *sql.DB) *SqliteDatabase { return &SqliteDatabase{db: db} }

// Dialect implements RelayDatabase.
func (d *SqliteDatabase) Dialect() string { return "sqlite" }

func sqliteQuery(ctx context.Context, executor interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, sqlText string, params []any) ([]SqlRow, error) {
	bind := normalizeParams(params)
	if returnsRows(sqlText) {
		rows, err := executor.QueryContext(ctx, sqlText, bind...)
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
	result, err := executor.ExecContext(ctx, sqlText, bind...)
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
func (d *SqliteDatabase) Query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return sqliteQuery(ctx, d.db, sqlText, params)
}

// Transaction implements RelayDatabase.
func (d *SqliteDatabase) Transaction(ctx context.Context, operation func(context.Context, RelayDatabase) error, _ *RelayTransactionOptions) error {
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
	transaction := &sqliteTransaction{executor: connection}
	if err := operation(ctx, transaction); err != nil {
		_, _ = connection.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if _, err := connection.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = connection.ExecContext(ctx, "ROLLBACK")
		return err
	}
	return nil
}

// Close implements RelayDatabase.
func (d *SqliteDatabase) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.db.Close()
}

type sqliteTransaction struct {
	executor interface {
		QueryContext(context.Context, string, ...any) (*sql.Rows, error)
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}
}

func (t *sqliteTransaction) Dialect() string { return "sqlite" }

func (t *sqliteTransaction) Query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	return sqliteQuery(ctx, t.executor, sqlText, params)
}

func (t *sqliteTransaction) Transaction(ctx context.Context, operation func(context.Context, RelayDatabase) error, _ *RelayTransactionOptions) error {
	return operation(ctx, t)
}

func (t *sqliteTransaction) Close() error { return nil }

// PostgresDatabase is the edge's Postgres backend: a short-lived client per
// operation, as the Worker's Hyperdrive path does.
// EdgeDatabaseError marks a connection failure as the database's, without
// echoing the URL (the cells' EdgeDatabaseError).
type EdgeDatabaseError struct{ Cause error }

func (e *EdgeDatabaseError) Error() string { return "database_unavailable" }
func (e *EdgeDatabaseError) Unwrap() error { return e.Cause }

type PostgresDatabase struct {
	connectionString string
	onOp             func(ms int64, outcome string)
}

// OpenPostgresDatabase records the connection string.
func OpenPostgresDatabase(_ context.Context, connectionString string) (*PostgresDatabase, error) {
	return &PostgresDatabase{connectionString: connectionString}, nil
}

// OpenPostgresDatabaseObserved records per-operation latency and outcome, as
// EdgePostgresDatabase's onOp callback (metric db_op).
func OpenPostgresDatabaseObserved(_ context.Context, connectionString string, onOp func(ms int64, outcome string)) (*PostgresDatabase, error) {
	return &PostgresDatabase{connectionString: connectionString, onOp: onOp}, nil
}

func (d *PostgresDatabase) observe(started int64, err error) {
	if d.onOp == nil {
		return
	}
	outcome := "ok"
	if err != nil {
		if isDatabaseTransient(err) {
			outcome = "transient"
		} else {
			outcome = "error"
		}
	}
	d.onOp(nowMs()-started, outcome)
}

// Dialect implements RelayDatabase.
func (d *PostgresDatabase) Dialect() string { return "postgres" }

func postgresSQL(sqlText string) string {
	var builder strings.Builder
	index := 0
	for position := 0; position < len(sqlText); position++ {
		if sqlText[position] == '?' {
			index++
			builder.WriteByte('$')
			builder.WriteString(strconv.Itoa(index))
			continue
		}
		builder.WriteByte(sqlText[position])
	}
	return builder.String()
}

func postgresQuery(ctx context.Context, querier interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, sqlText string, params []any) ([]SqlRow, error) {
	rows, err := querier.Query(ctx, postgresSQL(sqlText), normalizeParams(params)...)
	if err != nil {
		return nil, err
	}
	if !returnsRows(sqlText) {
		rows.Close()
		return []SqlRow{{"changes": rows.CommandTag().RowsAffected()}}, nil
	}
	defer rows.Close()
	fields := rows.FieldDescriptions()
	result := make([]SqlRow, 0)
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			return nil, err
		}
		row := make(SqlRow, len(fields))
		for index, field := range fields {
			row[string(field.Name)] = values[index]
		}
		result = append(result, row)
	}
	return result, rows.Err()
}

func postgresOperationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 7*time.Second)
}

// Query implements RelayDatabase.
func (d *PostgresDatabase) Query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	started := nowMs()
	rows, err := d.query(ctx, sqlText, params)
	d.observe(started, err)
	return rows, err
}

func (d *PostgresDatabase) query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	ctx, cancel := postgresOperationContext(ctx)
	defer cancel()
	connection, err := pgx.Connect(ctx, d.connectionString)
	if err != nil {
		return nil, &EdgeDatabaseError{Cause: err}
	}
	defer connection.Close(contextBackground())
	return postgresQuery(ctx, connection, sqlText, params)
}

// Transaction implements RelayDatabase, retrying transient PostgreSQL aborts
// on a fresh connection up to three times.
func (d *PostgresDatabase) Transaction(ctx context.Context, operation func(context.Context, RelayDatabase) error, options *RelayTransactionOptions) error {
	started := nowMs()
	err := d.transaction(ctx, operation, options)
	d.observe(started, err)
	return err
}

func (d *PostgresDatabase) transaction(ctx context.Context, operation func(context.Context, RelayDatabase) error, _ *RelayTransactionOptions) error {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		operationContext, cancel := postgresOperationContext(ctx)
		err := d.runTransaction(operationContext, operation)
		cancel()
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryablePostgres(err) || attempt == 3 {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(rand.Intn(25)) * time.Millisecond):
		}
	}
	return lastErr
}

func (d *PostgresDatabase) runTransaction(ctx context.Context, operation func(context.Context, RelayDatabase) error) error {
	connection, err := pgx.Connect(ctx, d.connectionString)
	if err != nil {
		return &EdgeDatabaseError{Cause: err}
	}
	defer connection.Close(contextBackground())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		return err
	}
	wrapped := &postgresTransaction{transaction: transaction}
	if err := operation(ctx, wrapped); err != nil {
		_ = transaction.Rollback(ctx)
		return err
	}
	return transaction.Commit(ctx)
}

func retryablePostgres(err error) bool {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		switch pgError.Code {
		case "40P01", "40001", "55P03", "57014":
			return true
		}
	}
	return false
}

// Close implements RelayDatabase.
func (d *PostgresDatabase) Close() error { return nil }

type postgresTransaction struct{ transaction pgx.Tx }

func (t *postgresTransaction) Dialect() string { return "postgres" }

func (t *postgresTransaction) Query(ctx context.Context, sqlText string, params []any) ([]SqlRow, error) {
	return postgresQuery(ctx, t.transaction, sqlText, params)
}

func (t *postgresTransaction) Transaction(ctx context.Context, operation func(context.Context, RelayDatabase) error, _ *RelayTransactionOptions) error {
	return operation(ctx, t)
}

func (t *postgresTransaction) Close() error { return nil }

var errNoDatabase = errors.New("database_unavailable")

func contextBackground() context.Context { return context.Background() }
