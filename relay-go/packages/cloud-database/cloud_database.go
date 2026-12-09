// Package clouddatabase ports cloud/packages/cloud-database: one CloudDatabase
// abstraction over SQLite (modernc.org/sqlite) and PostgreSQL (pgx), with the
// same transaction, advisory-lock, after-commit and schema semantics.
package clouddatabase

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "modernc.org/sqlite"

	postgresschema "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/postgres-schema"
)

const (
	postgresLockTimeoutMs            = int64(1_000)
	postgresConnectionTimeoutMs      = int64(2_000)
	postgresStatementTimeoutMs       = int64(5_000)
	postgresIdleTransactionTimeoutMs = int64(5_000)
	postgresTransactionAttempts      = 3
	postgresRetryMaxDelayMs          = 25
)

// Dialect identifies the database backend.
type Dialect string

const (
	// DialectSQLite is the SQLite backend.
	DialectSQLite Dialect = "sqlite"
	// DialectPostgres is the PostgreSQL backend.
	DialectPostgres Dialect = "postgres"
)

// Row is one result row, matching the TS SqlRow record.
type Row map[string]any

// SqlRow is the TS name for Row.
type SqlRow = Row

// CloudDatabase mirrors the TS CloudDatabase interface. Go cannot express a
// generic Transaction method on an interface, so a transaction callback runs
// against the transaction handle and returns an error.
type CloudDatabase interface {
	Dialect() Dialect
	Query(ctx context.Context, sql string, params ...any) ([]Row, error)
	Transaction(ctx context.Context, operation func(transaction CloudDatabase) error) error
	// LockQuotaScope serializes every transaction that reads then writes the
	// same identity's quota rows. Must be called inside a transaction; it
	// releases at commit.
	LockQuotaScope(ctx context.Context, key string) error
	// TryLockScope is the non-blocking variant: false means another
	// transaction holds the scope.
	TryLockScope(ctx context.Context, key string) (bool, error)
	// TryLockSharedScope is a shared try-lock: holders of one key coexist, and
	// an exclusive holder excludes them all.
	TryLockSharedScope(ctx context.Context, key string) (bool, error)
	// AfterCommit runs fn after this transaction commits; never on rollback,
	// and a retried attempt drops the earlier attempt's. A nested transaction
	// joins the outer one. A throwing fn is logged and ignored: the commit
	// stands.
	AfterCommit(fn func()) error
	Close() error
}

var (
	// ErrAfterCommitRequiresTransaction mirrors after_commit_requires_transaction.
	ErrAfterCommitRequiresTransaction = errors.New("after_commit_requires_transaction")
	// ErrAfterCommitRequiresOpenTransaction mirrors after_commit_requires_open_transaction.
	ErrAfterCommitRequiresOpenTransaction = errors.New("after_commit_requires_open_transaction")
	// ErrLockQuotaScopeRequiresTransaction mirrors lock_quota_scope_requires_transaction.
	ErrLockQuotaScopeRequiresTransaction = errors.New("lock_quota_scope_requires_transaction")
)

// afterCommitQueue holds one transaction attempt's afterCommit callbacks.
type afterCommitQueue struct {
	mu        sync.Mutex
	callbacks []func()
	open      bool
}

func newAfterCommitQueue() *afterCommitQueue {
	return &afterCommitQueue{open: true}
}

func (q *afterCommitQueue) add(fn func()) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.open {
		return ErrAfterCommitRequiresOpenTransaction
	}
	q.callbacks = append(q.callbacks, fn)
	return nil
}

func (q *afterCommitQueue) discard() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.open = false
	q.callbacks = nil
}

func (q *afterCommitQueue) run() {
	q.mu.Lock()
	callbacks := q.callbacks
	q.callbacks = nil
	q.open = false
	q.mu.Unlock()
	for _, fn := range callbacks {
		runAfterCommit(fn)
	}
}

func runAfterCommit(fn func()) {
	defer func() {
		if recovered := recover(); recovered != nil {
			logAfterCommitFailure(recovered)
		}
	}()
	fn()
}

func logAfterCommitFailure(value any) {
	name := fmt.Sprintf("%T", value)
	name = strings.TrimPrefix(name, "*")
	logWarnJSON(map[string]any{
		"event": "orca_cloud_database_after_commit_failed",
		"error": name,
	})
}

func logWarnJSON(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, string(encoded))
}

var placeholderPattern = regexp.MustCompile(`\?`)

func postgresSQL(sqlText string) string {
	index := 0
	return placeholderPattern.ReplaceAllStringFunc(sqlText, func(string) string {
		index++
		return fmt.Sprintf("$%d", index)
	})
}

var (
	returnsRowsPrefix = regexp.MustCompile(`(?i)^\s*(select|with)`)
	returnsRowsAny    = regexp.MustCompile(`(?i)returning`)
)

func returnsRows(sqlText string) bool {
	return returnsRowsPrefix.MatchString(sqlText) || returnsRowsAny.MatchString(sqlText)
}

// ---- SQLite ----------------------------------------------------------------

type sqliteTransaction struct {
	database *sql.DB
	queue    *afterCommitQueue
}

func (t *sqliteTransaction) Dialect() Dialect { return DialectSQLite }

func (t *sqliteTransaction) Query(ctx context.Context, sqlText string, params ...any) ([]Row, error) {
	return sqliteQuery(ctx, t.database, sqlText, params...)
}

func (t *sqliteTransaction) Transaction(ctx context.Context, operation func(CloudDatabase) error) error {
	return operation(t)
}

func (t *sqliteTransaction) LockQuotaScope(context.Context, string) error { return nil }
func (t *sqliteTransaction) TryLockScope(context.Context, string) (bool, error) {
	return true, nil
}
func (t *sqliteTransaction) TryLockSharedScope(context.Context, string) (bool, error) {
	return true, nil
}

func (t *sqliteTransaction) AfterCommit(fn func()) error {
	if t.queue == nil {
		return ErrAfterCommitRequiresTransaction
	}
	return t.queue.add(fn)
}

func (t *sqliteTransaction) Close() error { return nil }

type sqliteDatabase struct {
	database *sql.DB
	mu       sync.Mutex
}

func sqliteQuery(ctx context.Context, database *sql.DB, sqlText string, params ...any) ([]Row, error) {
	if returnsRows(sqlText) {
		rows, err := database.QueryContext(ctx, sqlText, params...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanSQLRows(rows)
	}
	result, err := database.ExecContext(ctx, sqlText, params...)
	if err != nil {
		return nil, err
	}
	changes, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	return []Row{{"changes": changes}}, nil
}

func scanSQLRows(rows *sql.Rows) ([]Row, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	output := make([]Row, 0)
	for rows.Next() {
		values := make([]any, len(columns))
		pointers := make([]any, len(columns))
		for index := range values {
			pointers[index] = &values[index]
		}
		if err := rows.Scan(pointers...); err != nil {
			return nil, err
		}
		row := make(Row, len(columns))
		for index, column := range columns {
			switch value := values[index].(type) {
			case []byte:
				row[column] = string(value)
			default:
				row[column] = value
			}
		}
		output = append(output, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return output, nil
}

func (d *sqliteDatabase) Dialect() Dialect { return DialectSQLite }

func (d *sqliteDatabase) Query(ctx context.Context, sqlText string, params ...any) ([]Row, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return sqliteQuery(ctx, d.database, sqlText, params...)
}

func (d *sqliteDatabase) Transaction(ctx context.Context, operation func(CloudDatabase) error) error {
	d.mu.Lock()
	queue := newAfterCommitQueue()
	if _, err := d.database.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		d.mu.Unlock()
		return err
	}
	transaction := &sqliteTransaction{database: d.database, queue: queue}
	if err := operation(transaction); err != nil {
		queue.discard()
		_, _ = d.database.ExecContext(ctx, "ROLLBACK")
		d.mu.Unlock()
		return err
	}
	if _, err := d.database.ExecContext(ctx, "COMMIT"); err != nil {
		queue.discard()
		_, _ = d.database.ExecContext(ctx, "ROLLBACK")
		d.mu.Unlock()
		return err
	}
	// The writer lock is released before callbacks run, matching the TS
	// release-then-run ordering, so a callback may query or start a
	// transaction.
	d.mu.Unlock()
	queue.run()
	return nil
}

func (d *sqliteDatabase) LockQuotaScope(context.Context, string) error {
	return ErrLockQuotaScopeRequiresTransaction
}
func (d *sqliteDatabase) TryLockScope(context.Context, string) (bool, error) {
	return false, ErrLockQuotaScopeRequiresTransaction
}
func (d *sqliteDatabase) TryLockSharedScope(context.Context, string) (bool, error) {
	return false, ErrLockQuotaScopeRequiresTransaction
}
func (d *sqliteDatabase) AfterCommit(func()) error { return ErrAfterCommitRequiresTransaction }

func (d *sqliteDatabase) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.database.Close()
}

// ---- PostgreSQL ------------------------------------------------------------

// connectionPool is a small context-aware pool over pgx.Conn. It exists
// instead of pgxpool so the module stays on its pinned direct dependencies.
type connectionPool struct {
	config *pgx.ConnConfig
	tokens chan struct{}
	mu     sync.Mutex
	idle   []*pgx.Conn
	closed bool
}

func newConnectionPool(config *pgx.ConnConfig, maxConnections int) *connectionPool {
	if maxConnections < 1 {
		maxConnections = 1
	}
	return &connectionPool{
		config: config,
		tokens: make(chan struct{}, maxConnections),
	}
}

func (p *connectionPool) Acquire(ctx context.Context) (*pgx.Conn, error) {
	select {
	case p.tokens <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.tokens
		return nil, errors.New("pool_closed")
	}
	if count := len(p.idle); count > 0 {
		connection := p.idle[count-1]
		p.idle = p.idle[:count-1]
		p.mu.Unlock()
		return connection, nil
	}
	p.mu.Unlock()
	connection, err := pgx.ConnectConfig(ctx, p.config)
	if err != nil {
		<-p.tokens
		return nil, err
	}
	return connection, nil
}

func (p *connectionPool) Release(connection *pgx.Conn) {
	p.mu.Lock()
	closed := p.closed
	if !closed && !connection.IsClosed() {
		p.idle = append(p.idle, connection)
		connection = nil
	}
	p.mu.Unlock()
	if connection != nil {
		_ = connection.Close(context.Background())
	}
	<-p.tokens
}

func (p *connectionPool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, connection := range idle {
		_ = connection.Close(context.Background())
	}
}

type postgresTransaction struct {
	tx    pgx.Tx
	queue *afterCommitQueue
}

func (t *postgresTransaction) Dialect() Dialect { return DialectPostgres }

func (t *postgresTransaction) Query(ctx context.Context, sqlText string, params ...any) ([]Row, error) {
	return postgresQuery(ctx, t.tx, sqlText, params)
}

func (t *postgresTransaction) Transaction(ctx context.Context, operation func(CloudDatabase) error) error {
	return operation(t)
}

func (t *postgresTransaction) LockQuotaScope(ctx context.Context, key string) error {
	_, err := t.Query(ctx, "SELECT pg_advisory_xact_lock(hashtext(?::text))", key)
	return err
}

func (t *postgresTransaction) TryLockScope(ctx context.Context, key string) (bool, error) {
	rows, err := t.Query(ctx, "SELECT pg_try_advisory_xact_lock(hashtext(?::text)) AS locked", key)
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	locked, _ := rows[0]["locked"].(bool)
	return locked, nil
}

func (t *postgresTransaction) TryLockSharedScope(ctx context.Context, key string) (bool, error) {
	rows, err := t.Query(ctx, "SELECT pg_try_advisory_xact_lock_shared(hashtext(?::text)) AS locked", key)
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	locked, _ := rows[0]["locked"].(bool)
	return locked, nil
}

func (t *postgresTransaction) AfterCommit(fn func()) error {
	if t.queue == nil {
		return ErrAfterCommitRequiresTransaction
	}
	return t.queue.add(fn)
}

func (t *postgresTransaction) Close() error { return nil }

// querier is the common pgx query surface of a connection or transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

func postgresQuery(ctx context.Context, q querier, sqlText string, params []any) ([]Row, error) {
	converted := postgresSQL(sqlText)
	if returnsRows(sqlText) {
		rows, err := q.Query(ctx, converted, params...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanPGXRows(rows)
	}
	tag, err := q.Exec(ctx, converted, params...)
	if err != nil {
		return nil, err
	}
	return []Row{{"changes": tag.RowsAffected()}}, nil
}

func scanPGXRows(rows pgx.Rows) ([]Row, error) {
	fields := rows.FieldDescriptions()
	output := make([]Row, 0)
	for rows.Next() {
		values, err := rows.Values()
		if err != nil {
			return nil, err
		}
		row := make(Row, len(fields))
		for index, field := range fields {
			row[string(field.Name)] = values[index]
		}
		output = append(output, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return output, nil
}

// RunClientTransaction runs one transaction on a caller's own connection, such
// as the one holding a session lock.
func RunClientTransaction(ctx context.Context, beginner pgxBeginner, operation func(CloudDatabase) error) error {
	queue := newAfterCommitQueue()
	tx, err := beginner.Begin(ctx)
	if err != nil {
		queue.discard()
		return err
	}
	transaction := &postgresTransaction{tx: tx, queue: queue}
	if err := operation(transaction); err != nil {
		queue.discard()
		_ = tx.Rollback(ctx)
		return err
	}
	// COMMIT of an aborted transaction (a caught SQL error) rolls back and
	// reports ROLLBACK.
	tag, err := tx.Exec(ctx, "COMMIT")
	if err != nil {
		queue.discard()
		_ = tx.Rollback(ctx)
		return err
	}
	if tag.String() != "COMMIT" {
		queue.discard()
		return nil
	}
	queue.run()
	return nil
}

type pgxBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

var retryablePostgresCodes = map[string]struct{}{
	"40P01": {},
	"40001": {},
	"55P03": {},
	"57014": {},
}

func retryablePostgresTransactionError(err error) (string, bool) {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		_, ok := retryablePostgresCodes[pgError.Code]
		return pgError.Code, ok
	}
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		_, ok := retryablePostgresCodes[coder.Code()]
		return coder.Code(), ok
	}
	return "", false
}

func waitForPostgresRetry(ctx context.Context) error {
	delayMs := rand.IntN(postgresRetryMaxDelayMs + 1)
	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type postgresDatabase struct {
	pool    *connectionPool
	service string
}

func (d *postgresDatabase) Dialect() Dialect { return DialectPostgres }

func (d *postgresDatabase) Query(ctx context.Context, sqlText string, params ...any) ([]Row, error) {
	connection, err := d.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer d.pool.Release(connection)
	return postgresQuery(ctx, connection, sqlText, params)
}

func (d *postgresDatabase) Transaction(ctx context.Context, operation func(CloudDatabase) error) error {
	for attempt := 1; attempt <= postgresTransactionAttempts; attempt++ {
		connection, err := d.pool.Acquire(ctx)
		if err != nil {
			return err
		}
		runErr := RunClientTransaction(ctx, connection, operation)
		d.pool.Release(connection)
		if runErr == nil {
			return nil
		}
		code, retryable := retryablePostgresTransactionError(runErr)
		if !retryable || attempt == postgresTransactionAttempts {
			return runErr
		}
		logWarnJSON(map[string]any{
			"event":   fmt.Sprintf("orca_%s_postgres_transaction_retry", d.service),
			"code":    code,
			"attempt": attempt,
		})
		// A PostgreSQL transaction is unusable after an abort, so retry all
		// work on a fresh pooled client with a small full-jitter delay.
		if err := waitForPostgresRetry(ctx); err != nil {
			return err
		}
	}
	return errors.New("postgres_transaction_retry_exhausted")
}

func (d *postgresDatabase) LockQuotaScope(context.Context, string) error {
	return ErrLockQuotaScopeRequiresTransaction
}
func (d *postgresDatabase) TryLockScope(context.Context, string) (bool, error) {
	return false, ErrLockQuotaScopeRequiresTransaction
}
func (d *postgresDatabase) TryLockSharedScope(context.Context, string) (bool, error) {
	return false, ErrLockQuotaScopeRequiresTransaction
}
func (d *postgresDatabase) AfterCommit(func()) error { return ErrAfterCommitRequiresTransaction }

func (d *postgresDatabase) Close() error {
	d.pool.Close()
	return nil
}

// postgresSessionDatabase exposes a dedicated connection as a CloudDatabase so
// session-scoped advisory locks can be taken outside a transaction.
type postgresSessionDatabase struct {
	connection *pgx.Conn
}

func (d *postgresSessionDatabase) Dialect() Dialect { return DialectPostgres }
func (d *postgresSessionDatabase) Query(ctx context.Context, sqlText string, params ...any) ([]Row, error) {
	return postgresQuery(ctx, d.connection, sqlText, params)
}
func (d *postgresSessionDatabase) Transaction(ctx context.Context, operation func(CloudDatabase) error) error {
	return RunClientTransaction(ctx, d.connection, operation)
}
func (d *postgresSessionDatabase) LockQuotaScope(ctx context.Context, key string) error {
	_, err := d.Query(ctx, "SELECT pg_advisory_xact_lock(hashtext(?::text))", key)
	return err
}
func (d *postgresSessionDatabase) TryLockScope(ctx context.Context, key string) (bool, error) {
	rows, err := d.Query(ctx, "SELECT pg_try_advisory_xact_lock(hashtext(?::text)) AS locked", key)
	if err != nil {
		return false, err
	}
	locked, _ := rows[0]["locked"].(bool)
	return locked, nil
}
func (d *postgresSessionDatabase) TryLockSharedScope(ctx context.Context, key string) (bool, error) {
	rows, err := d.Query(ctx, "SELECT pg_try_advisory_xact_lock_shared(hashtext(?::text)) AS locked", key)
	if err != nil {
		return false, err
	}
	locked, _ := rows[0]["locked"].(bool)
	return locked, nil
}
func (d *postgresSessionDatabase) AfterCommit(func()) error {
	return ErrAfterCommitRequiresTransaction
}
func (d *postgresSessionDatabase) Close() error { return nil }

// applySchema handles SQLite, which has no ADD COLUMN IF NOT EXISTS or DROP
// COLUMN IF EXISTS: run each plain, only while the column is missing or present.
func applySchema(ctx context.Context, database CloudDatabase, statements []string) error {
	for _, statement := range statements {
		target := postgresschema.SchemaLockTargetOf(statement)
		if target == nil || target.Kind != postgresschema.SchemaLockColumn {
			if _, err := database.Query(ctx, statement); err != nil {
				return err
			}
			continue
		}
		// SQLite names: quotes stripped, compared without case.
		table := strings.Trim(target.Table, `"`)
		name := strings.Trim(target.Name, `"`)
		rows, err := database.Query(ctx,
			"SELECT 1 FROM pragma_table_info(?) WHERE lower(name) = lower(?)", table, name)
		if err != nil {
			return err
		}
		present := len(rows) > 0
		if present == (target.SkipWhen == postgresschema.SchemaSkipWhenAbsent) {
			cleaned := regexp.MustCompile(`(?i)\bADD\s+COLUMN\s+IF\s+NOT\s+EXISTS\b`).
				ReplaceAllString(statement, "ADD COLUMN")
			cleaned = regexp.MustCompile(`(?i)\bDROP\s+COLUMN\s+IF\s+EXISTS\b`).
				ReplaceAllString(cleaned, "DROP COLUMN")
			if _, err := database.Query(ctx, cleaned); err != nil {
				return err
			}
		}
	}
	return nil
}

func postgresConfig(databaseURL string, applicationName string, schema bool) (*pgx.ConnConfig, error) {
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	config.ConnectTimeout = time.Duration(postgresConnectionTimeoutMs) * time.Millisecond
	if applicationName != "" {
		if schema {
			config.RuntimeParams["application_name"] = applicationName + "/schema"
		} else {
			config.RuntimeParams["application_name"] = applicationName
		}
	}
	statementTimeout := fmt.Sprintf("%d", postgresStatementTimeoutMs)
	if schema {
		statementTimeout = "0"
	}
	config.RuntimeParams["statement_timeout"] = statementTimeout
	config.RuntimeParams["lock_timeout"] = fmt.Sprintf("%d", postgresLockTimeoutMs)
	config.RuntimeParams["idle_in_transaction_session_timeout"] =
		fmt.Sprintf("%d", postgresIdleTransactionTimeoutMs)
	return config, nil
}

// applySchemaOnUntimedPool applies DDL once on a separate untimed connection,
// closed before serving, so startup never repeats a statement-timeout failure.
func applySchemaOnUntimedPool(ctx context.Context, input OpenCloudDatabaseInput) error {
	config, err := postgresConfig(input.DatabaseURL, input.ApplicationName, true)
	if err != nil {
		return err
	}
	pool := newConnectionPool(config, 1)
	database := &postgresDatabase{pool: pool, service: input.Service}
	defer database.Close()
	if input.MigrationOwner == nil {
		_, err := postgresschema.ApplyPostgresSchema(
			ctx,
			input.SchemaStatements,
			func(ctx context.Context, statement string) error {
				_, err := database.Query(ctx, statement)
				return err
			},
			postgresschema.SchemaStartupOptions{
				EventPrefix: fmt.Sprintf("orca_%s_postgres_schema", input.Service),
				// No catalog pre-check: lock timeout cannot prove DDL already
				// exists, so retain bounded retry.
				RetryLockTimeout: true,
			},
		)
		return err
	}
	connection, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer pool.Release(connection)
	session := &postgresSessionDatabase{connection: connection}
	return ApplyOwnedPostgresSchema(ctx, OwnedPostgresSchemaInput{
		Session:          session,
		Transaction:      session.Transaction,
		Service:          input.Service,
		SchemaStatements: input.SchemaStatements,
		LockTimeoutMs:    postgresLockTimeoutMs,
		BeforeSchema:     input.MigrationOwner.BeforeSchema,
	})
}

// OpenCloudDatabaseInput mirrors OpenCloudDatabaseInput.
type OpenCloudDatabaseInput struct {
	// Service names the SQLite file and every log event.
	Service          string
	SchemaStatements []string
	DatabaseURL      string
	DataDir          string
	PoolMax          int
	ApplicationName  string
	ReadOnly         bool
	// MigrationOwner is PostgreSQL only: boots take turns under one migration
	// lock, run beforeSchema, skip DDL the catalog already has, and run each
	// data statement once per database.
	MigrationOwner *MigrationOwner
}

// MigrationOwner mirrors the TS migrationOwner option.
type MigrationOwner struct {
	BeforeSchema func(ctx context.Context, transaction CloudDatabase) error
}

// OpenCloudDatabase opens SQLite (no DatabaseURL) or PostgreSQL.
func OpenCloudDatabase(ctx context.Context, input OpenCloudDatabaseInput) (CloudDatabase, error) {
	if input.DatabaseURL != "" {
		if !input.ReadOnly {
			if err := applySchemaOnUntimedPool(ctx, input); err != nil {
				return nil, err
			}
		}
		poolMax := input.PoolMax
		if poolMax <= 0 {
			poolMax = 10
		}
		config, err := postgresConfig(input.DatabaseURL, input.ApplicationName, false)
		if err != nil {
			return nil, err
		}
		if input.ReadOnly {
			config.RuntimeParams["default_transaction_read_only"] = "on"
		}
		return &postgresDatabase{pool: newConnectionPool(config, poolMax), service: input.Service}, nil
	}

	if err := os.MkdirAll(input.DataDir, 0o755); err != nil {
		return nil, err
	}
	path := filepath.Join(input.DataDir, fmt.Sprintf("orca-%s.sqlite", input.Service))
	dsn := path
	if input.ReadOnly {
		dsn = "file:" + path + "?mode=ro"
	}
	handle, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// The TS DatabaseSync holds one synchronous connection; serializing here
	// keeps in-memory databases on the same connection too.
	handle.SetMaxOpenConns(1)
	// DatabaseSync opens synchronously, so a missing/unreadable file fails boot.
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, err
	}
	if !input.ReadOnly {
		if _, err := handle.ExecContext(ctx, "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;"); err != nil {
			_ = handle.Close()
			return nil, err
		}
	}
	database := &sqliteDatabase{database: handle}
	if input.ReadOnly {
		return database, nil
	}
	if err := applySchema(ctx, database, input.SchemaStatements); err != nil {
		_ = database.Close()
		return nil, err
	}
	return database, nil
}

// OpenInMemoryCloudDatabase opens an in-memory SQLite database with the schema.
func OpenInMemoryCloudDatabase(ctx context.Context, schemaStatements []string) (CloudDatabase, error) {
	handle, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	handle.SetMaxOpenConns(1)
	if err := handle.PingContext(ctx); err != nil {
		_ = handle.Close()
		return nil, err
	}
	if _, err := handle.ExecContext(ctx, "PRAGMA foreign_keys = ON;"); err != nil {
		_ = handle.Close()
		return nil, err
	}
	database := &sqliteDatabase{database: handle}
	if err := applySchema(ctx, database, schemaStatements); err != nil {
		_ = database.Close()
		return nil, err
	}
	return database, nil
}
