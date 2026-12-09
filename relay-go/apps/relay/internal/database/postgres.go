package database

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Three attempts × 5s timeout = 15s, half the 30s renewal tick, leaving
// connect-timeout room.
const PostgresStatementTimeoutMS int64 = 5_000

// Allow routine 5–7s VM stalls to deliver already-timed replies; shorter read
// deadlines would destroy otherwise healthy clients (connect-burst RCA).
const PostgresReadTimeoutMarginMS int64 = 10_000

// RelayPostgresStatementTimeoutMs reads ORCA_RELAY_POSTGRES_STATEMENT_TIMEOUT_MS.
func RelayPostgresStatementTimeoutMs() (int64, error) {
	configured, present := os.LookupEnv("ORCA_RELAY_POSTGRES_STATEMENT_TIMEOUT_MS")
	if !present || configured == "" {
		return PostgresStatementTimeoutMS, nil
	}
	milliseconds, err := parseIntEnv(configured)
	// 0 is PostgreSQL's "no timeout"; refusing it keeps the deadline this
	// exists to enforce from being disabled by a typo in an environment
	// variable.
	if err != nil || milliseconds < 1 {
		return 0, errors.New("invalid_statement_timeout")
	}
	return milliseconds, nil
}

// RelayPostgresReadTimeoutMarginMs reads
// ORCA_RELAY_POSTGRES_READ_TIMEOUT_MARGIN_MS.
func RelayPostgresReadTimeoutMarginMs() (int64, error) {
	configured, present := os.LookupEnv("ORCA_RELAY_POSTGRES_READ_TIMEOUT_MARGIN_MS")
	if !present || configured == "" {
		return PostgresReadTimeoutMarginMS, nil
	}
	milliseconds, err := parseIntEnv(configured)
	if err != nil || milliseconds < 1 {
		return 0, errors.New("invalid_read_timeout_margin")
	}
	return milliseconds, nil
}

// parseIntEnv mirrors Number(value) for a configuration value, accepting only
// safe integers.
func parseIntEnv(configured string) (int64, error) {
	value, err := strconv.ParseFloat(strings.TrimSpace(configured), 64)
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) ||
		value != math.Trunc(value) || math.Abs(value) > 1<<53-1 {
		return 0, errors.New("invalid_integer")
	}
	return int64(value), nil
}

// PostgresQueryTimeout is a per-query read timeout, when the cell's switch
// overrides the pool's. A false second value keeps the pool's.
type PostgresQueryTimeout func() (time.Duration, bool)

var postgresTransactionPhases = []struct {
	table string
	phase string
}{
	{"relay_region_rehome_", "regional-rehome"},
	{"relay_assignment_activity_leases", "activity-lease"},
	{"relay_assignment_migration", "migration"},
	{"relay_post_drain_migration_pins", "migration"},
	{"relay_cell_connection_runtime", "cell-runtime"},
	{"relay_cell_connection_snapshots", "cell-runtime"},
	{"relay_cell_runtime", "cell-runtime"},
	{"relay_cell_drain_", "cell-operation"},
	{"relay_cell_fence", "cell-operation"},
	{"relay_cell_committed_fences", "cell-operation"},
	{"relay_cell_legacy_fence_adoptions", "cell-operation"},
	{"relay_admission_selector", "admission"},
	{"relay_cell_admission", "admission"},
	{"relay_control_connection_reservations", "connection"},
	{"relay_connection_bases", "connection"},
	{"relay_direct_authorizations", "connection"},
	{"relay_confirm_results", "connection"},
	{"relay_assignment_region_preferences", "assignment"},
	{"relay_assignments", "assignment"},
	{"relay_cell_", "cell-inventory"},
	{"relay_cells", "cell-inventory"},
	{"relay_invites", "credential"},
	{"relay_devices", "credential"},
	{"relay_install_results", "credential"},
	{"relay_rate_windows", "rate-limit"},
	{"relay_audit_events", "audit"},
}

type transactionPhaseError struct {
	err   error
	phase string
}

func (e *transactionPhaseError) Error() string { return e.err.Error() }
func (e *transactionPhaseError) Unwrap() error { return e.err }

func postgresTransactionPhase(sql string) string {
	normalized := strings.ToLower(sql)
	for _, entry := range postgresTransactionPhases {
		if strings.Contains(normalized, entry.table) {
			return entry.phase
		}
	}
	return "other"
}

func rememberPostgresTransactionPhase(err error, sql string) error {
	if err == nil {
		return nil
	}
	var remembered *transactionPhaseError
	if errors.As(err, &remembered) {
		return err
	}
	return &transactionPhaseError{err: err, phase: postgresTransactionPhase(sql)}
}

func postgresTransactionErrorPhase(err error) string {
	var remembered *transactionPhaseError
	if errors.As(err, &remembered) {
		return remembered.phase
	}
	return "transaction"
}

func retryablePostgresTransactionError(err error) bool {
	code := errorCodeOf(err)
	// 57014 aborts like lock timeout; use bounded transaction retry instead of
	// terminal failure.
	return code == "40P01" || code == "40001" || code == "55P03" || code == "57014"
}

// IsRelayDatabaseTransientError reports errors a caller may safely retry.
func IsRelayDatabaseTransientError(err error) bool {
	code := errorCodeOf(err)
	switch code {
	case "40P01", "40001", "55P03", "57014", "53300", "57P03",
		"08000", "08001", "08003", "08006",
		// The server ended the session: pg_terminate_backend or a fast/immediate
		// shutdown.
		"57P01", "57P02",
		// The server ended a session idle in a transaction past its limit (a
		// database stall).
		"25P03":
		return true
	}
	// The connection dropped mid-statement: pg's own message, or the socket's
	// reset. Only from the database layer, since any other socket can raise the
	// same errno.
	if IsRelayDatabaseLayerError(err) {
		message := ""
		if err != nil {
			message = err.Error()
		}
		if code == "ECONNRESET" || code == "EPIPE" || strings.HasPrefix(message, "Connection terminated") {
			return true
		}
	}
	// Lost reply answers 503 but may have committed: no transaction retry.
	// Startup reconcile alone retries convergent upserts.
	if IsPostgresReadTimeout(err) {
		return true
	}
	// A pool that cannot hand out a client reports no SQLSTATE at all, so the
	// acquire boundary owns that vocabulary.
	return IsPostgresPoolConnectFailure(err)
}

// pg may still call ended sessions queryable until socket end; destroy on
// release or the next caller inherits a dead connection.
var sessionEndingCodes = map[string]struct{}{
	"57P01": {}, "57P02": {}, "57P03": {}, "57P04": {}, "57P05": {}, "25P03": {},
}

func endsPostgresSession(err error) bool {
	if err == nil {
		return false
	}
	code := errorCodeOf(err)
	if _, ending := sessionEndingCodes[code]; ending || strings.HasPrefix(code, "08") {
		return true
	}
	return strings.HasPrefix(err.Error(), "Connection terminated")
}

func waitForPostgresRetry(ctx context.Context) {
	delayMs := rand.Intn(postgresRetryMaxDelayMS + 1)
	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// timedQuery runs one statement, records its latency, and converts a read
// deadline into the lost-reply error.
func timedQuery(
	ctx context.Context,
	client pgQueryClient,
	connectionID int,
	text string,
	values []any,
	simple bool,
	queryTimeout PostgresQueryTimeout,
) (PgQueryResult, error) {
	startedAt := time.Now()
	queryCtx := ctx
	cancel := func() {}
	if queryTimeout != nil {
		if timeout, ok := queryTimeout(); ok && timeout > 0 {
			queryCtx, cancel = context.WithTimeout(ctx, timeout)
		}
	}
	defer cancel()
	var result PgQueryResult
	var err error
	if simple {
		err = client.SimpleQuery(queryCtx, text)
	} else {
		result, err = client.Query(queryCtx, text, values)
	}
	if err != nil && queryCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
		// The server answers every statement within statement_timeout, as
		// 57014 at worst, so this fires only on a lost reply or a stall.
		err = errors.New(PostgresReadTimeoutMessage)
	}
	elapsed := durationMs(startedAt)
	NoteStickySlotStatement(ctx, elapsed, connectionID)
	NoteConnectionStatement(client.ConnectionKey(), elapsed)
	return result, err
}

type measuredHoldMoment struct {
	startedAt time.Time
	Site      CellLockHoldSite
}

type postgresTransactionState int

const (
	postgresTransactionOpen postgresTransactionState = iota
	postgresTransactionCommitted
	postgresTransactionRolledBack
)

// PostgresTransaction is one PostgreSQL transaction handle.
type PostgresTransaction struct {
	client          pgQueryClient
	connectionID    int
	queryTimeout    PostgresQueryTimeout
	held            *measuredHoldMoment
	lockUnavailable int
	lockTimeouts    int
	state           postgresTransactionState
	// Lost replies leave the active query running; a queued COMMIT could
	// commit caller-failed work, so poison and destroy this connection.
	lostReply error
}

func newPostgresTransaction(client pgQueryClient, connectionID int, queryTimeout PostgresQueryTimeout) *PostgresTransaction {
	return &PostgresTransaction{client: client, connectionID: connectionID, queryTimeout: queryTimeout}
}

// PoisonedBy is the lost-reply error, if any.
func (t *PostgresTransaction) PoisonedBy() error { return t.lostReply }

func (t *PostgresTransaction) failIfPoisoned() error {
	if t.lostReply != nil {
		return t.lostReply
	}
	return nil
}

func (t *PostgresTransaction) noteFailure(err error) error {
	err = MarkRelayDatabaseError(err)
	if IsPostgresReadTimeout(err) && t.lostReply == nil {
		t.lostReply = err
	}
	return err
}

// Open reports whether the transaction is still open.
func (t *PostgresTransaction) Open() bool { return t.state == postgresTransactionOpen }

// Dialect implements RelayDatabase.
func (t *PostgresTransaction) Dialect() string { return "postgres" }

// CommitWithFinal writes RETURNING rows and COMMIT in one message.
func (t *PostgresTransaction) CommitWithFinal(ctx context.Context, sql string, params []any) (bool, error) {
	if err := t.assertNotCommitted(); err != nil {
		return false, err
	}
	if err := t.failIfPoisoned(); err != nil {
		return false, err
	}
	inline, err := inlinePostgresParameters(sql, params, t.client)
	if err != nil {
		return false, err
	}
	// Zero rows divides by zero, so the message stops before COMMIT exactly
	// when the write missed.
	message := "WITH final_write AS (" + inline + ") " +
		"SELECT 1 / (SELECT count(*)::int FROM final_write); COMMIT"
	_, err = timedQuery(ctx, t.client, t.connectionID, message, nil, true, t.queryTimeout)
	if err != nil {
		err = t.noteFailure(err)
		// Simple query stops on first error, before COMMIT; retry server errors
		// normally, but never unknown outcomes after connection loss.
		if errorCodeOf(err) != "22012" {
			return false, rememberPostgresTransactionPhase(err, sql)
		}
		if rollbackErr := t.rollback(ctx); rollbackErr != nil {
			return false, rollbackErr
		}
		t.state = postgresTransactionRolledBack
		return false, nil
	}
	t.state = postgresTransactionCommitted
	return true, nil
}

func (t *PostgresTransaction) rollback(ctx context.Context) error {
	if err := t.client.SimpleQuery(ctx, "ROLLBACK"); err != nil {
		return t.noteFailure(err)
	}
	return nil
}

func (t *PostgresTransaction) assertNotCommitted() error {
	// A later statement would run in autocommit, outside the work it belongs to.
	if t.state == postgresTransactionCommitted {
		return errors.New("postgres_transaction_already_committed")
	}
	return nil
}

// ConsumeHold reports the measured hold, if any.
func (t *PostgresTransaction) ConsumeHold() (MeasuredHold, bool) {
	if t.held == nil {
		return MeasuredHold{}, false
	}
	hold := MeasuredHold{HoldMs: durationMs(t.held.startedAt), Site: t.held.Site}
	t.held = nil
	return hold, true
}

// ConsumeLockUnavailable drains fail-fast contention counts.
func (t *PostgresTransaction) ConsumeLockUnavailable() int {
	count := t.lockUnavailable
	t.lockUnavailable = 0
	return count
}

// ConsumeLockTimeouts drains expired bounded-wait counts.
func (t *PostgresTransaction) ConsumeLockTimeouts() int {
	count := t.lockTimeouts
	t.lockTimeouts = 0
	return count
}

// Query implements RelayDatabase.
func (t *PostgresTransaction) Query(ctx context.Context, sql string, params []any) ([]SqlRow, error) {
	if err := t.assertNotCommitted(); err != nil {
		return nil, err
	}
	if err := t.failIfPoisoned(); err != nil {
		return nil, err
	}
	result, err := timedQuery(ctx, t.client, t.connectionID, postgresSQL(sql), params, false, t.queryTimeout)
	if err != nil {
		err = t.noteFailure(err)
		return nil, rememberPostgresTransactionPhase(err, sql)
	}
	if returnsRows(sql) {
		return result.Rows, nil
	}
	return []SqlRow{{"changes": result.RowCount}}, nil
}

// QueryPriority implements RelayDatabase; a transaction has one connection.
func (t *PostgresTransaction) QueryPriority(ctx context.Context, sql string, params []any) ([]SqlRow, error) {
	return t.Query(ctx, sql, params)
}

// QueryLocked implements RelayDatabase.
func (t *PostgresTransaction) QueryLocked(ctx context.Context, sql string, params []any, options RelayLockOptions) (rows []SqlRow, err error) {
	// Restore SET LOCAL after the lock or later statements inherit the bound
	// and misattribute 55P03s.
	bounded := options.LockTimeoutMs != nil && !options.FailIfUnavailable
	if bounded {
		restore, restoreErr := setLocalLockTimeout(PostgresLockTimeoutMS)
		if restoreErr != nil {
			return nil, restoreErr
		}
		defer func() {
			_, _ = t.Query(ctx, restore, nil)
		}()
		timeout := *options.LockTimeoutMs
		statement, statementErr := setLocalLockTimeout(timeout)
		if statementErr != nil {
			return nil, statementErr
		}
		// A blocked waiter holds its pooled client for the whole lock_timeout,
		// so hot tiny-table locks bound their own wait well under the pool
		// default.
		if _, err = t.Query(ctx, statement, nil); err != nil {
			return nil, err
		}
	}
	rows, err = t.Query(ctx, lockedStatement(sql, options), params)
	if err != nil {
		if options.FailIfUnavailable && errorCodeOf(err) == "55P03" {
			if options.MeasureHoldMs {
				t.lockUnavailable++
			}
			return nil, errors.New("database_lock_unavailable")
		}
		// A bounded wait that expires raises the same 55P03 without NOWAIT.
		// This is the request path, so it is counted apart from by-design
		// sweep deferrals.
		if bounded && options.MeasureHoldMs && errorCodeOf(err) == "55P03" {
			t.lockTimeouts++
		}
		return nil, err
	}
	if options.MeasureHoldMs && t.held == nil {
		site := options.HoldSite
		if site == "" {
			site = CellLockHoldInventory
		}
		t.held = &measuredHoldMoment{startedAt: time.Now(), Site: site}
	}
	return rows, nil
}

// Transaction implements RelayDatabase; a transaction handle cannot nest.
func (t *PostgresTransaction) Transaction(ctx context.Context, operation func(ctx context.Context, transaction RelayDatabase) error, _ *RelayTransactionOptions) error {
	return operation(ctx, t)
}

// Close implements RelayDatabase.
func (t *PostgresTransaction) Close() error { return nil }

// PostgresDatabase is the pooled PostgreSQL implementation.
type PostgresDatabase struct {
	pool         pgPool
	pressure     *PostgresPoolPressure
	holds        *CellInventoryHoldSamples
	queryTimeout PostgresQueryTimeout
	slow         *SlowConnectionRetirement

	idsMu      sync.Mutex
	ids        map[any]int
	nextConnID int
}

// PostgresDatabaseOptions configures the Postgres database.
type PostgresDatabaseOptions struct {
	RetiresSlowConnections bool
}

// NewPostgresDatabase wraps a pool. Callers normally use OpenRelayDatabase.
func NewPostgresDatabase(pool pgPool, queryTimeout PostgresQueryTimeout, options PostgresDatabaseOptions) *PostgresDatabase {
	database := &PostgresDatabase{
		pool:         pool,
		pressure:     NewPostgresPoolPressure(pool, unixMilli),
		holds:        &CellInventoryHoldSamples{},
		queryTimeout: queryTimeout,
		ids:          make(map[any]int),
		nextConnID:   1,
	}
	if options.RetiresSlowConnections {
		database.slow = NewSlowConnectionRetirement(unixMilli)
	}
	return database
}

// Dialect implements RelayDatabase.
func (d *PostgresDatabase) Dialect() string { return "postgres" }

// CommitWithFinal outside a transaction falls back to a plain query, matching
// the TypeScript when the handle has no fused-commit method.
func (d *PostgresDatabase) CommitWithFinal(ctx context.Context, sql string, params []any) (bool, error) {
	rows, err := d.Query(ctx, sql, params)
	if err != nil {
		return false, err
	}
	return len(rows) > 0, nil
}

// Query implements RelayDatabase.
func (d *PostgresDatabase) Query(ctx context.Context, sql string, params []any) ([]SqlRow, error) {
	return d.queryOnLane(ctx, PostgresPoolLaneGeneral, sql, params)
}

// QueryPriority implements RelayDatabase.
func (d *PostgresDatabase) QueryPriority(ctx context.Context, sql string, params []any) ([]SqlRow, error) {
	return d.queryOnLane(ctx, PostgresPoolLanePriority, sql, params)
}

func (d *PostgresDatabase) queryOnLane(
	ctx context.Context,
	lane PostgresPoolLane,
	sql string,
	params []any,
) (rows []SqlRow, err error) {
	startedAt := time.Now()
	phase := QueryFailureAcquire
	var client pgQueryClient
	var lostReply error
	defer func() {
		if client != nil {
			d.release(client, lostReply)
		}
	}()
	client, err = d.connect(ctx, lane)
	if err != nil {
		err = MarkRelayDatabaseError(err)
		d.reportFailure(ctx, err, phase, sql, startedAt)
		return nil, err
	}
	phase = QueryFailureExecute
	result, queryErr := timedQuery(ctx, client, d.idOfConnection(client), postgresSQL(sql), params, false, d.queryTimeout)
	if queryErr != nil {
		err = MarkRelayDatabaseError(queryErr)
		if IsPostgresReadTimeout(err) || endsPostgresSession(err) {
			lostReply = err
		}
		d.reportFailure(ctx, err, phase, sql, startedAt)
		return nil, err
	}
	if returnsRows(sql) {
		return result.Rows, nil
	}
	return []SqlRow{{"changes": result.RowCount}}, nil
}

func (d *PostgresDatabase) reportFailure(ctx context.Context, err error, phase QueryFailurePhase, sql string, startedAt time.Time) {
	metrics := d.pool.Metrics()
	ReportPostgresQueryFailure(QueryFailureInput{
		Error:     err,
		Phase:     phase,
		SQL:       sql,
		Transient: IsRelayDatabaseTransientError(err),
		ElapsedMs: durationMs(startedAt),
		Pool: QueryFailurePool{
			TotalCount:   metrics.TotalCount,
			IdleCount:    metrics.IdleCount,
			WaitingCount: d.pressure.WaitingCount(),
		},
	})
}

// QueryLocked implements RelayDatabase.
func (d *PostgresDatabase) QueryLocked(ctx context.Context, sql string, params []any, options RelayLockOptions) ([]SqlRow, error) {
	// No transaction here, so options.LockTimeoutMs cannot apply: SET LOCAL
	// would be discarded at the autocommit boundary before the lock is taken.
	rows, err := d.Query(ctx, lockedStatement(sql, options), params)
	if err != nil {
		if options.FailIfUnavailable && errorCodeOf(err) == "55P03" {
			if options.MeasureHoldMs {
				d.holds.RecordUnavailable(1)
			}
			return nil, errors.New("database_lock_unavailable")
		}
		return nil, err
	}
	return rows, nil
}

// Transaction implements RelayDatabase.
func (d *PostgresDatabase) Transaction(
	ctx context.Context,
	operation func(ctx context.Context, transaction RelayDatabase) error,
	options *RelayTransactionOptions,
) error {
	for attempt := 1; attempt <= postgresTransactionAttempts; attempt++ {
		client, err := d.connect(ctx, PostgresPoolLaneGeneral)
		if err != nil {
			return err
		}
		retry, err := d.transactionAttempt(ctx, client, operation, options, attempt)
		if !retry {
			return err
		}
		// A PostgreSQL transaction is unusable after an abort, so retry all
		// work on a fresh pooled client with a small full-jitter delay.
		waitForPostgresRetry(ctx)
	}
	return errors.New("postgres_transaction_retry_exhausted")
}

func (d *PostgresDatabase) transactionAttempt(
	ctx context.Context,
	client pgQueryClient,
	operation func(ctx context.Context, transaction RelayDatabase) error,
	options *RelayTransactionOptions,
	attempt int,
) (retry bool, err error) {
	connectionID := d.idOfConnection(client)
	transaction := newPostgresTransaction(client, connectionID, d.queryTimeout)
	var lostReply error
	var sessionEnded error
	defer func() {
		if lostReply != nil {
			d.release(client, lostReply)
			return
		}
		if sessionEnded != nil {
			d.release(client, sessionEnded)
			return
		}
		d.release(client, nil)
	}()

	fail := func(cause error) (bool, error) {
		cause = MarkRelayDatabaseError(cause)
		if IsPostgresReadTimeout(cause) {
			lostReply = cause
		}
		if transaction.PoisonedBy() != nil {
			lostReply = transaction.PoisonedBy()
		}
		if endsPostgresSession(cause) {
			sessionEnded = cause
		}
		open := transaction.Open()
		// No ROLLBACK behind a lost reply: it would queue behind the dead
		// statement. An ended session cannot roll back either.
		if open && lostReply == nil && sessionEnded == nil {
			_ = client.SimpleQuery(ctx, "ROLLBACK")
		}
		d.holds.RecordUnavailable(transaction.ConsumeLockUnavailable())
		d.holds.RecordLockTimeout(transaction.ConsumeLockTimeouts())
		if !open || lostReply != nil || !retryablePostgresTransactionError(cause) ||
			attempt == postgresTransactionAttempts {
			if retryablePostgresTransactionError(cause) && reportRetries(options) {
				warnJSON(transactionEventLog{
					Event:    "orca_relay_postgres_transaction_exhausted",
					Code:     errorCodeOf(cause),
					Attempts: attempt,
					Phase:    postgresTransactionErrorPhase(cause),
				})
			}
			return false, cause
		}
		if reportRetries(options) {
			warnJSON(transactionEventLog{
				Event:   "orca_relay_postgres_transaction_retry",
				Code:    errorCodeOf(cause),
				Attempt: attempt,
				Phase:   postgresTransactionErrorPhase(cause),
			})
		}
		return true, nil
	}

	if _, err := timedQuery(ctx, client, connectionID, "BEGIN", nil, false, d.queryTimeout); err != nil {
		return fail(err)
	}
	if err := operation(ctx, transaction); err != nil {
		return fail(err)
	}
	// Even when the operation caught it: COMMIT must not run after a lost reply.
	if transaction.PoisonedBy() != nil {
		return fail(transaction.PoisonedBy())
	}
	if transaction.Open() {
		if _, err := timedQuery(ctx, client, connectionID, "COMMIT", nil, false, d.queryTimeout); err != nil {
			return fail(err)
		}
	}
	recordMeasuredHold(d.holds, transaction)
	d.holds.RecordUnavailable(transaction.ConsumeLockUnavailable())
	d.holds.RecordLockTimeout(transaction.ConsumeLockTimeouts())
	return false, nil
}

type transactionEventLog struct {
	Event    string `json:"event"`
	Code     string `json:"code"`
	Attempt  int    `json:"attempt,omitempty"`
	Attempts int    `json:"attempts,omitempty"`
	Phase    string `json:"phase"`
}

// Close implements RelayDatabase.
func (d *PostgresDatabase) Close() error {
	d.pool.Close()
	return nil
}

func (d *PostgresDatabase) connect(ctx context.Context, lane PostgresPoolLane) (pgQueryClient, error) {
	startedAt := time.Now()
	defer func() {
		NoteStickySlotPoolWait(ctx, durationMs(startedAt))
	}()
	client, err := d.pressure.Connect(ctx, lane)
	if err != nil {
		return nil, err
	}
	if d.slow != nil {
		d.slow.Track(client.ConnectionKey())
	}
	return client, nil
}

var errSlowConnectionRetired = errors.New("slow_connection_retired")

func (d *PostgresDatabase) release(client pgQueryClient, err error) {
	key := client.ConnectionKey()
	if err != nil {
		if d.slow != nil {
			d.slow.Forget(key)
		}
		d.forgetConnection(key)
		client.Release(err)
		return
	}
	if d.slow != nil && d.slow.ShouldRetire(key, d.idOfConnection(client)) {
		d.forgetConnection(key)
		client.Release(errSlowConnectionRetired)
		return
	}
	client.Release(nil)
}

func (d *PostgresDatabase) forgetConnection(key any) {
	d.idsMu.Lock()
	delete(d.ids, key)
	d.idsMu.Unlock()
}

func (d *PostgresDatabase) idOfConnection(client pgQueryClient) int {
	key := client.ConnectionKey()
	d.idsMu.Lock()
	defer d.idsMu.Unlock()
	id, present := d.ids[key]
	if !present {
		id = d.nextConnID
		d.nextConnID++
		d.ids[key] = id
	}
	return id
}

// ConsumePoolPressure reads and resets the pool pressure interval.
func (d *PostgresDatabase) ConsumePoolPressure() PostgresPoolPressureCounts {
	return d.pressure.ConsumeCounts()
}

// PeekPoolPressure reads pool pressure without resetting.
func (d *PostgresDatabase) PeekPoolPressure() PostgresPoolPressureCounts {
	return d.pressure.PeekCounts()
}

// PoolOldestWaitMs is how long the longest-waiting pooled query has queued.
func (d *PostgresDatabase) PoolOldestWaitMs() int64 {
	return d.pressure.OldestWaitMs()
}

// ConsumeHoldCounts reads and resets the measured hold interval.
func (d *PostgresDatabase) ConsumeHoldCounts() CellInventoryHoldCounts {
	return d.holds.ConsumeCounts()
}

// ConsumeRelayDatabasePoolPressure reads pool pressure for any database.
func ConsumeRelayDatabasePoolPressure(database RelayDatabase) PostgresPoolPressureCounts {
	if postgres, ok := database.(*PostgresDatabase); ok {
		return postgres.ConsumePoolPressure()
	}
	return EmptyPostgresPoolPressureCounts()
}

// ConsumeRelayCellInventoryHold reads hold counts for any database.
func ConsumeRelayCellInventoryHold(database RelayDatabase) CellInventoryHoldCounts {
	if consumer, ok := database.(interface {
		ConsumeHoldCounts() CellInventoryHoldCounts
	}); ok {
		return consumer.ConsumeHoldCounts()
	}
	return EmptyCellInventoryHoldCounts()
}

// ReadRelayDatabasePoolPressure reads pool pressure without resetting.
func ReadRelayDatabasePoolPressure(database RelayDatabase) PostgresPoolPressureCounts {
	if postgres, ok := database.(*PostgresDatabase); ok {
		return postgres.PeekPoolPressure()
	}
	return EmptyPostgresPoolPressureCounts()
}

// ReadRelayDatabasePoolOldestWaitMs is how long the longest-waiting pooled
// query has queued so far; 0 when none waits.
func ReadRelayDatabasePoolOldestWaitMs(database RelayDatabase) int64 {
	if postgres, ok := database.(*PostgresDatabase); ok {
		return postgres.PoolOldestWaitMs()
	}
	return 0
}

// KeepPostgresClientErrorsHandled is a no-op for pgx: unlike node-postgres,
// pgx has no pooled-client EventEmitter, statement errors return to the caller,
// and idle sockets are checked for closure when the pool next reuses them.
func KeepPostgresClientErrorsHandled(_ pgPool) {}

// AbsorbPostgresIdleClientErrors is a no-op for pgx: unlike node-postgres,
// failed idle connections are detected on next checkout and closed instead of
// emitting an unhandled error.
func AbsorbPostgresIdleClientErrors(_ pgPool) {}

// reportPostgresIdleSessionTimeoutOnce logs the effective idle timeout once,
// without reading or logging the URL. URL options can override pool defaults.
func reportPostgresIdleSessionTimeoutOnce(pool pgPool) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Duration(postgresConnectionTimeoutMS)*time.Millisecond)
		defer cancel()
		client, err := pool.Acquire(ctx)
		if err != nil {
			return
		}
		defer client.Release(nil)
		result, err := client.Query(ctx, "SELECT current_setting('idle_session_timeout') AS value", nil)
		if err != nil || len(result.Rows) == 0 {
			return
		}
		infoJSON(map[string]any{
			"event":              "orca_relay_postgres_session_settings",
			"idleSessionTimeout": fmt.Sprint(result.Rows[0]["value"]),
		})
	}()
}
