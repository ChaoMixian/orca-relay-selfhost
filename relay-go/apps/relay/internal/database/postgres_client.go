package database

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	postgresConnectionTimeoutMS      = 2_000
	postgresIdleTransactionTimeoutMS = 5_000
	postgresIdleSessionTimeoutMS     = 30_000
	postgresTransactionAttempts      = 3
	postgresRetryMaxDelayMS          = 25
	// pg-pool's default idleTimeoutMillis.
	postgresIdleTimeoutMS = 10_000
)

// PgQueryResult is what one statement returned.
type PgQueryResult struct {
	Rows     []SqlRow
	RowCount int64
}

// pgQueryClient is the subset of a pooled connection the database layer uses.
type pgQueryClient interface {
	Query(ctx context.Context, sql string, args []any) (PgQueryResult, error)
	SimpleQuery(ctx context.Context, sql string) error
	EscapeLiteral(value string) string
	Release(err error)
	// ConnectionKey identifies the physical connection across checkouts.
	ConnectionKey() any
}

// PoolMetrics is the instantaneous pool census.
type PoolMetrics struct {
	TotalCount int
	IdleCount  int
}

// pgPool abstracts the connection pool so tests can stand in a fake.
type pgPool interface {
	Acquire(ctx context.Context) (pgQueryClient, error)
	MaxConns() int32
	Metrics() PoolMetrics
	Close()
}

// pgxNativePool is a small connection pool over pgx. The relay only needs a
// bounded set of reusable connections; keeping it here avoids pulling a second
// pool dependency into the module.
type pgxNativePool struct {
	config *pgx.ConnConfig
	max    int32

	mu         sync.Mutex
	checkedOut int
	total      int
	idle       []idleConnection
	closed     bool
	notify     chan struct{}
}

func newPgxNativePool(config *pgx.ConnConfig, max int32) *pgxNativePool {
	return &pgxNativePool{
		config: config,
		max:    max,
		notify: make(chan struct{}),
	}
}

func (p *pgxNativePool) MaxConns() int32 { return p.max }

func (p *pgxNativePool) Metrics() PoolMetrics {
	p.mu.Lock()
	defer p.mu.Unlock()
	return PoolMetrics{TotalCount: p.total, IdleCount: len(p.idle)}
}

func (p *pgxNativePool) Acquire(ctx context.Context) (pgQueryClient, error) {
	for {
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, &poolAcquireFailure{err: errors.New("pool is closed")}
		}
		if p.checkedOut < int(p.max) {
			p.checkedOut++
			connection := p.takeIdleLocked()
			if connection != nil || p.total < int(p.max) {
				if connection == nil {
					p.total++
				}
				p.mu.Unlock()
				if connection == nil {
					dialed, err := pgx.ConnectConfig(ctx, p.config)
					if err != nil {
						p.mu.Lock()
						p.total--
						p.checkedOut--
						p.signalLocked()
						p.mu.Unlock()
						return nil, &poolAcquireFailure{err: err}
					}
					return &pgxNativeClient{connection: dialed, pool: p}, nil
				}
				return &pgxNativeClient{connection: connection, pool: p}, nil
			}
			p.checkedOut--
		}
		wait := p.notify
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, &poolAcquireFailure{err: ctx.Err()}
		case <-wait:
		}
	}
}

type idleConnection struct {
	connection *pgx.Conn
	since      int64
}

func (p *pgxNativePool) takeIdleLocked() *pgx.Conn {
	for len(p.idle) > 0 {
		last := len(p.idle) - 1
		idle := p.idle[last]
		p.idle = p.idle[:last]
		if idle.connection.IsClosed() || idle.connection.PgConn().TxStatus() != 'I' ||
			unixMilli()-idle.since > int64(postgresIdleTimeoutMS) {
			p.total--
			_ = idle.connection.Close(context.Background())
			continue
		}
		return idle.connection
	}
	return nil
}

func (p *pgxNativePool) release(connection *pgx.Conn, err error) {
	p.mu.Lock()
	p.checkedOut--
	if err != nil || p.closed {
		p.total--
		p.signalLocked()
		p.mu.Unlock()
		_ = connection.Close(context.Background())
		return
	}
	p.idle = append(p.idle, idleConnection{connection: connection, since: unixMilli()})
	p.signalLocked()
	p.mu.Unlock()
}

func (p *pgxNativePool) signalLocked() {
	close(p.notify)
	p.notify = make(chan struct{})
}

func (p *pgxNativePool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	idle := p.idle
	p.idle = nil
	p.total -= len(idle)
	p.signalLocked()
	p.mu.Unlock()
	for _, conn := range idle {
		_ = conn.connection.Close(context.Background())
	}
}

type pgxNativeClient struct {
	connection *pgx.Conn
	pool       *pgxNativePool
}

func (c *pgxNativeClient) Query(ctx context.Context, sql string, args []any) (PgQueryResult, error) {
	rows, err := c.connection.Query(ctx, sql, args...)
	if err != nil {
		return PgQueryResult{}, err
	}
	fields := rows.FieldDescriptions()
	result := PgQueryResult{}
	for rows.Next() {
		values, valuesErr := rows.Values()
		if valuesErr != nil {
			rows.Close()
			return PgQueryResult{}, valuesErr
		}
		row := make(SqlRow, len(fields))
		for index, field := range fields {
			if index < len(values) {
				row[field.Name] = values[index]
			}
		}
		result.Rows = append(result.Rows, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return PgQueryResult{}, err
	}
	result.RowCount = rows.CommandTag().RowsAffected()
	return result, nil
}

func (c *pgxNativeClient) SimpleQuery(ctx context.Context, sql string) error {
	_, err := c.connection.PgConn().Exec(ctx, sql).ReadAll()
	return err
}

func (c *pgxNativeClient) EscapeLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func (c *pgxNativeClient) Release(err error) {
	c.pool.release(c.connection, err)
}

func (c *pgxNativeClient) ConnectionKey() any {
	if c.connection == nil {
		return nil
	}
	return c.connection
}

func unixMilli() int64 { return time.Now().UnixMilli() }

func errorMessageOf(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// errorCodeOf reads the SQLSTATE or errno a driver attached to an error.
func errorCodeOf(err error) string {
	if err == nil {
		return ""
	}
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	type sqlStater interface{ SQLState() string }
	var stater sqlStater
	if errors.As(err, &stater) {
		return stater.SQLState()
	}
	return ""
}

func containsString(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
