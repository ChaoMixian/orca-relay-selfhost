package clouddatabase

// Port of cloud/packages/cloud-database/src/cloud-leader-lock.ts.

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	leaderConnectionTimeoutMs = int64(2_000)
	leaderStatementTimeoutMs  = int64(5_000)
	// Client-side: a check whose reply never comes (a half-open connection)
	// still ends in time.
	leaderQueryTimeoutMs = int64(10_000)
	leaderPollMs         = int64(5_000)
	// Also keeps the session from idling out; a check that fails ends
	// leadership.
	leaderCheckMs = int64(15_000)
)

// Leadership mirrors the TS Leadership type. Lost closes when the lock may be
// gone: its connection failed or a check did not come back.
type Leadership struct {
	Lost        <-chan struct{}
	Transaction func(ctx context.Context, operation func(transaction CloudDatabase) error) error
	Release     func() error
}

// AcquireLeadership waits until this process holds the session advisory lock
// for key, so only one instance runs singleton work across a revision
// rollover. Without a database URL it is held at once and its transactions are
// the given database's.
func AcquireLeadership(input AcquireLeadershipInput) (*Leadership, error) {
	if input.DatabaseURL == "" {
		lost := make(chan struct{})
		var once bool
		return &Leadership{
			Lost: lost,
			Transaction: func(ctx context.Context, operation func(transaction CloudDatabase) error) error {
				return input.Database.Transaction(ctx, operation)
			},
			Release: func() error {
				if !once {
					once = true
					close(lost)
				}
				return nil
			},
		}, nil
	}
	ctx := input.Signal
	pollMs := input.PollMs
	if pollMs <= 0 {
		pollMs = leaderPollMs
	}
	checkMs := input.CheckMs
	if checkMs <= 0 {
		checkMs = leaderCheckMs
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		connectionConfig, err := pgx.ParseConfig(input.DatabaseURL)
		if err != nil {
			return nil, err
		}
		connectionConfig.ConnectTimeout = time.Duration(leaderConnectionTimeoutMs) * time.Millisecond
		connectionConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%d", leaderStatementTimeoutMs)
		if input.ApplicationName != "" {
			connectionConfig.RuntimeParams["application_name"] = input.ApplicationName + "/leader"
		}
		connectionConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
			dialer := &net.Dialer{KeepAlive: 30 * time.Second, Timeout: time.Duration(leaderConnectionTimeoutMs) * time.Millisecond}
			return dialer.DialContext(ctx, network, address)
		}
		connection, err := pgx.ConnectConfig(ctx, connectionConfig)
		if err != nil {
			if ctx.Err() != nil {
				return nil, err
			}
			logWarnJSON(map[string]any{"event": "orca_leader_lock_connection_failed", "key": input.Key})
			if err := sleepContext(ctx, time.Duration(pollMs)*time.Millisecond); err != nil {
				return nil, err
			}
			continue
		}
		for {
			rows, err := connection.Query(ctx,
				"SELECT pg_try_advisory_lock(hashtext($1::text)) AS locked", input.Key)
			if err != nil {
				_ = connection.Close(context.WithoutCancel(ctx))
				if ctx.Err() != nil {
					return nil, err
				}
				logWarnJSON(map[string]any{"event": "orca_leader_lock_connection_failed", "key": input.Key})
				goto retry
			}
			locked := false
			if rows.Next() {
				if values, err := rows.Values(); err == nil && len(values) > 0 {
					locked, _ = values[0].(bool)
				}
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				_ = connection.Close(context.WithoutCancel(ctx))
				if ctx.Err() != nil {
					return nil, err
				}
				logWarnJSON(map[string]any{"event": "orca_leader_lock_connection_failed", "key": input.Key})
				goto retry
			}
			if locked {
				return holdLeadership(ctx, connection, checkMs), nil
			}
			if err := sleepContext(ctx, time.Duration(pollMs)*time.Millisecond); err != nil {
				_ = connection.Close(context.WithoutCancel(ctx))
				return nil, err
			}
		}
	retry:
		if err := sleepContext(ctx, time.Duration(pollMs)*time.Millisecond); err != nil {
			return nil, err
		}
	}
}

func sleepContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func holdLeadership(ctx context.Context, connection *pgx.Conn, checkMs int64) *Leadership {
	lost := make(chan struct{})
	var lostOnce sync.Once
	markLost := func() { lostOnce.Do(func() { close(lost) }) }
	done := make(chan struct{})
	var closeOnce sync.Once
	var mu sync.Mutex
	released := false
	checkCtx, stopCheck := context.WithCancel(context.WithoutCancel(ctx))
	// One check at a time: the next is scheduled only after the last came back.
	go func() {
		ticker := time.NewTicker(time.Duration(checkMs) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-checkCtx.Done():
				return
			case <-ticker.C:
				queryCtx, queryCancel := context.WithTimeout(checkCtx, time.Duration(leaderQueryTimeoutMs)*time.Millisecond)
				mu.Lock()
				_, err := connection.Exec(queryCtx, "SELECT 1")
				wasReleased := released
				mu.Unlock()
				queryCancel()
				if err != nil {
					if !wasReleased {
						logWarnJSON(map[string]any{"event": "orca_leader_lock_lost"})
					}
					markLost()
					_ = connection.Close(context.Background())
					return
				}
			}
		}
	}()
	return &Leadership{
		Lost: lost,
		Transaction: func(ctx context.Context, operation func(transaction CloudDatabase) error) error {
			mu.Lock()
			defer mu.Unlock()
			return RunClientTransaction(ctx, connection, operation)
		},
		Release: func() error {
			mu.Lock()
			defer mu.Unlock()
			released = true
			stopCheck()
			closeOnce.Do(func() { close(done) })
			// Ending the session releases the lock.
			err := connection.Close(context.Background())
			markLost()
			return err
		},
	}
}

// AcquireLeadershipInput mirrors acquireLeadership's input object.
type AcquireLeadershipInput struct {
	DatabaseURL     string
	Database        CloudDatabase
	Key             string
	ApplicationName string
	Signal          context.Context
	PollMs          int64
	CheckMs         int64
}
