package database

import (
	"context"
	"time"
)

// RelayRuntimeObserver records database operation latency.
type RelayRuntimeObserver interface {
	RecordSQL(durationMs float64, success bool)
}

func timedRelayOperation[T any](
	operation func() (T, error),
	observe func(durationMs float64, success bool),
	isExpectedError func(error) bool,
) (T, error) {
	startedAt := time.Now()
	result, err := operation()
	if err == nil {
		observe(durationMs(startedAt), true)
		return result, nil
	}
	expected := false
	if isExpectedError != nil {
		expected = isExpectedError(err)
	}
	observe(durationMs(startedAt), expected)
	return result, err
}

type observedRelayDatabase struct {
	database RelayDatabase
	observer RelayRuntimeObserver
}

// ObserveRelayDatabase wraps a database so every operation reports its
// duration to the observer.
func ObserveRelayDatabase(database RelayDatabase, observer RelayRuntimeObserver) RelayDatabase {
	return &observedRelayDatabase{database: database, observer: observer}
}

func (o *observedRelayDatabase) Dialect() string { return o.database.Dialect() }

func (o *observedRelayDatabase) Query(ctx context.Context, sql string, params []any) ([]SqlRow, error) {
	return timedRelayOperation(
		func() ([]SqlRow, error) { return o.database.Query(ctx, sql, params) },
		o.observer.RecordSQL, nil,
	)
}

func (o *observedRelayDatabase) QueryPriority(ctx context.Context, sql string, params []any) ([]SqlRow, error) {
	return timedRelayOperation(
		func() ([]SqlRow, error) { return o.database.QueryPriority(ctx, sql, params) },
		o.observer.RecordSQL, nil,
	)
}

func (o *observedRelayDatabase) QueryLocked(ctx context.Context, sql string, params []any, options RelayLockOptions) ([]SqlRow, error) {
	return timedRelayOperation(
		func() ([]SqlRow, error) { return o.database.QueryLocked(ctx, sql, params, options) },
		o.observer.RecordSQL,
		func(err error) bool {
			// NOWAIT contention is an intentional sweep deferral, not a
			// SQL-health failure.
			return options.FailIfUnavailable && err != nil && err.Error() == "database_lock_unavailable"
		},
	)
}

func (o *observedRelayDatabase) Transaction(
	ctx context.Context,
	operation func(ctx context.Context, transaction RelayDatabase) error,
	options *RelayTransactionOptions,
) error {
	return o.database.Transaction(ctx, func(ctx context.Context, transaction RelayDatabase) error {
		return operation(ctx, ObserveRelayDatabase(transaction, o.observer))
	}, options)
}

func (o *observedRelayDatabase) CommitWithFinal(ctx context.Context, sql string, params []any) (bool, error) {
	return timedRelayOperation(
		func() (bool, error) { return o.database.CommitWithFinal(ctx, sql, params) },
		o.observer.RecordSQL, nil,
	)
}

func (o *observedRelayDatabase) Close() error { return o.database.Close() }
