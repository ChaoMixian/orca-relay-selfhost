package database

import "context"

// Retry only unreachable PostgreSQL. Reapplying DDL after lock/statement/
// capacity errors (55P03/57014/53300) requeues ahead of writers, so these remain
// terminal at boot.
func isBootDatabaseUnreachable(err error) bool {
	code := PostgresErrorCodeCategory(err)
	return IsPostgresPoolConnectFailure(err) || code == "08001" || code == "08006"
}

// Proxy cold starts can exceed the request pool's 2s connect timeout; retry
// longer than cold start but shorter than the restart loop.
var bootOpenRetry = DatabaseStartupRetryPolicy{
	Attempts:    20,
	WindowMs:    45_000,
	BaseDelayMs: 250,
	MaxDelayMs:  4_000,
	JitterMs:    250,
	IsRetryable: isBootDatabaseUnreachable,
}

type bootDatabaseErrorFields struct {
	Code              string `json:"code"`
	ConnectionTimeout bool   `json:"connectionTimeout"`
}

func bootDatabaseErrorFieldsOf(err error) bootDatabaseErrorFields {
	return bootDatabaseErrorFields{
		Code:              PostgresErrorCodeCategory(err),
		ConnectionTimeout: IsPostgresPoolConnectTimeout(err),
	}
}

type bootRetryLog struct {
	Event             string `json:"event"`
	Attempt           int    `json:"attempt"`
	DelayMs           int64  `json:"delayMs"`
	Code              string `json:"code"`
	ConnectionTimeout bool   `json:"connectionTimeout"`
}

// OpenRelayDatabaseAtBoot opens the relay database, retrying unreachable
// PostgreSQL within a bounded window.
func OpenRelayDatabaseAtBoot(
	ctx context.Context,
	input RelayDatabaseOpenInput,
	open func(context.Context, RelayDatabaseOpenInput) (RelayDatabase, error),
) (RelayDatabase, error) {
	if open == nil {
		open = OpenRelayDatabase
	}
	return RetryTransientDatabaseStartup(
		ctx,
		func() (RelayDatabase, error) { return open(ctx, input) },
		bootOpenRetry,
		DatabaseStartupRetryObserver{
			OnRetry: func(attempt int, delayMs int64, err error) {
				fields := bootDatabaseErrorFieldsOf(err)
				warnJSON(bootRetryLog{
					Event:             "orca_relay_boot_database_retry",
					Attempt:           attempt,
					DelayMs:           delayMs,
					Code:              fields.Code,
					ConnectionTimeout: fields.ConnectionTimeout,
				})
			},
			OnRecovered: func(attempts int) {
				warnJSON(map[string]any{
					"event":    "orca_relay_boot_database_recovered",
					"attempts": attempts,
				})
			},
			OnGaveUp: func(attempts int, err error, retryable bool) {
				fields := bootDatabaseErrorFieldsOf(err)
				warnJSON(map[string]any{
					"event":             "orca_relay_boot_database_failed",
					"attempts":          attempts,
					"retryable":         retryable,
					"code":              fields.Code,
					"connectionTimeout": fields.ConnectionTimeout,
				})
			},
		},
	)
}
