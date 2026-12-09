package database

import (
	"regexp"
)

// QueryFailurePhase says where a failed query stopped.
type QueryFailurePhase string

const (
	QueryFailureAcquire QueryFailurePhase = "acquire"
	QueryFailureExecute QueryFailurePhase = "execute"
)

var recognizedErrorCodes = map[string]struct{}{
	"57014":        {},
	"55P03":        {},
	"40P01":        {},
	"40001":        {},
	"53300":        {},
	"57P01":        {},
	"57P02":        {},
	"57P03":        {},
	"08000":        {},
	"08001":        {},
	"08003":        {},
	"08006":        {},
	"ECONNRESET":   {},
	"ECONNREFUSED": {},
	"ETIMEDOUT":    {},
	"EPIPE":        {},
}

// PostgresErrorCodeCategory returns a recognised SQLSTATE or errno, or
// 'unknown': whatever else a driver attached to `code` is not a bounded log
// category.
func PostgresErrorCodeCategory(err error) string {
	code := errorCodeOf(err)
	if _, known := recognizedErrorCodes[code]; known {
		return code
	}
	return "unknown"
}

// QueryFailurePool is the pool census captured with a failed query.
type QueryFailurePool struct {
	TotalCount   int
	IdleCount    int
	WaitingCount int
}

// QueryFailureInput reports one failed query.
type QueryFailureInput struct {
	Error error
	Phase QueryFailurePhase
	SQL   string
	// Transient is the routing verdict, supplied by the caller that owns it.
	Transient bool
	ElapsedMs float64
	Pool      QueryFailurePool
}

var controlRenewalPattern = regexp.MustCompile(`(?i)^\s*WITH\s+assignment_state\s+AS\s+MATERIALIZED\b`)

type queryFailureLog struct {
	Event             string `json:"event"`
	Phase             string `json:"phase"`
	Operation         string `json:"operation"`
	Code              string `json:"code"`
	ConnectionTimeout bool   `json:"connectionTimeout"`
	Transient         bool   `json:"transient"`
	ElapsedMs         int64  `json:"elapsedMs"`
	PoolTotal         int    `json:"poolTotal"`
	PoolIdle          int    `json:"poolIdle"`
	PoolWaiting       int    `json:"poolWaiting"`
}

// ReportPostgresQueryFailure emits only bounded categories: error messages and
// SQL can contain credentials or identities.
func ReportPostgresQueryFailure(input QueryFailureInput) {
	operation := "other"
	if controlRenewalPattern.MatchString(input.SQL) {
		operation = "control-renewal"
	}
	elapsed := int64(0)
	if input.ElapsedMs > 0 {
		elapsed = int64(roundHalfUp(input.ElapsedMs))
	}
	warnJSON(queryFailureLog{
		Event:             "orca_relay_postgres_query_failed",
		Phase:             string(input.Phase),
		Operation:         operation,
		Code:              PostgresErrorCodeCategory(input.Error),
		ConnectionTimeout: IsPostgresPoolConnectTimeout(input.Error),
		Transient:         input.Transient,
		ElapsedMs:         elapsed,
		PoolTotal:         input.Pool.TotalCount,
		PoolIdle:          input.Pool.IdleCount,
		PoolWaiting:       input.Pool.WaitingCount,
	})
}

func roundHalfUp(value float64) float64 {
	if value < 0 {
		return 0
	}
	return float64(int64(value + 0.5))
}
