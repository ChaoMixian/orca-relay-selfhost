package database

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// PostgresLockTimeoutMS bounds boot-time DDL's wait for a lock, not how long it
// holds one.
const PostgresLockTimeoutMS int64 = 1_000

// A host that was just moved is not a candidate again for this long, so a
// desktop whose region probe flips cannot walk itself back and forth.
const RegionalRehomeDefaultHostCooldownMS int64 = 7 * 24 * 60 * 60_000

// SqlRow is one result row, keyed by column name.
type SqlRow = map[string]any

// RelayLockOptions configures QueryLocked.
type RelayLockOptions struct {
	FailIfUnavailable bool
	// Only honoured inside a transaction: SET LOCAL is a no-op in autocommit.
	LockTimeoutMs *int64
	// Report how long this lock is held to COMMIT. The hold, not the wait, is
	// what forms the queue, and nothing measured it before.
	MeasureHoldMs bool
	// Labels the measured hold; unset reads as the full-inventory lock.
	HoldSite CellLockHoldSite
	// The statement carries its own row-lock clause (a CTE locks inside the
	// statement), so none is appended. FailIfUnavailable must match that clause.
	LockClauseInStatement bool
}

// MeasuredHold is one COMMIT-held lock duration.
type MeasuredHold struct {
	HoldMs float64
	Site   CellLockHoldSite
}

// HoldMeasuringTransaction is a transaction that can report how long it held a
// measured lock before COMMIT.
type HoldMeasuringTransaction interface {
	ConsumeHold() (MeasuredHold, bool)
}

// RelayTransactionOptions tunes transaction reporting.
type RelayTransactionOptions struct {
	// ReportRetries defaults to true; set false to silence retry logs.
	ReportRetries *bool
}

func reportRetries(options *RelayTransactionOptions) bool {
	if options == nil || options.ReportRetries == nil {
		return true
	}
	return *options.ReportRetries
}

// RelayDatabase is the database surface the relay packages share.
type RelayDatabase interface {
	Dialect() string
	Query(ctx context.Context, sql string, params []any) ([]SqlRow, error)
	// QueryPriority jumps ahead of every queued Query for the next free
	// connection; see PostgresPoolPressure.
	QueryPriority(ctx context.Context, sql string, params []any) ([]SqlRow, error)
	QueryLocked(ctx context.Context, sql string, params []any, options RelayLockOptions) ([]SqlRow, error)
	// Transaction runs operation inside a transaction and retries transient
	// PostgreSQL aborts with the same work on a fresh pooled client.
	Transaction(ctx context.Context, operation func(ctx context.Context, transaction RelayDatabase) error, options *RelayTransactionOptions) error
	// CommitWithFinal writes RETURNING rows and COMMIT in one PostgreSQL
	// message; false means the transaction already rolled back.
	CommitWithFinal(ctx context.Context, sql string, params []any) (bool, error)
	Close() error
}

// CommitWithFinalWrite is the final RETURNING write and COMMIT in one PostgreSQL
// message, avoiding a lock-held round trip; false means already rolled back.
func CommitWithFinalWrite(ctx context.Context, database RelayDatabase, sql string, params []any) (bool, error) {
	return database.CommitWithFinal(ctx, sql, params)
}

func setLocalLockTimeout(milliseconds int64) (string, error) {
	if milliseconds < 1 {
		return "", errors.New("invalid_lock_timeout")
	}
	return fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", milliseconds), nil
}

func lockedStatement(sql string, options RelayLockOptions) string {
	if options.LockClauseInStatement {
		return sql
	}
	if options.FailIfUnavailable {
		return sql + " FOR UPDATE NOWAIT"
	}
	return sql + " FOR UPDATE"
}

// recordMeasuredHold drains a transaction's measured hold into the samples.
func recordMeasuredHold(holds *CellInventoryHoldSamples, transaction any) {
	measuring, ok := transaction.(HoldMeasuringTransaction)
	if !ok {
		return
	}
	if hold, held := measuring.ConsumeHold(); held {
		holds.Record(hold.HoldMs, hold.Site)
	}
}

// postgresSQL rewrites `?` placeholders to `$n`, exactly like the TypeScript.
func postgresSQL(sql string) string {
	var builder strings.Builder
	builder.Grow(len(sql) + 8)
	index := 0
	for position := 0; position < len(sql); position++ {
		character := sql[position]
		if character == '?' {
			index++
			builder.WriteByte('$')
			builder.WriteString(strconv.Itoa(index))
			continue
		}
		builder.WriteByte(character)
	}
	return builder.String()
}

var (
	returnsRowsPrefix    = regexp.MustCompile(`(?i)^\s*(select|with)`)
	returnsRowsReturning = regexp.MustCompile(`(?i)returning`)
)

// returnsRows mirrors the TypeScript heuristic: a statement returns rows when
// it starts with SELECT/WITH or carries RETURNING.
func returnsRows(sql string) bool {
	return returnsRowsPrefix.MatchString(sql) || returnsRowsReturning.MatchString(sql)
}

// inlinePostgresParameters renders literals for a simple-query message, which
// carries no bind parameters. Only safe integers and strings: anything else is
// a caller bug, not something to stringify.
func inlinePostgresParameters(sql string, params []any, client pgQueryClient) (string, error) {
	var builder strings.Builder
	builder.Grow(len(sql) + len(params)*8)
	index := 0
	for position := 0; position < len(sql); position++ {
		character := sql[position]
		if character != '?' {
			builder.WriteByte(character)
			continue
		}
		var value any
		if index < len(params) {
			value = params[index]
		}
		index++
		literal, ok := inlineParameterLiteral(value)
		if !ok {
			if text, isString := value.(string); isString {
				builder.WriteString(client.EscapeLiteral(text))
				continue
			}
			return "", errors.New("unsupported_inline_parameter")
		}
		builder.WriteString(literal)
	}
	if index != len(params) {
		return "", errors.New("inline_parameter_count_mismatch")
	}
	return builder.String(), nil
}

// inlineParameterLiteral renders a safe integer, the only numeric literal the
// TypeScript inlines.
func inlineParameterLiteral(value any) (string, bool) {
	switch typed := value.(type) {
	case int:
		return strconv.Itoa(typed), true
	case int8:
		return strconv.FormatInt(int64(typed), 10), true
	case int16:
		return strconv.FormatInt(int64(typed), 10), true
	case int32:
		return strconv.FormatInt(int64(typed), 10), true
	case int64:
		return strconv.FormatInt(typed, 10), true
	case uint:
		if uint64(typed) <= math.MaxInt64 {
			return strconv.FormatUint(uint64(typed), 10), true
		}
	case uint8:
		return strconv.FormatUint(uint64(typed), 10), true
	case uint16:
		return strconv.FormatUint(uint64(typed), 10), true
	case uint32:
		return strconv.FormatUint(uint64(typed), 10), true
	case uint64:
		if typed <= math.MaxInt64 {
			return strconv.FormatUint(typed, 10), true
		}
	case float64:
		if typed == math.Trunc(typed) && math.Abs(typed) <= 1<<53-1 {
			return strconv.FormatInt(int64(typed), 10), true
		}
	case float32:
		value := float64(typed)
		if value == math.Trunc(value) && math.Abs(value) <= 1<<53-1 {
			return strconv.FormatInt(int64(value), 10), true
		}
	}
	return "", false
}

// durationMs is the milliseconds elapsed since start.
func durationMs(start time.Time) float64 {
	return float64(time.Since(start)) / float64(time.Millisecond)
}
