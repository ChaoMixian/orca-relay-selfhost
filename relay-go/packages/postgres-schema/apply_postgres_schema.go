package postgresschema

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"os"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	retryableSchemaCode        = "57014"
	lockNotAvailable           = "55P03"
	defaultRetryDeadlineMs     = int64(30_000)
	retryBaseDelayMs           = int64(250)
	retryMaxDelayMs            = int64(2_000)
	defaultSchemaEventPrefix   = "orca_relay_postgres_schema"
	schemaDeferrableMarker     = `^\s*--[^\n]*\bschema-deferrable\b`
	createTableIfNotExistsExpr = `^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b`
	createIndexIfNotExistsExpr = `^CREATE\s+(?:UNIQUE\s+)?INDEX\s+IF\s+NOT\s+EXISTS\b`
	alterTableAddConstraint    = `^ALTER\s+TABLE\s+\S+\s+ADD\s+CONSTRAINT\b`
	dropIndexIfExists          = `^DROP\s+INDEX\s+(?:CONCURRENTLY\s+)?IF\s+EXISTS\b`
)

var (
	schemaDeferrablePattern     = regexp.MustCompile(schemaDeferrableMarker)
	createTableIfNotExists      = regexp.MustCompile(`(?i)` + createTableIfNotExistsExpr)
	createIndexIfNotExists      = regexp.MustCompile(`(?i)` + createIndexIfNotExistsExpr)
	alterTableAddConstraintExpr = regexp.MustCompile(`(?i)` + alterTableAddConstraint)
	dropIndexIfExistsExpr       = regexp.MustCompile(`(?i)` + dropIndexIfExists)
)

// SchemaStartupOptions configures schema application at boot.
type SchemaStartupOptions struct {
	// Enables the catalog pre-check. Without it every lock-taking statement is
	// sent as before.
	CatalogQuery    SchemaCatalogQuery
	EventPrefix     string
	Now             func() int64
	Random          func() float64
	RetryDeadlineMs *int64
	// Only for a caller with no catalog pre-check, where a lock timeout still
	// says nothing about whether the object exists.
	RetryLockTimeout bool
	Wait             func(ctx context.Context, delayMs int64) error
}

// SchemaApplySummary counts what a boot schema pass did.
type SchemaApplySummary struct {
	Ran      int `json:"ran"`
	Skipped  int `json:"skipped"`
	Deferred int `json:"deferred"`
}

// SchemaQuery runs one schema statement verbatim.
type SchemaQuery func(ctx context.Context, statement string) error

// SchemaDeferrable reports whether a leading schema-deferrable marker permits
// deferral. Read raw text because classification strips comments; the next
// boot retries unapplied work.
func SchemaDeferrable(statement string) bool {
	return schemaDeferrablePattern.MatchString(statement)
}

func retrySchemaDelayMs(attempt int, random func() float64) int64 {
	exponent := math.Pow(2, float64(attempt-1))
	ceiling := min(float64(retryBaseDelayMs)*exponent, float64(retryMaxDelayMs))
	return int64(math.Ceil(ceiling * (0.5 + random()*0.5)))
}

func waitSchemaDelay(ctx context.Context, delayMs int64) error {
	timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type schemaErrorInfo struct {
	code       string
	constraint string
}

func schemaErrorDetails(err error) schemaErrorInfo {
	var pgError *pgconn.PgError
	if errors.As(err, &pgError) {
		return schemaErrorInfo{code: pgError.Code, constraint: pgError.ConstraintName}
	}
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return schemaErrorInfo{code: coder.Code()}
	}
	var sqlStater interface{ SQLState() string }
	if errors.As(err, &sqlStater) {
		return schemaErrorInfo{code: sqlStater.SQLState()}
	}
	return schemaErrorInfo{}
}

// Concurrent CREATE losers can hit catalog 23505 or repeated name-check
// 42710/42P07; the next attempt is a no-op.
func concurrentCreateCollision(value schemaErrorInfo, sql string) bool {
	if createTableIfNotExists.MatchString(sql) {
		return (value.code == "23505" && value.constraint == "pg_type_typname_nsp_index") ||
			value.code == "42710" ||
			value.code == "42P07"
	}
	if createIndexIfNotExists.MatchString(sql) {
		return (value.code == "23505" && value.constraint == "pg_class_relname_nsp_index") ||
			value.code == "42P07"
	}
	return false
}

func constraintAlreadyApplied(err error, sql string) bool {
	return alterTableAddConstraintExpr.MatchString(sql) && schemaErrorDetails(err).code == "42710"
}

// IF EXISTS resolves before locking; another director's DROP can commit
// between them and produce benign 42704.
func dropAlreadyApplied(err error, sql string) bool {
	return dropIndexIfExistsExpr.MatchString(sql) && schemaErrorDetails(err).code == "42704"
}

func retryableSchemaError(value schemaErrorInfo, sql string) bool {
	return value.code == retryableSchemaCode || concurrentCreateCollision(value, sql)
}

func consoleJSON(write func(...any), fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	write(string(encoded))
}

func logInfo(fields map[string]any) {
	consoleJSON(func(v ...any) { fmt.Fprintln(os.Stdout, v...) }, fields)
}

func logWarn(fields map[string]any) {
	consoleJSON(func(v ...any) { fmt.Fprintln(os.Stderr, v...) }, fields)
}

func logError(fields map[string]any) {
	consoleJSON(func(v ...any) { fmt.Fprintln(os.Stderr, v...) }, fields)
}

func randFloat64() float64 { return rand.Float64() }

// Precheck immediately before each statement so prior creates in this boot are
// visible.
func nothingToDo(
	ctx context.Context,
	target *SchemaLockTarget,
	options SchemaStartupOptions,
	eventPrefix string,
) (bool, error) {
	catalogQuery := options.CatalogQuery
	if catalogQuery == nil || target == nil {
		return false, nil
	}
	presence, err := CatalogObjectPresence(ctx, catalogQuery, target)
	if err != nil {
		return false, err
	}
	if presence.Present != (target.SkipWhen == SchemaSkipWhenPresent) {
		return false, nil
	}
	fields := map[string]any{
		"event": fmt.Sprintf("%s_object_%s", eventPrefix, target.SkipWhen),
		"kind":  target.Kind,
		"name":  target.Name,
	}
	if target.Kind != SchemaLockIndexName {
		fields["table"] = target.Table
	}
	if presence.IndisValid != nil {
		fields["indisvalid"] = presence.IndisValid
	}
	logInfo(fields)
	return true, nil
}

// ApplyPostgresSchema applies statements in order, skipping objects the catalog
// proves present (or absent for drops) and retrying transient lock failures
// until the wall-clock deadline.
func ApplyPostgresSchema(
	ctx context.Context,
	statements []string,
	query SchemaQuery,
	options SchemaStartupOptions,
) (SchemaApplySummary, error) {
	eventPrefix := options.EventPrefix
	if eventPrefix == "" {
		eventPrefix = defaultSchemaEventPrefix
	}
	now := options.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	random := options.Random
	if random == nil {
		random = randFloat64
	}
	pause := options.Wait
	if pause == nil {
		pause = waitSchemaDelay
	}
	retryDeadlineMs := defaultRetryDeadlineMs
	if options.RetryDeadlineMs != nil {
		retryDeadlineMs = *options.RetryDeadlineMs
	}
	deadlineAt := now() + retryDeadlineMs
	summary := SchemaApplySummary{}

	for _, statement := range statements {
		// Throws when an index or column statement's target cannot be read,
		// rather than sending it unchecked into the lock queue.
		target, err := RequireSchemaLockTarget(statement)
		if err != nil {
			return summary, err
		}
		skip, err := nothingToDo(ctx, target, options, eventPrefix)
		if err != nil {
			return summary, err
		}
		if skip {
			summary.Skipped++
			continue
		}
		sql := SQLWithoutComments(statement)
		attempt := 1
		for {
			err := query(ctx, statement)
			if err == nil {
				summary.Ran++
				break
			}
			if constraintAlreadyApplied(err, sql) || dropAlreadyApplied(err, sql) {
				summary.Skipped++
				break
			}
			info := schemaErrorDetails(err)
			code := info.code
			// Prechecked missing objects lost the lock queue; retries would
			// park writers for another timeout, so fail once.
			if code == lockNotAvailable && !options.RetryLockTimeout {
				// Deferrable DDL yields instead of restarting every director
				// into the same continuously written table's lock queue.
				if SchemaDeferrable(statement) {
					logWarn(map[string]any{
						"event":     fmt.Sprintf("%s_object_deferred", eventPrefix),
						"code":      code,
						"kind":      targetKind(target),
						"name":      targetName(target),
						"statement": firstLine(sql),
						"detail":    "could not take its lock; left unapplied for the next boot to retry",
					})
					summary.Deferred++
					break
				}
				logError(map[string]any{
					"event":     fmt.Sprintf("%s_lock_timeout", eventPrefix),
					"code":      code,
					"statement": firstLine(sql),
					"detail":    "boot-time DDL could not take its lock; retrying would requeue every writer",
				})
				return summary, err
			}
			// Re-ask catalog after concurrent creation; retrying CREATE INDEX
			// re-takes SHARE for an existing object.
			if concurrentCreateCollision(info, sql) {
				again, catalogErr := nothingToDo(ctx, target, options, eventPrefix)
				if catalogErr != nil {
					return summary, catalogErr
				}
				if again {
					summary.Skipped++
					break
				}
			}
			remainingMs := deadlineAt - now()
			retryable := retryableSchemaError(info, sql) ||
				(code == lockNotAvailable && options.RetryLockTimeout)
			if !retryable || remainingMs <= 0 {
				if retryable {
					logWarn(map[string]any{
						"event":    fmt.Sprintf("%s_retry_exhausted", eventPrefix),
						"code":     code,
						"attempts": attempt,
					})
				}
				return summary, err
			}
			delayMs := min(remainingMs, retrySchemaDelayMs(attempt, random))
			logWarn(map[string]any{
				"event":   fmt.Sprintf("%s_retry", eventPrefix),
				"code":    code,
				"attempt": attempt,
				"delayMs": delayMs,
			})
			if err := pause(ctx, delayMs); err != nil {
				return summary, err
			}
			attempt++
		}
	}
	logInfo(map[string]any{
		"event":    fmt.Sprintf("%s_applied", eventPrefix),
		"ran":      summary.Ran,
		"skipped":  summary.Skipped,
		"deferred": summary.Deferred,
	})
	return summary, nil
}

func targetKind(target *SchemaLockTarget) any {
	if target == nil {
		return nil
	}
	return target.Kind
}

func targetName(target *SchemaLockTarget) any {
	if target == nil {
		return nil
	}
	return target.Name
}

func firstLine(sql string) string {
	for index := 0; index < len(sql); index++ {
		if sql[index] == '\n' {
			return sql[:index]
		}
	}
	return sql
}
