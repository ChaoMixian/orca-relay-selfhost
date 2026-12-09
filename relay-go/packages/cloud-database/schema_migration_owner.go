package clouddatabase

// Port of cloud/packages/cloud-database/src/schema-migration-owner.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"time"

	postgresschema "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/postgres-schema"
)

// How long a booting instance waits for another's schema step before its boot
// fails and retries.
const migrationLockWaitMs = 60_000

var dataStatementPattern = regexp.MustCompile(`(?i)^(INSERT|UPDATE|DELETE)\b`)

// Data statements a database has run, so later boots never repeat them.
const dataChangesLedger = `CREATE TABLE IF NOT EXISTS orca_schema_data_changes (
  statement_sha256 TEXT PRIMARY KEY,
  applied_at BIGINT NOT NULL
)`

// runDataStatementOnce runs a backfill or copy by the first boot to reach it and
// records it in the same transaction.
func runDataStatementOnce(
	ctx context.Context,
	transaction CloudDatabase,
	service string,
	statement string,
) error {
	sum := sha256.Sum256([]byte(statement))
	hash := hex.EncodeToString(sum[:])
	done, err := transaction.Query(ctx,
		"SELECT 1 AS done FROM orca_schema_data_changes WHERE statement_sha256 = ?", hash)
	if err != nil {
		return err
	}
	if len(done) > 0 {
		return nil
	}
	result, err := transaction.Query(ctx, statement)
	if err != nil {
		return err
	}
	if _, err := transaction.Query(ctx,
		"INSERT INTO orca_schema_data_changes (statement_sha256, applied_at) VALUES (?, ?)",
		hash, time.Now().UnixMilli()); err != nil {
		return err
	}
	rows := int64(0)
	if len(result) > 0 {
		rows = numberValue(result[0]["changes"])
	}
	cleaned := postgresschema.SQLWithoutComments(statement)
	firstLine := cleaned
	if index := indexByte(cleaned, '\n'); index >= 0 {
		firstLine = cleaned[:index]
	}
	logJSON(map[string]any{
		"event":     fmt.Sprintf("orca_%s_postgres_schema_data_change_applied", service),
		"statement": firstLine,
		"rows":      rows,
	})
	return nil
}

func indexByte(value string, target byte) int {
	for index := range len(value) {
		if value[index] == target {
			return index
		}
	}
	return -1
}

func numberValue(value any) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case int32:
		return int64(typed)
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case uint64:
		return int64(typed)
	default:
		return 0
	}
}

// OwnedPostgresSchemaInput mirrors applyOwnedPostgresSchema's input.
type OwnedPostgresSchemaInput struct {
	// Session is the one connection that holds the session lock.
	Session          CloudDatabase
	Transaction      func(ctx context.Context, operation func(transaction CloudDatabase) error) error
	Service          string
	SchemaStatements []string
	LockTimeoutMs    int64
	BeforeSchema     func(ctx context.Context, transaction CloudDatabase) error
}

// ApplyOwnedPostgresSchema applies boot DDL and data for a service whose
// instances overlap. One boot at a time holds the service's migration lock for
// the whole list; later boots skip DDL the catalog already has and never run a
// data statement twice.
func ApplyOwnedPostgresSchema(ctx context.Context, input OwnedPostgresSchemaInput) error {
	session := input.Session
	lockKey := fmt.Sprintf("orca-%s-schema-migration", input.Service)
	if _, err := session.Query(ctx, fmt.Sprintf("SET lock_timeout = %d", migrationLockWaitMs)); err != nil {
		return err
	}
	if _, err := session.Query(ctx, "SELECT pg_advisory_lock(hashtext(?::text))", lockKey); err != nil {
		return err
	}
	defer func() {
		// A failed connection ends its session, which releases the lock as well.
		_, _ = session.Query(ctx, "SELECT pg_advisory_unlock(hashtext(?::text))", lockKey)
	}()
	if _, err := session.Query(ctx, fmt.Sprintf("SET lock_timeout = %d", input.LockTimeoutMs)); err != nil {
		return err
	}
	if _, err := session.Query(ctx, dataChangesLedger); err != nil {
		return err
	}
	if input.BeforeSchema != nil {
		beforeSchema := input.BeforeSchema
		if err := input.Transaction(ctx, func(transaction CloudDatabase) error {
			return beforeSchema(ctx, transaction)
		}); err != nil {
			return err
		}
	}
	_, err := postgresschema.ApplyPostgresSchema(
		ctx,
		input.SchemaStatements,
		func(ctx context.Context, statement string) error {
			if dataStatementPattern.MatchString(postgresschema.SQLWithoutComments(statement)) {
				return input.Transaction(ctx, func(transaction CloudDatabase) error {
					return runDataStatementOnce(ctx, transaction, input.Service, statement)
				})
			}
			_, err := session.Query(ctx, statement)
			return err
		},
		postgresschema.SchemaStartupOptions{
			EventPrefix: fmt.Sprintf("orca_%s_postgres_schema", input.Service),
			CatalogQuery: func(ctx context.Context, sql string, params []any) ([]postgresschema.SchemaCatalogRow, error) {
				rows, err := session.Query(ctx, sql, params...)
				if err != nil {
					return nil, err
				}
				output := make([]postgresschema.SchemaCatalogRow, 0, len(rows))
				for _, row := range rows {
					copied := make(postgresschema.SchemaCatalogRow, len(row))
					for key, value := range row {
						copied[key] = value
					}
					output = append(output, copied)
				}
				return output, nil
			},
		},
	)
	return err
}

// applyOwnedPostgresSchema is the unexported helper used by
// applySchemaOnUntimedPool before serving.
func applyOwnedPostgresSchema(ctx context.Context, input OwnedPostgresSchemaInput) error {
	return ApplyOwnedPostgresSchema(ctx, input)
}

func logJSON(fields map[string]any) {
	logWarnJSON(fields)
}

// AbsorbPostgresClientErrors mirrors the TS idle/checked-out client error
// listeners. pgx has no pool-level error event: acquisition and query errors
// return to callers and a released failed connection is destroyed by the
// pool. The function is retained so callers keep the same boot code.
func AbsorbPostgresClientErrors(pool any, service string) {
	_, _ = pool, service
}
