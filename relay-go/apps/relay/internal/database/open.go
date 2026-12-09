package database

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	_ "modernc.org/sqlite"

	postgresschema "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/postgres-schema"
)

func applySchema(ctx context.Context, database RelayDatabase) error {
	for _, statement := range splitSchemaStatements(schema) {
		if _, err := database.Query(ctx, statement, nil); err != nil {
			return err
		}
	}
	columnMigrations := []struct {
		table      string
		column     string
		definition string
	}{
		{"relay_control_capabilities", "idle_regional_rehome", "BIGINT NOT NULL DEFAULT 0"},
		{"relay_region_rehome_attempts", "source_generation", "BIGINT NOT NULL DEFAULT 0"},
		{"relay_cell_connection_limits", "reported_hard_cap", "BIGINT"},
	}
	for _, migration := range columnMigrations {
		columns, err := database.Query(ctx, "SELECT name FROM pragma_table_info(?)", []any{migration.table})
		if err != nil {
			return err
		}
		present := false
		for _, column := range columns {
			if value, ok := column["name"]; ok && value == migration.column {
				present = true
				break
			}
		}
		if present {
			continue
		}
		statement := "ALTER TABLE " + migration.table + " ADD COLUMN " + migration.column + " " + migration.definition
		if _, err := database.Query(ctx, statement, nil); err != nil {
			return err
		}
	}
	return nil
}

func postgresConfig(databaseURL, applicationName string, statementTimeoutMs, lockTimeoutMs int64, idleTransactionTimeoutMs int64) (*pgx.ConnConfig, error) {
	config, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		return nil, err
	}
	if config.ConnectTimeout == 0 {
		config.ConnectTimeout = time.Duration(postgresConnectionTimeoutMS) * time.Millisecond
	}
	if config.RuntimeParams == nil {
		config.RuntimeParams = make(map[string]string)
	}
	if applicationName != "" {
		setRuntimeDefault(config.RuntimeParams, "application_name", applicationName)
	}
	setRuntimeDefault(config.RuntimeParams, "statement_timeout", formatInt(statementTimeoutMs))
	setRuntimeDefault(config.RuntimeParams, "lock_timeout", formatInt(lockTimeoutMs))
	setRuntimeDefault(config.RuntimeParams, "idle_in_transaction_session_timeout", formatInt(idleTransactionTimeoutMs))
	return config, nil
}

// URL options can override pool defaults; only fill a setting the connection
// string did not already provide.
func setRuntimeDefault(params map[string]string, key, value string) {
	if _, present := params[key]; present {
		return
	}
	if options, present := params["options"]; present && strings.Contains(options, key+"=") {
		return
	}
	params[key] = value
}

func formatInt(value int64) string {
	return strconv.FormatInt(value, 10)
}

// DDL can exceed request deadlines; use a separate untimed schema connection
// and close it before serving or every startup repeats the same failure.
func applySchemaOnUntimedPool(ctx context.Context, databaseURL, applicationName string) error {
	application := ""
	if applicationName != "" {
		application = applicationName + "/schema"
	}
	config, err := postgresConfig(databaseURL, application, 0, PostgresLockTimeoutMS, postgresIdleTransactionTimeoutMS)
	if err != nil {
		return err
	}
	pool := newPgxNativePool(config, 1)
	database := NewPostgresDatabase(pool, nil, PostgresDatabaseOptions{})
	defer func() { _ = database.Close() }()
	_, err = postgresschema.ApplyPostgresSchema(
		ctx,
		PostgresSchemaStatements(),
		func(ctx context.Context, statement string) error {
			_, queryErr := database.Query(ctx, statement, nil)
			return queryErr
		},
		postgresschema.SchemaStartupOptions{
			CatalogQuery: func(ctx context.Context, statement string, params []any) ([]postgresschema.SchemaCatalogRow, error) {
				rows, queryErr := database.Query(ctx, statement, params)
				if queryErr != nil {
					return nil, queryErr
				}
				result := make([]postgresschema.SchemaCatalogRow, len(rows))
				for index, row := range rows {
					result[index] = postgresschema.SchemaCatalogRow(row)
				}
				return result, nil
			},
		},
	)
	return err
}

func backfillRelayCellRegions(ctx context.Context, database RelayDatabase) error {
	_, err := database.Query(ctx, `INSERT INTO relay_cell_regions (cell_id, region)
     SELECT cell_id, 'us-central1' FROM relay_cells WHERE true
     ON CONFLICT (cell_id) DO NOTHING`, nil)
	return err
}

// RelayDatabaseOpenInput opens either PostgreSQL or a local SQLite file.
type RelayDatabaseOpenInput struct {
	DatabaseURL         string
	DataDir             string
	PoolMax             *int
	ApplicationName     string
	StatementTimeoutMs  *int64
	ReadTimeoutMarginMs *int64
	// Read per query, so a cell's switch moves the margin without a restart.
	ReadTimeoutMarginOverrideMs func() (int64, bool)
	// Directors own schema; cells skip boot DB access, listen through outages
	// and stay unready until the first successful query.
	AppliesPostgresSchema *bool
	// Directors only: on cells, lock waits and batch flushes could trip the
	// tail rule, and cells have not shown this stall.
	RetiresSlowConnections bool
}

// OpenRelayDatabase opens the configured database, applying schema at boot for
// directors.
func OpenRelayDatabase(ctx context.Context, input RelayDatabaseOpenInput) (RelayDatabase, error) {
	appliesPostgresSchema := input.AppliesPostgresSchema == nil || *input.AppliesPostgresSchema
	var database RelayDatabase
	if input.DatabaseURL != "" {
		if appliesPostgresSchema {
			if err := applySchemaOnUntimedPool(ctx, input.DatabaseURL, input.ApplicationName); err != nil {
				return nil, err
			}
		}
		statementTimeoutMs := PostgresStatementTimeoutMS
		if input.StatementTimeoutMs != nil {
			statementTimeoutMs = *input.StatementTimeoutMs
		} else {
			configured, err := RelayPostgresStatementTimeoutMs()
			if err != nil {
				return nil, err
			}
			statementTimeoutMs = configured
		}
		readTimeoutMarginMs := PostgresReadTimeoutMarginMS
		if input.ReadTimeoutMarginMs != nil {
			readTimeoutMarginMs = *input.ReadTimeoutMarginMs
		} else {
			configured, err := RelayPostgresReadTimeoutMarginMs()
			if err != nil {
				return nil, err
			}
			readTimeoutMarginMs = configured
		}
		poolMax := 10
		if input.PoolMax != nil {
			poolMax = *input.PoolMax
		}
		config, err := postgresConfig(
			input.DatabaseURL,
			input.ApplicationName,
			statementTimeoutMs,
			PostgresLockTimeoutMS,
			postgresIdleTransactionTimeoutMS,
		)
		if err != nil {
			return nil, err
		}
		setRuntimeDefault(config.RuntimeParams, "idle_session_timeout", formatInt(postgresIdleSessionTimeoutMS))
		pool := newPgxNativePool(config, int32(poolMax))
		reportPostgresIdleSessionTimeoutOnce(pool)
		AbsorbPostgresIdleClientErrors(pool)
		KeepPostgresClientErrorsHandled(pool)
		defaultTimeout := statementTimeoutMs + readTimeoutMarginMs
		override := input.ReadTimeoutMarginOverrideMs
		queryTimeout := func() (time.Duration, bool) {
			if override != nil {
				if marginMs, ok := override(); ok {
					return time.Duration(statementTimeoutMs+marginMs) * time.Millisecond, true
				}
			}
			return time.Duration(defaultTimeout) * time.Millisecond, true
		}
		database = NewPostgresDatabase(pool, queryTimeout, PostgresDatabaseOptions{
			RetiresSlowConnections: input.RetiresSlowConnections,
		})
	} else {
		if err := os.MkdirAll(input.DataDir, 0o755); err != nil {
			return nil, err
		}
		handle, err := openSqlite(filepath.Join(input.DataDir, "orca-relay.sqlite"), sqliteFilePragmas())
		if err != nil {
			return nil, err
		}
		database = NewSqliteDatabase(handle)
	}
	if input.DatabaseURL == "" {
		if err := applySchema(ctx, database); err != nil {
			_ = database.Close()
			return nil, err
		}
	}
	if input.DatabaseURL == "" || appliesPostgresSchema {
		if err := backfillRelayCellRegions(ctx, database); err != nil {
			_ = database.Close()
			return nil, err
		}
	}
	return database, nil
}

func sqliteFilePragmas() string {
	pragmas := `PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA cache_size = -32768;
PRAGMA temp_store = MEMORY;
PRAGMA mmap_size = 67108864;
PRAGMA wal_autocheckpoint = 1000;`
	switch strings.ToUpper(strings.TrimSpace(os.Getenv("ORCA_RELAY_SQLITE_SYNCHRONOUS"))) {
	case "NORMAL", "OFF":
		pragmas += "\nPRAGMA synchronous = " + strings.ToUpper(strings.TrimSpace(os.Getenv("ORCA_RELAY_SQLITE_SYNCHRONOUS"))) + ";"
	}
	return pragmas
}

func openSqlite(dsn, pragmas string) (*sql.DB, error) {
	handle, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	handle.SetMaxOpenConns(1)
	handle.SetMaxIdleConns(1)
	handle.SetConnMaxLifetime(0)
	handle.SetConnMaxIdleTime(0)
	if pragmas != "" {
		if _, err := handle.Exec(pragmas); err != nil {
			_ = handle.Close()
			return nil, err
		}
	}
	return handle, nil
}

// OpenInMemoryRelayDatabase opens a schema-applied in-memory SQLite database.
func OpenInMemoryRelayDatabase(ctx context.Context) (RelayDatabase, error) {
	handle, err := openSqlite(":memory:", "PRAGMA foreign_keys = ON; PRAGMA cache_size = -32768; PRAGMA temp_store = MEMORY;")
	if err != nil {
		return nil, err
	}
	database := NewSqliteDatabase(handle)
	if err := applySchema(ctx, database); err != nil {
		_ = database.Close()
		return nil, err
	}
	if err := backfillRelayCellRegions(ctx, database); err != nil {
		_ = database.Close()
		return nil, err
	}
	return database, nil
}
