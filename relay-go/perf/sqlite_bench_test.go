package perf

// SQLite benchmarks for the relay credential and assignment stores. The SQL
// statements, transaction boundaries and row-scan shape are copied from the
// product:
//
//   - apps/relay/internal/database/sqlite.go (sqliteQuery map-per-row scan)
//   - apps/relay/internal/credentials/credential_store.go (reserve/install/resume)
//   - apps/relay/internal/assignment/store_queries.go (Resolve)
//   - apps/relay/internal/assignment/store_assign.go + store_helpers.go (assign)
//
// Product packages are internal, so this file reproduces the SQL under the
// same modernc.org/sqlite driver and the same single-connection settings.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	_ "modernc.org/sqlite"
)

type benchSQLRow = map[string]any

const benchNow int64 = 1_700_000_000_000

var (
	benchReturnsRowsPrefix    = regexp.MustCompile(`(?i)^\s*(select|with)`)
	benchReturnsRowsReturning = regexp.MustCompile(`(?i)returning`)
)

func benchReturnsRows(statement string) bool {
	return benchReturnsRowsPrefix.MatchString(statement) || benchReturnsRowsReturning.MatchString(statement)
}

type benchSQLExecutor interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// benchQueryRows mirrors database.sqliteQuery (sqlite.go:49-91): a map per row,
// scanned through []any pointers.
func benchQueryRows(ctx context.Context, executor benchSQLExecutor, statement string, params []any) ([]benchSQLRow, error) {
	if benchReturnsRows(statement) {
		rows, err := executor.QueryContext(ctx, statement, params...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		columns, err := rows.Columns()
		if err != nil {
			return nil, err
		}
		result := make([]benchSQLRow, 0)
		for rows.Next() {
			values := make([]any, len(columns))
			pointers := make([]any, len(columns))
			for index := range values {
				pointers[index] = &values[index]
			}
			if err := rows.Scan(pointers...); err != nil {
				return nil, err
			}
			row := make(benchSQLRow, len(columns))
			for index, column := range columns {
				row[column] = values[index]
			}
			result = append(result, row)
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return result, nil
	}
	result, err := executor.ExecContext(ctx, statement, params...)
	if err != nil {
		return nil, err
	}
	changes, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	return []benchSQLRow{{"changes": changes}}, nil
}

func benchRunTx(ctx context.Context, db *sql.DB, operation func(ctx context.Context, conn *sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return err
	}
	if err := operation(ctx, conn); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return err
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = conn.ExecContext(ctx, "ROLLBACK")
		return err
	}
	return nil
}

func benchHashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func benchNumber(row benchSQLRow, field string) int64 {
	value, present := row[field]
	if !present || value == nil {
		return 0
	}
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case string:
		parsed, _ := strconv.ParseInt(typed, 10, 64)
		return parsed
	case []byte:
		parsed, _ := strconv.ParseInt(string(typed), 10, 64)
		return parsed
	default:
		return 0
	}
}

func benchString(row benchSQLRow, field string) string {
	value, present := row[field]
	if !present || value == nil {
		return ""
	}
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return fmt.Sprint(typed)
	}
}

const benchSchema = `
CREATE TABLE IF NOT EXISTS relay_invites (
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  relay_device_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL,
  attempt_count BIGINT NOT NULL,
  max_attempts BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  reservation_id TEXT,
  reservation_expires_at BIGINT,
  cooldown_until BIGINT,
  created_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, relay_host_id, relay_device_id, token_hash)
);
CREATE INDEX IF NOT EXISTS relay_invites_device
  ON relay_invites(user_id, relay_host_id, relay_device_id);

CREATE TABLE IF NOT EXISTS relay_devices (
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  relay_device_id TEXT NOT NULL,
  current_hash TEXT NOT NULL,
  current_version BIGINT NOT NULL,
  current_expires_at BIGINT NOT NULL,
  grace_hash TEXT,
  grace_version BIGINT,
  grace_expires_at BIGINT,
  revoked_at BIGINT,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, relay_host_id, relay_device_id)
);
CREATE INDEX IF NOT EXISTS relay_devices_current_hash ON relay_devices(relay_host_id, current_hash);
CREATE INDEX IF NOT EXISTS relay_devices_grace_hash ON relay_devices(relay_host_id, grace_hash);

CREATE TABLE IF NOT EXISTS relay_install_results (
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  relay_device_id TEXT NOT NULL,
  req_id TEXT NOT NULL,
  authorization_mode TEXT NOT NULL,
  result_json TEXT NOT NULL,
  committed_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, relay_host_id, relay_device_id, req_id)
);

CREATE TABLE IF NOT EXISTS relay_direct_authorizations (
  direct_auth_id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  relay_device_id TEXT NOT NULL,
  owning_control_generation BIGINT NOT NULL,
  deadline BIGINT NOT NULL,
  consumed_at BIGINT
);
CREATE INDEX IF NOT EXISTS relay_direct_authorizations_pending_deadline
  ON relay_direct_authorizations(deadline) WHERE consumed_at IS NULL;

CREATE TABLE IF NOT EXISTS relay_audit_events (
  id TEXT PRIMARY KEY,
  at BIGINT NOT NULL,
  type TEXT NOT NULL,
  user_id TEXT,
  relay_host_id TEXT,
  relay_device_id TEXT,
  detail_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS relay_audit_events_at ON relay_audit_events(at);

CREATE TABLE IF NOT EXISTS relay_cells (
  cell_id TEXT PRIMARY KEY,
  cell_url TEXT NOT NULL UNIQUE,
  enabled BIGINT NOT NULL,
  capacity_requests BIGINT NOT NULL,
  reserved_requests BIGINT NOT NULL,
  observed_requests BIGINT NOT NULL,
  last_heartbeat_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_cell_regions (
  cell_id TEXT PRIMARY KEY,
  region TEXT NOT NULL CHECK (region IN ('us-central1', 'asia-east2'))
);

CREATE TABLE IF NOT EXISTS relay_assignments (
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  cell_id TEXT NOT NULL,
  assignment_epoch BIGINT NOT NULL,
  lease_expires_at BIGINT NOT NULL,
  last_activity_at BIGINT NOT NULL,
  reserved_controls BIGINT NOT NULL,
  reserved_splices BIGINT NOT NULL,
  reserved_invites BIGINT NOT NULL,
  pending_installs BIGINT NOT NULL,
  pending_confirmations BIGINT NOT NULL,
  migration_leases BIGINT NOT NULL,
  PRIMARY KEY (user_id, relay_host_id)
);

CREATE TABLE IF NOT EXISTS relay_assignment_region_preferences (
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  preferred_region TEXT NOT NULL
    CHECK (preferred_region IN ('us-central1', 'asia-east2')),
  observed_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, relay_host_id)
);
CREATE INDEX IF NOT EXISTS relay_assignment_region_preferences_observed
  ON relay_assignment_region_preferences(observed_at);

CREATE TABLE IF NOT EXISTS relay_assignment_activity_leases (
  user_id TEXT NOT NULL,
  relay_host_id TEXT NOT NULL,
  activity_id TEXT NOT NULL,
  activity_kind TEXT NOT NULL,
  cell_id TEXT NOT NULL,
  request_units BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  updated_at BIGINT NOT NULL,
  PRIMARY KEY (user_id, relay_host_id, activity_id)
);
`

func openBenchmarkSQLite(tb testing.TB) *sql.DB {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "perf.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		tb.Fatalf("open sqlite: %v", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if _, err := db.Exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		tb.Fatalf("pragmas: %v", err)
	}
	return db
}

func applyBenchmarkSchema(tb testing.TB, db *sql.DB) {
	tb.Helper()
	for _, statement := range regexp.MustCompile(`;\s*(?:\n|$)`).Split(benchSchema, -1) {
		statement = trimSpace(statement)
		if statement == "" {
			continue
		}
		if _, err := db.Exec(statement); err != nil {
			tb.Fatalf("schema statement %q: %v", statement, err)
		}
	}
}

func trimSpace(s string) string {
	start := 0
	for start < len(s) && (s[start] == ' ' || s[start] == '\n' || s[start] == '\t' || s[start] == '\r') {
		start++
	}
	end := len(s)
	for end > start && (s[end-1] == ' ' || s[end-1] == '\n' || s[end-1] == '\t' || s[end-1] == '\r') {
		end--
	}
	return s[start:end]
}

// --- credential store ------------------------------------------------------

const (
	benchUserID   = "user-perf"
	benchHostID   = "abcdefghijklmnop"
	benchDeviceID = "device-perf"
)

func benchReserveInvite(ctx context.Context, conn *sql.Conn, relayHostID, tokenHash, reservationID string, now int64) error {
	rows, err := benchQueryRows(ctx, conn,
		`SELECT * FROM relay_invites WHERE relay_host_id = ? AND token_hash = ?`,
		[]any{relayHostID, tokenHash})
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	row := rows[0]
	expiresAt := benchNumber(row, "expires_at")
	attempts := benchNumber(row, "attempt_count")
	maxAttempts := benchNumber(row, "max_attempts")
	state := benchString(row, "state")
	if expiresAt <= now {
		state = "expired"
	}
	if state != "available" || attempts >= maxAttempts {
		return nil
	}
	leaseExpiresAt := min(expiresAt, now+15_000)
	_, err = benchQueryRows(ctx, conn,
		`UPDATE relay_invites SET state = ?, attempt_count = ?, reservation_id = ?,
       reservation_expires_at = ?, cooldown_until = NULL, updated_at = ?
       WHERE token_hash = ?`,
		[]any{"reserved", attempts + 1, reservationID, leaseExpiresAt, now, tokenHash})
	return err
}

// BenchmarkCredentialReserveInvite reserves N distinct live invites, each in
// its own BEGIN IMMEDIATE transaction, mirroring
// credential_store.go:491-605.
func BenchmarkCredentialReserveInvite(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()

	tokens := make([]string, b.N)
	setup := func(ctx context.Context, conn *sql.Conn) error {
		statement, err := conn.PrepareContext(ctx,
			`INSERT INTO relay_invites
         (user_id, relay_host_id, relay_device_id, token_hash, state, attempt_count,
          max_attempts, expires_at, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer statement.Close()
		for index := range b.N {
			tokens[index] = benchHashToken("invite-" + strconv.Itoa(index))
			if _, err := statement.ExecContext(ctx, benchUserID, benchHostID, benchDeviceID,
				tokens[index], "available", 0, 5, benchNow+600_000, benchNow, benchNow); err != nil {
				return err
			}
		}
		return nil
	}
	if err := benchRunTx(ctx, db, setup); err != nil {
		b.Fatalf("seed invites: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		now := benchNow + int64(index)
		if err := benchRunTx(ctx, db, func(ctx context.Context, conn *sql.Conn) error {
			return benchReserveInvite(ctx, conn, benchHostID, tokens[index], "reservation-"+strconv.Itoa(index), now)
		}); err != nil {
			b.Fatalf("reserve %d: %v", index, err)
		}
	}
	b.StopTimer()
}

// BenchmarkCredentialReserveResume measures the resume branch of
// ReserveCredential: a transaction with an empty invite select followed by the
// device hash select (credential_store.go:586-603).
func BenchmarkCredentialReserveResume(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()

	token := "resume-token"
	tokenHash := benchHashToken(token)
	if _, err := db.Exec(
		`INSERT INTO relay_devices
       (user_id, relay_host_id, relay_device_id, current_hash, current_version,
        current_expires_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		benchUserID, benchHostID, benchDeviceID, tokenHash, 1, benchNow+86_400_000, benchNow); err != nil {
		b.Fatalf("seed device: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		now := benchNow + int64(index)
		if err := benchRunTx(ctx, db, func(ctx context.Context, conn *sql.Conn) error {
			rows, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_invites WHERE relay_host_id = ? AND token_hash = ?`,
				[]any{benchHostID, tokenHash})
			if err != nil {
				return err
			}
			if len(rows) > 0 {
				return nil
			}
			devices, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_devices
         WHERE relay_host_id = ? AND (current_hash = ? OR grace_hash = ?)`,
				[]any{benchHostID, tokenHash, tokenHash})
			if err != nil {
				return err
			}
			if len(devices) == 0 {
				return nil
			}
			device := devices[0]
			if benchNumber(device, "current_expires_at") <= now {
				return nil
			}
			if benchString(device, "current_hash") != tokenHash {
				return nil
			}
			return nil
		}); err != nil {
			b.Fatalf("reserve resume %d: %v", index, err)
		}
	}
	b.StopTimer()
}

// BenchmarkCredentialResumeLookup measures the one-read resume lookup
// (credential_store.go:607-636).
func BenchmarkCredentialResumeLookup(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()

	tokenHash := benchHashToken("resume-token")
	if _, err := db.Exec(
		`INSERT INTO relay_devices
       (user_id, relay_host_id, relay_device_id, current_hash, current_version,
        current_expires_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		benchUserID, benchHostID, benchDeviceID, tokenHash, 1, benchNow+86_400_000, benchNow); err != nil {
		b.Fatalf("seed device: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rows, err := benchQueryRows(ctx, db,
			`SELECT * FROM relay_devices
       WHERE relay_host_id = ? AND (current_hash = ? OR grace_hash = ?)`,
			[]any{benchHostID, tokenHash, tokenHash})
		if err != nil {
			b.Fatal(err)
		}
		if len(rows) == 0 {
			b.Fatal("resume row vanished")
		}
	}
	b.StopTimer()
}

// BenchmarkCredentialInstall installs a credential with authenticated-direct
// authorization, mirroring credential_store.go:786-944: install-result lookup,
// direct-authorization validation, device upsert, invite invalidation, direct
// authorization consume, install-result insert and audit insert.
func BenchmarkCredentialInstall(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()

	setup := func(ctx context.Context, conn *sql.Conn) error {
		statement, err := conn.PrepareContext(ctx,
			`INSERT INTO relay_direct_authorizations
         (direct_auth_id, user_id, relay_host_id, relay_device_id,
          owning_control_generation, deadline) VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer statement.Close()
		for index := range b.N {
			// One device per iteration: the product's blanket
			// "consume every pending direct authorization for this device"
			// update must not consume later iterations' seeds.
			if _, err := statement.ExecContext(ctx, "direct-"+strconv.Itoa(index),
				benchUserID, benchHostID, "device-"+strconv.Itoa(index), 1, benchNow+600_000); err != nil {
				return err
			}
		}
		return nil
	}
	if err := benchRunTx(ctx, db, setup); err != nil {
		b.Fatalf("seed direct authorizations: %v", err)
	}

	type installedJSON struct {
		V                 int64  `json:"v"`
		ReqID             string `json:"reqId"`
		AuthorizationMode string `json:"authorizationMode"`
		CurrentVersion    int64  `json:"currentVersion"`
		ResumeExpiresAt   int64  `json:"resumeExpiresAt"`
		GraceExpiresAt    *int64 `json:"graceExpiresAt,omitempty"`
	}
	type auditJSON struct {
		ReqID             string `json:"reqId"`
		AuthorizationMode string `json:"authorizationMode"`
		CurrentVersion    int64  `json:"currentVersion"`
	}

	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		now := benchNow + int64(index)
		reqID := "req-" + strconv.Itoa(index)
		directAuthID := "direct-" + strconv.Itoa(index)
		deviceID := "device-" + strconv.Itoa(index)
		if err := benchRunTx(ctx, db, func(ctx context.Context, conn *sql.Conn) error {
			existing, err := benchQueryRows(ctx, conn,
				`SELECT result_json FROM relay_install_results
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ? AND req_id = ?`,
				[]any{benchUserID, benchHostID, deviceID, reqID})
			if err != nil {
				return err
			}
			if len(existing) > 0 {
				return nil
			}
			directRows, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_direct_authorizations WHERE direct_auth_id = ?`,
				[]any{directAuthID})
			if err != nil {
				return err
			}
			if len(directRows) == 0 {
				return fmt.Errorf("missing direct authorization")
			}
			direct := directRows[0]
			if benchNumber(direct, "deadline") < now || benchNumber(direct, "consumed_at") != 0 {
				return fmt.Errorf("direct authorization invalid")
			}
			if _, err := benchQueryRows(ctx, conn,
				`UPDATE relay_direct_authorizations SET consumed_at = ? WHERE direct_auth_id = ?`,
				[]any{now, directAuthID}); err != nil {
				return err
			}
			devices, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_devices
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?`,
				[]any{benchUserID, benchHostID, deviceID})
			if err != nil {
				return err
			}
			currentVersion := int64(1)
			var previousHash any
			var previousVersion any
			var graceExpiresAt *int64
			if len(devices) > 0 {
				current := devices[0]
				currentVersion = benchNumber(current, "current_version") + 1
				previousHash = benchString(current, "current_hash")
				previousVersion = benchNumber(current, "current_version")
				grace := now + 60_000
				graceExpiresAt = &grace
			}
			resumeExpiresAt := now + 30*24*60*60*1000
			newHash := benchHashToken("new-resume-" + reqID)
			if _, err := benchQueryRows(ctx, conn,
				`INSERT INTO relay_devices
         (user_id, relay_host_id, relay_device_id, current_hash, current_version,
          current_expires_at, grace_hash, grace_version, grace_expires_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, relay_host_id, relay_device_id) DO UPDATE SET
          current_hash = excluded.current_hash,
          current_version = excluded.current_version,
          current_expires_at = excluded.current_expires_at,
          grace_hash = excluded.grace_hash,
          grace_version = excluded.grace_version,
          grace_expires_at = excluded.grace_expires_at,
          revoked_at = NULL,
          updated_at = excluded.updated_at`,
				[]any{benchUserID, benchHostID, deviceID, newHash, currentVersion,
					resumeExpiresAt, previousHash, previousVersion, graceExpiresAt, now}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`UPDATE relay_invites SET state = ?, reservation_id = NULL,
           reservation_expires_at = NULL, updated_at = ?
           WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?
             AND state IN (?, ?, ?)`,
				[]any{"invalidated", now, benchUserID, benchHostID, deviceID,
					"available", "reserved", "cooldown"}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`UPDATE relay_direct_authorizations SET consumed_at = ?
         WHERE user_id = ? AND relay_host_id = ? AND relay_device_id = ?
           AND consumed_at IS NULL`,
				[]any{now, benchUserID, benchHostID, deviceID}); err != nil {
				return err
			}
			installed, err := json.Marshal(installedJSON{
				V: 1, ReqID: reqID, AuthorizationMode: "authenticated-direct",
				CurrentVersion: currentVersion, ResumeExpiresAt: resumeExpiresAt,
				GraceExpiresAt: graceExpiresAt,
			})
			if err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`INSERT INTO relay_install_results
         (user_id, relay_host_id, relay_device_id, req_id, authorization_mode,
          result_json, committed_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				[]any{benchUserID, benchHostID, deviceID, reqID,
					"authenticated-direct", string(installed), now}); err != nil {
				return err
			}
			detail, err := json.Marshal(auditJSON{
				ReqID: reqID, AuthorizationMode: "authenticated-direct", CurrentVersion: currentVersion,
			})
			if err != nil {
				return err
			}
			_, err = benchQueryRows(ctx, conn,
				`INSERT INTO relay_audit_events
         (id, at, type, user_id, relay_host_id, relay_device_id, detail_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
				[]any{"audit-" + reqID, now, "credential-installed", benchUserID,
					benchHostID, deviceID, string(detail)})
			return err
		}); err != nil {
			b.Fatalf("install %d: %v", index, err)
		}
	}
	b.StopTimer()
}

// --- assignment store ------------------------------------------------------

func seedAssignmentWorld(tb testing.TB, db *sql.DB, userID, hostID string) {
	tb.Helper()
	if _, err := db.Exec(
		`INSERT INTO relay_cells
       (cell_id, cell_url, enabled, capacity_requests, reserved_requests,
        observed_requests, last_heartbeat_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"cell-1", "https://cell-1.test", 1, 100_000_000, 10, 5, benchNow, benchNow); err != nil {
		tb.Fatalf("seed cell: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO relay_cell_regions (cell_id, region) VALUES (?, ?)`,
		"cell-1", "us-central1"); err != nil {
		tb.Fatalf("seed cell region: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO relay_assignments
       (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at,
        last_activity_at, reserved_controls, reserved_splices, reserved_invites,
        pending_installs, pending_confirmations, migration_leases)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, hostID, "cell-1", 1, benchNow+60_000, benchNow, 1, 0, 0, 0, 0, 0); err != nil {
		tb.Fatalf("seed assignment: %v", err)
	}
	if _, err := db.Exec(
		`INSERT INTO relay_assignment_activity_leases
       (user_id, relay_host_id, activity_id, activity_kind, cell_id,
        request_units, expires_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		userID, hostID, "control:1", "control", "cell-1", 1, benchNow+60_000, benchNow); err != nil {
		tb.Fatalf("seed activity lease: %v", err)
	}
}

// BenchmarkAssignmentAssignSticky measures the warm sticky-assign transaction
// (store_assign.go:229-411): assignment + activity reads, region preference
// upsert, cell/region reads and the lease touch.
func BenchmarkAssignmentAssignSticky(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()
	seedAssignmentWorld(b, db, benchUserID, benchHostID)

	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		now := benchNow + int64(index)
		if err := benchRunTx(ctx, db, func(ctx context.Context, conn *sql.Conn) error {
			rows, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
				[]any{benchUserID, benchHostID})
			if err != nil {
				return err
			}
			if len(rows) == 0 {
				return fmt.Errorf("assignment missing")
			}
			if _, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_assignment_activity_leases
       WHERE user_id = ? AND relay_host_id = ? ORDER BY activity_id ASC`,
				[]any{benchUserID, benchHostID}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`INSERT INTO relay_assignment_region_preferences
       (user_id, relay_host_id, preferred_region, observed_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
         preferred_region = CASE
           WHEN excluded.observed_at >= relay_assignment_region_preferences.observed_at
             THEN excluded.preferred_region
           ELSE relay_assignment_region_preferences.preferred_region
         END,
         observed_at = CASE
           WHEN excluded.observed_at >= relay_assignment_region_preferences.observed_at
             THEN excluded.observed_at
           ELSE relay_assignment_region_preferences.observed_at
         END`,
				[]any{benchUserID, benchHostID, "us-central1", now}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_cells WHERE cell_id = ?`, []any{"cell-1"}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`SELECT region FROM relay_cell_regions WHERE cell_id = ?`, []any{"cell-1"}); err != nil {
				return err
			}
			_, err = benchQueryRows(ctx, conn,
				`UPDATE relay_assignments SET lease_expires_at =
         CASE WHEN lease_expires_at > ? THEN lease_expires_at ELSE ? END,
         last_activity_at = ?
       WHERE user_id = ? AND relay_host_id = ?`,
				[]any{now + 60_000, now + 60_000, now, benchUserID, benchHostID})
			return err
		}); err != nil {
			b.Fatalf("sticky assign %d: %v", index, err)
		}
	}
	b.StopTimer()
}

// BenchmarkAssignmentAssignNew measures a fresh assign transaction:
// inventory scan, assignment upsert and atomic cell reservation
// (store_assign.go:458-880, store_helpers.go:84-89,159-167).
func BenchmarkAssignmentAssignNew(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()
	if _, err := db.Exec(
		`INSERT INTO relay_cells
       (cell_id, cell_url, enabled, capacity_requests, reserved_requests,
        observed_requests, last_heartbeat_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		"cell-1", "https://cell-1.test", 1, 1_000_000_000, 0, 0, benchNow, benchNow); err != nil {
		b.Fatalf("seed cell: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for index := range b.N {
		now := benchNow + int64(index)
		userID := "user-new-" + strconv.Itoa(index)
		hostID := "host-new-" + strconv.Itoa(index)
		if err := benchRunTx(ctx, db, func(ctx context.Context, conn *sql.Conn) error {
			cells, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_cells ORDER BY cell_id ASC`, nil)
			if err != nil {
				return err
			}
			if len(cells) == 0 {
				return fmt.Errorf("no cells")
			}
			if _, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
				[]any{userID, hostID}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`SELECT * FROM relay_assignment_activity_leases
       WHERE user_id = ? AND relay_host_id = ? ORDER BY activity_id ASC`,
				[]any{userID, hostID}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`INSERT INTO relay_assignment_region_preferences
       (user_id, relay_host_id, preferred_region, observed_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
         preferred_region = excluded.preferred_region,
         observed_at = excluded.observed_at`,
				[]any{userID, hostID, "us-central1", now}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`INSERT INTO relay_assignments
         (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at,
          last_activity_at, reserved_controls, reserved_splices, reserved_invites,
          pending_installs, pending_confirmations, migration_leases)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (user_id, relay_host_id) DO UPDATE SET
           cell_id = excluded.cell_id,
           assignment_epoch = excluded.assignment_epoch,
           lease_expires_at = excluded.lease_expires_at,
           last_activity_at = excluded.last_activity_at,
           reserved_controls = excluded.reserved_controls,
           reserved_splices = excluded.reserved_splices,
           reserved_invites = excluded.reserved_invites,
           pending_installs = excluded.pending_installs,
           pending_confirmations = excluded.pending_confirmations,
           migration_leases = excluded.migration_leases`,
				[]any{userID, hostID, "cell-1", 1, now + 60_000, now, 1, 0, 0, 0, 0, 0}); err != nil {
				return err
			}
			if _, err := benchQueryRows(ctx, conn,
				`INSERT INTO relay_assignment_activity_leases
       (user_id, relay_host_id, activity_id, activity_kind, cell_id,
        request_units, expires_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT (user_id, relay_host_id, activity_id) DO UPDATE SET
         expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
				[]any{userID, hostID, "control:1", "control", "cell-1", 1, now + 60_000, now}); err != nil {
				return err
			}
			_, err = benchQueryRows(ctx, conn,
				`UPDATE relay_cells SET reserved_requests =
     CASE WHEN reserved_requests + ? < 0 THEN 0 ELSE reserved_requests + ? END,
     updated_at = ?
   WHERE cell_id = ?
     AND (? <= 0 OR reserved_requests + ? <= capacity_requests)
   RETURNING cell_id`,
				[]any{1, 1, now, "cell-1", 1, 1})
			return err
		}); err != nil {
			b.Fatalf("new assign %d: %v", index, err)
		}
	}
	b.StopTimer()
}

// BenchmarkAssignmentResolve measures the Resolve read
// (store_queries.go:15-35) including the map-per-row scan.
func BenchmarkAssignmentResolve(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()
	seedAssignmentWorld(b, db, benchUserID, benchHostID)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rows, err := benchQueryRows(ctx, db,
			`SELECT assignment.*, cell.cell_url, region.region
       FROM relay_assignments assignment
       JOIN relay_cells cell ON cell.cell_id = assignment.cell_id
       LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
       WHERE assignment.user_id = ? AND assignment.relay_host_id = ?`,
			[]any{benchUserID, benchHostID})
		if err != nil {
			b.Fatal(err)
		}
		if len(rows) == 0 {
			b.Fatal("assignment vanished")
		}
		_ = benchString(rows[0], "cell_url")
		_ = benchString(rows[0], "region")
		_ = benchNumber(rows[0], "assignment_epoch")
	}
	b.StopTimer()
}

// BenchmarkSQLitePreparedResolve is the same Resolve SELECT with a prepared
// statement and primitive Scan, isolating the map/statement-reprepare cost of
// the generic database layer.
func BenchmarkSQLitePreparedResolve(b *testing.B) {
	db := openBenchmarkSQLite(b)
	applyBenchmarkSchema(b, db)
	defer db.Close()
	ctx := context.Background()
	seedAssignmentWorld(b, db, benchUserID, benchHostID)

	statement, err := db.PrepareContext(ctx,
		`SELECT assignment.assignment_epoch, assignment.lease_expires_at,
            cell.cell_url, region.region
       FROM relay_assignments assignment
       JOIN relay_cells cell ON cell.cell_id = assignment.cell_id
       LEFT JOIN relay_cell_regions region ON region.cell_id = cell.cell_id
       WHERE assignment.user_id = ? AND assignment.relay_host_id = ?`)
	if err != nil {
		b.Fatalf("prepare: %v", err)
	}
	defer statement.Close()

	var epoch, lease int64
	var cellURL string
	var region sql.NullString
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := statement.QueryRowContext(ctx, benchUserID, benchHostID).Scan(&epoch, &lease, &cellURL, &region); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
