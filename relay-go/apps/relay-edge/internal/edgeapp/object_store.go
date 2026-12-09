package edgeapp

// Port of cloud/apps/relay-edge/src/object-database.ts and object-store.ts.
//
// Storage substitution: a Durable Object's SQL storage becomes one SQLite
// database per object (file under EDGE_OBJECTS_DIR, or :memory:). The
// RelayDatabase adapter supplies the same {changes} answer for writes
// that the store expects.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

// ObjectDB is one object's SQLite database plus its key-value storage area.
type ObjectDB struct {
	DB RelayDatabase
	// raw is the closed-over *sql.DB, for deleteAll and shutdown.
	raw *sql.DB
}

// OpenObjectDB opens (or creates) the named object's database.
func OpenObjectDB(env *Env, name string) (*ObjectDB, error) {
	dsn := ":memory:"
	if env.ObjectsDir != "" {
		if err := os.MkdirAll(env.ObjectsDir, 0o755); err != nil {
			return nil, err
		}
		dsn = filepath.Join(env.ObjectsDir, objectFileName(name)+".sqlite")
	}
	handle, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	handle.SetMaxOpenConns(1)
	handle.SetMaxIdleConns(1)
	if _, err := handle.Exec("PRAGMA foreign_keys = ON"); err != nil {
		_ = handle.Close()
		return nil, err
	}
	return &ObjectDB{DB: NewSqliteDatabase(handle), raw: handle}, nil
}

func objectFileName(name string) string {
	var builder strings.Builder
	for index := range len(name) {
		character := name[index]
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || (character >= '0' && character <= '9') || character == '-' || character == '_' || character == '.' {
			builder.WriteByte(character)
			continue
		}
		builder.WriteString("_")
	}
	return builder.String()
}

// KVGet reads a JSON-encoded key, reporting whether it exists. It never
// creates storage: an object nobody wrote to has no table and answers empty.
func (db *ObjectDB) KVGet(key string, target any) (bool, error) {
	tables, err := db.DB.Query(context.Background(),
		"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_edge_kv'", nil)
	if err != nil || len(tables) == 0 {
		return false, nil
	}
	rows, err := db.DB.Query(context.Background(), "SELECT v FROM _edge_kv WHERE k = ?", []any{key})
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	raw, _ := rows[0]["v"].(string)
	if raw == "" {
		return false, nil
	}
	if err := json.Unmarshal([]byte(raw), target); err != nil {
		return false, err
	}
	return true, nil
}

// KVPut writes a JSON-encoded key.
func (db *ObjectDB) KVPut(key string, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if _, err := db.DB.Query(context.Background(), `CREATE TABLE IF NOT EXISTS _edge_kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)`, nil); err != nil {
		return err
	}
	_, err = db.DB.Query(context.Background(),
		"INSERT INTO _edge_kv (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v",
		[]any{key, string(encoded)})
	return err
}

// KVDelete removes a key, creating nothing.
func (db *ObjectDB) KVDelete(key string) error {
	tables, err := db.DB.Query(context.Background(), "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_edge_kv'", nil)
	if err != nil || len(tables) == 0 {
		return nil
	}
	_, err = db.DB.Query(context.Background(), "DELETE FROM _edge_kv WHERE k = ?", []any{key})
	return err
}

// DeleteAll removes every table and key, as DurableObjectStorage.deleteAll.
func (db *ObjectDB) DeleteAll() error {
	rows, err := db.DB.Query(context.Background(), "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'", nil)
	if err != nil {
		return err
	}
	for _, row := range rows {
		name, _ := row["name"].(string)
		if name == "" {
			continue
		}
		if _, err := db.DB.Query(context.Background(), `DROP TABLE IF EXISTS "`+strings.ReplaceAll(name, `"`, `""`)+`"`, nil); err != nil {
			return err
		}
	}
	return nil
}

// Close releases the SQLite handle.
func (db *ObjectDB) Close() error {
	if db.raw == nil {
		return nil
	}
	return db.raw.Close()
}

// ObjectStore is one host's credential tables plus its pushed assignment.
type ObjectStore struct {
	database RelayDatabase
	cellID   string
}

// StoredAssignment is the host's placement in this object.
type StoredAssignment struct {
	UserID          string
	RelayHostID     string
	CellID          string
	AssignmentEpoch int64
}

// AssignOutcome is one of applied, unchanged, stale, conflict.
type AssignOutcome string

func NewObjectStore(db RelayDatabase, cellID string) (*ObjectStore, error) {
	store := &ObjectStore{database: db, cellID: cellID}
	if err := openSchema(db); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *ObjectStore) query(sqlText string, params ...any) ([]SqlRow, error) {
	return s.database.Query(context.Background(), sqlText, params)
}

func (s *ObjectStore) Frozen(now int64) bool {
	frozen, _ := s.frozenStrict(now)
	return frozen
}

func (s *ObjectStore) frozenStrict(now int64) (bool, error) {
	rows, err := s.query("SELECT frozen_until FROM edge_move WHERE id = 1")
	if err != nil {
		return false, err
	}
	if len(rows) == 0 {
		return false, nil
	}
	return numberValue(rows[0]["frozen_until"]) > now, nil
}

func (s *ObjectStore) Assignment() *StoredAssignment {
	assignment, _ := s.assignmentStrict()
	return assignment
}

func (s *ObjectStore) assignmentStrict() (*StoredAssignment, error) {
	rows, err := s.query("SELECT user_id, relay_host_id, cell_id, assignment_epoch FROM edge_assignment WHERE id = 1")
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &StoredAssignment{
		UserID:          stringValue(rows[0]["user_id"]),
		RelayHostID:     stringValue(rows[0]["relay_host_id"]),
		CellID:          stringValue(rows[0]["cell_id"]),
		AssignmentEpoch: numberValue(rows[0]["assignment_epoch"]),
	}, nil
}

func (s *ObjectStore) AssignmentUpdatedAt() (int64, bool) {
	rows, err := s.query("SELECT updated_at FROM edge_assignment WHERE id = 1")
	if err != nil || len(rows) == 0 {
		return 0, false
	}
	return numberValue(rows[0]["updated_at"]), true
}

func (s *ObjectStore) VerifyAssignment(userID, relayHostID string, assignmentEpoch int64) (bool, error) {
	assignment, err := s.assignmentStrict()
	if err != nil {
		return false, err
	}
	frozen, err := s.frozenStrict(nowMs())
	if err != nil {
		return false, err
	}
	if frozen {
		return false, nil
	}
	return assignment != nil && assignment.UserID == userID && assignment.RelayHostID == relayHostID &&
		assignment.CellID == s.cellID && assignment.AssignmentEpoch == assignmentEpoch, nil
}

func (s *ObjectStore) AssignedElsewhere(userID, relayHostID string) (bool, error) {
	assignment, err := s.assignmentStrict()
	if err != nil {
		return false, err
	}
	frozen, err := s.frozenStrict(nowMs())
	if err != nil {
		return false, err
	}
	return assignment != nil && assignment.UserID == userID && assignment.RelayHostID == relayHostID &&
		(assignment.CellID != s.cellID || frozen), nil
}

// Pushed reports whether this object holds an assignment row, without creating
// any table (the caller must check sqlite_master first).
func (s *ObjectStore) Pushed() bool {
	rows, err := s.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'edge_assignment'")
	if err != nil || len(rows) == 0 {
		return false
	}
	rows, err = s.query("SELECT 1 FROM edge_assignment WHERE id = 1")
	return err == nil && len(rows) > 0
}

// ApplyAssignment writes a director push inside one transaction.
func (s *ObjectStore) ApplyAssignment(body AssignBody, now int64) (AssignResult, error) {
	var result AssignResult
	err := s.database.Transaction(context.Background(), func(ctx context.Context, tx RelayDatabase) error {
		current := s.assignmentOn(tx)
		if current != nil && current.RelayHostID != body.RelayHostID {
			return errors.New("edge_assignment_host_mismatch")
		}
		if current != nil && body.AssignmentEpoch < current.AssignmentEpoch {
			result = AssignResult{Outcome: "stale", AssignmentEpoch: current.AssignmentEpoch}
			return nil
		}
		if current != nil && body.AssignmentEpoch == current.AssignmentEpoch {
			if current.CellID != body.CellID || current.UserID != body.UserID {
				result = AssignResult{Outcome: "conflict", AssignmentEpoch: current.AssignmentEpoch}
				return nil
			}
			if body.CellID == s.cellID && body.Devices != nil {
				s.replaceHostData(ctx, tx, *body.Devices)
			}
			_, _ = tx.Query(ctx, "DELETE FROM edge_move", nil)
			result = AssignResult{Outcome: "unchanged", AssignmentEpoch: current.AssignmentEpoch}
			return nil
		}
		if _, err := tx.Query(ctx,
			`INSERT INTO edge_assignment (id, user_id, relay_host_id, cell_id, assignment_epoch, updated_at)
			 VALUES (1, ?, ?, ?, ?, ?)
			 ON CONFLICT (id) DO UPDATE SET user_id = excluded.user_id, relay_host_id = excluded.relay_host_id,
			   cell_id = excluded.cell_id, assignment_epoch = excluded.assignment_epoch, updated_at = excluded.updated_at`,
			[]any{body.UserID, body.RelayHostID, body.CellID, body.AssignmentEpoch, now}); err != nil {
			return err
		}
		if body.CellID == s.cellID && body.Devices != nil {
			s.replaceHostData(ctx, tx, *body.Devices)
		}
		_, _ = tx.Query(ctx, "DELETE FROM edge_move", nil)
		result = AssignResult{Outcome: "applied", AssignmentEpoch: body.AssignmentEpoch}
		return nil
	}, nil)
	return result, err
}

func (s *ObjectStore) assignmentOn(tx RelayDatabase) *StoredAssignment {
	rows, err := tx.Query(context.Background(), "SELECT user_id, relay_host_id, cell_id, assignment_epoch FROM edge_assignment WHERE id = 1", nil)
	if err != nil || len(rows) == 0 {
		return nil
	}
	return &StoredAssignment{
		UserID:          stringValue(rows[0]["user_id"]),
		RelayHostID:     stringValue(rows[0]["relay_host_id"]),
		CellID:          stringValue(rows[0]["cell_id"]),
		AssignmentEpoch: numberValue(rows[0]["assignment_epoch"]),
	}
}

func (s *ObjectStore) replaceHostData(ctx context.Context, tx RelayDatabase, devices []DeviceRow) {
	for _, table := range hostDataTables {
		_, _ = tx.Query(ctx, "DELETE FROM "+table, nil)
	}
	marks := strings.TrimSuffix(strings.Repeat("?, ", len(deviceColumns)), ", ")
	statement := "INSERT INTO relay_devices (" + strings.Join(deviceColumns, ", ") + ") VALUES (" + marks + ")"
	for _, device := range devices {
		_, _ = tx.Query(ctx, statement, []any{
			device.UserID, device.RelayHostID, device.RelayDeviceID, device.CurrentHash,
			device.CurrentVersion, device.CurrentExpiresAt, device.GraceHash, device.GraceVersion,
			device.GraceExpiresAt, device.RevokedAt, device.UpdatedAt,
		})
	}
}

// FreezeForExport freezes the host for the move and returns the snapshot.
func (s *ObjectStore) FreezeForExport(now int64) []DeviceRow {
	_, _ = s.query(
		"INSERT INTO edge_move (id, frozen_until) VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET frozen_until = excluded.frozen_until",
		now+EXPORT_FREEZE_MS)
	return s.ExportDevices()
}

// ExportDevices is a read-only snapshot.
func (s *ObjectStore) ExportDevices() []DeviceRow {
	rows, err := s.query("SELECT " + strings.Join(deviceColumns, ", ") + " FROM relay_devices ORDER BY relay_device_id")
	if err != nil {
		return []DeviceRow{}
	}
	devices := make([]DeviceRow, 0, len(rows))
	for _, row := range rows {
		device := DeviceRow{
			UserID:           stringValue(row["user_id"]),
			RelayHostID:      stringValue(row["relay_host_id"]),
			RelayDeviceID:    stringValue(row["relay_device_id"]),
			CurrentHash:      stringValue(row["current_hash"]),
			CurrentVersion:   numberValue(row["current_version"]),
			CurrentExpiresAt: numberValue(row["current_expires_at"]),
			UpdatedAt:        numberValue(row["updated_at"]),
		}
		device.GraceHash = nullableStringValue(row["grace_hash"])
		device.GraceVersion = nullableNumberValue(row["grace_version"])
		device.GraceExpiresAt = nullableNumberValue(row["grace_expires_at"])
		device.RevokedAt = nullableNumberValue(row["revoked_at"])
		devices = append(devices, device)
	}
	return devices
}

// ActiveBases counts unexpired active connection bases.
func (s *ObjectStore) ActiveBases(now int64) int64 {
	rows, err := s.query("SELECT count(*) AS n FROM relay_connection_bases WHERE active = 1 AND deadline > ?", now)
	if err != nil || len(rows) == 0 {
		return 0
	}
	return numberValue(rows[0]["n"])
}

// OpenSchema creates or migrates the object's tables.
func openSchema(db RelayDatabase) error {
	ctx := context.Background()
	if _, err := db.Query(ctx, META_DDL, nil); err != nil {
		return err
	}
	rows, err := db.Query(ctx, "SELECT schema_version FROM edge_meta WHERE id = 1", nil)
	if err != nil {
		return err
	}
	stored := int64(0)
	if len(rows) > 0 {
		stored = numberValue(rows[0]["schema_version"])
	}
	if stored == OBJECT_SCHEMA_VERSION {
		return nil
	}
	if stored > OBJECT_SCHEMA_VERSION {
		return errors.New("edge_object_schema_newer")
	}
	if stored == 0 {
		for _, statement := range OBJECT_DDL {
			if _, err := db.Query(ctx, statement, nil); err != nil {
				return err
			}
		}
	} else {
		for version := stored + 1; version <= OBJECT_SCHEMA_VERSION; version++ {
			step, ok := MIGRATIONS[version]
			if !ok {
				return fmt.Errorf("edge_object_schema_no_migration_%d", version)
			}
			for _, statement := range step {
				if _, err := db.Query(ctx, statement, nil); err != nil {
					return err
				}
			}
		}
	}
	_, err = db.Query(ctx,
		"INSERT INTO edge_meta (id, schema_version) VALUES (1, ?) ON CONFLICT (id) DO UPDATE SET schema_version = excluded.schema_version",
		[]any{OBJECT_SCHEMA_VERSION})
	return err
}

func numberValue(value any) int64 {
	switch typed := value.(type) {
	case int64:
		return typed
	case int:
		return int64(typed)
	case float64:
		return int64(typed)
	case []byte:
		parsed, _ := strconv.ParseInt(string(typed), 10, 64)
		return parsed
	case string:
		parsed, _ := strconv.ParseInt(typed, 10, 64)
		return parsed
	default:
		return 0
	}
}

func nullableNumberValue(value any) *int64 {
	if value == nil {
		return nil
	}
	number := numberValue(value)
	return &number
}

func stringValue(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case []byte:
		return string(typed)
	default:
		return ""
	}
}

func nullableStringValue(value any) *string {
	if value == nil {
		return nil
	}
	text := stringValue(value)
	return &text
}
