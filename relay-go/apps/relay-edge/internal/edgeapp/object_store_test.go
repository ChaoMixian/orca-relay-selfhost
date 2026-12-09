package edgeapp

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

const (
	testCell   = "edge"
	testHostID = "edgecohorthost01"
	testUser   = "user-1"
)

func newTestObjectStore(t *testing.T) (*ObjectStore, *ObjectDB) {
	t.Helper()
	env := &Env{ObjectsDir: "", Logf: func(string, ...any) {}}
	db, err := OpenObjectDB(env, "test:"+t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewObjectStore(db.DB, testCell)
	if err != nil {
		t.Fatal(err)
	}
	return store, db
}

func testDevice(id, token string, extra func(*DeviceRow)) DeviceRow {
	now := nowMs()
	row := DeviceRow{
		UserID: testUser, RelayHostID: testHostID, RelayDeviceID: id,
		CurrentHash: HashCredential(token), CurrentVersion: 1, CurrentExpiresAt: now + 86_400_000,
		UpdatedAt: now,
	}
	if extra != nil {
		extra(&row)
	}
	return row
}

func TestObjectSchemaFreshLegacyAndNewer(t *testing.T) {
	env := &Env{Logf: func(string, ...any) {}}
	fresh, err := OpenObjectDB(env, "schema:fresh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fresh.Close() })
	if _, err := NewObjectStore(fresh.DB, testCell); err != nil {
		t.Fatal(err)
	}
	rows, _ := fresh.DB.Query(context.Background(), "SELECT schema_version AS v FROM edge_meta", nil)
	if numberValue(rows[0]["v"]) != OBJECT_SCHEMA_VERSION {
		t.Fatalf("version = %v", rows[0]["v"])
	}
	rows, _ = fresh.DB.Query(context.Background(), "SELECT count(*) AS n FROM sqlite_master WHERE name = 'edge_assignment'", nil)
	if numberValue(rows[0]["n"]) != 1 {
		t.Fatal("edge_assignment missing")
	}

	legacy, err := OpenObjectDB(env, "schema:legacy")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = legacy.Close() })
	for _, statement := range OBJECT_STORE_SCHEMA {
		if _, err := legacy.DB.Query(context.Background(), statement, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := legacy.DB.Query(context.Background(), ASSIGNMENT_DDL, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.DB.Query(context.Background(),
		"INSERT INTO edge_assignment (id, user_id, relay_host_id, cell_id, assignment_epoch, updated_at) VALUES (1, 'u', 'h', 'edge', 3, 1)", nil); err != nil {
		t.Fatal(err)
	}
	if err := openSchema(legacy.DB); err != nil {
		t.Fatal(err)
	}
	rows, _ = legacy.DB.Query(context.Background(), "SELECT assignment_epoch AS e FROM edge_assignment", nil)
	if numberValue(rows[0]["e"]) != 3 {
		t.Fatal("legacy epoch lost")
	}

	newer, err := OpenObjectDB(env, "schema:newer")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = newer.Close() })
	if _, err := NewObjectStore(newer.DB, testCell); err != nil {
		t.Fatal(err)
	}
	if _, err := newer.DB.Query(context.Background(), "UPDATE edge_meta SET schema_version = ?", []any{OBJECT_SCHEMA_VERSION + 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewObjectStore(newer.DB, testCell); err == nil || !strings.Contains(err.Error(), "edge_object_schema_newer") {
		t.Fatalf("newer schema error = %v", err)
	}
}

func TestVerifyCredential(t *testing.T) {
	store, _ := newTestObjectStore(t)
	if _, err := store.ApplyAssignment(AssignBody{UserID: testUser, RelayHostID: testHostID, CellID: testCell, AssignmentEpoch: 3, Devices: new([]DeviceRow)}, nowMs()); err != nil {
		t.Fatal(err)
	}
	now := nowMs()
	good := strings.Repeat("A", 43)
	rotated := strings.Repeat("C", 43)
	graceHash := HashCredential(good)
	graceVersion := int64(1)
	graceExpires := now + 60_000
	device := testDevice("phone-edge", rotated, func(row *DeviceRow) {
		row.GraceHash = &graceHash
		row.GraceVersion = &graceVersion
		row.GraceExpiresAt = &graceExpires
		row.CurrentVersion = 2
	})
	if _, err := store.database.Query(context.Background(),
		`INSERT INTO relay_devices (user_id, relay_host_id, relay_device_id, current_hash, current_version, current_expires_at,
		 grace_hash, grace_version, grace_expires_at, revoked_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[]any{device.UserID, device.RelayHostID, device.RelayDeviceID, device.CurrentHash, device.CurrentVersion,
			device.CurrentExpiresAt, device.GraceHash, device.GraceVersion, device.GraceExpiresAt, device.RevokedAt, device.UpdatedAt}); err != nil {
		t.Fatal(err)
	}
	body := func(token, kind string) VerifyBody {
		return VerifyBody{RelayHostID: testHostID, Kind: kind, TokenHash: HashCredential(token)}
	}
	if result := mustVerify(t, store, testCell, body(rotated, "resume")); result.Outcome != "verified" || result.RelayDeviceID != "phone-edge" || result.AssignmentEpoch != 3 {
		t.Fatalf("current = %+v", result)
	}
	if result := mustVerify(t, store, testCell, body(good, "resume")); result.Outcome != "verified" {
		t.Fatalf("grace = %+v", result)
	}

	revokedStore, _ := newTestObjectStore(t)
	revokedAt := now - 1
	expiredAt := now - 1
	devices := []DeviceRow{
		testDevice("phone-revoked", good, func(row *DeviceRow) { row.RevokedAt = &revokedAt }),
		testDevice("phone-expired", rotated, func(row *DeviceRow) { row.CurrentExpiresAt = expiredAt }),
	}
	if _, err := revokedStore.ApplyAssignment(AssignBody{UserID: testUser, RelayHostID: testHostID, CellID: testCell, AssignmentEpoch: 1, Devices: &devices}, now); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{strings.Repeat("B", 43), good, rotated} {
		if result := mustVerify(t, revokedStore, testCell, body(token, "resume")); result.Outcome != "none" {
			t.Fatalf("refused token = %+v", result)
		}
	}

	inviteStore, _ := newTestObjectStore(t)
	if _, err := inviteStore.ApplyAssignment(AssignBody{UserID: testUser, RelayHostID: testHostID, CellID: testCell, AssignmentEpoch: 2, Devices: new([]DeviceRow)}, now); err != nil {
		t.Fatal(err)
	}
	credentials := NewRelayCredentialStore(inviteStore.database, nil)
	invite, err := credentials.CreateInvite(context.Background(), RelayIdentity{UserID: testUser, RelayHostID: testHostID}, "phone-new")
	if err != nil {
		t.Fatal(err)
	}
	if result := mustVerify(t, inviteStore, testCell, body(invite.InviteToken, "invite")); result.Outcome != "verified" || result.RelayDeviceID != "phone-new" {
		t.Fatalf("invite = %+v", result)
	}
	if result := mustVerify(t, inviteStore, testCell, body(invite.InviteToken, "resume")); result.Outcome != "none" {
		t.Fatalf("invite as resume = %+v", result)
	}
}

func TestVerifyCredentialNotHere(t *testing.T) {
	store, _ := newTestObjectStore(t)
	now := nowMs()
	good := strings.Repeat("A", 43)
	body := VerifyBody{RelayHostID: testHostID, Kind: "resume", TokenHash: HashCredential(good)}
	if result := mustVerify(t, store, testCell, body); result.Outcome != "not_here" {
		t.Fatalf("unplaced = %+v", result)
	}
	devices := []DeviceRow{testDevice("phone-a", good, nil)}
	if _, err := store.ApplyAssignment(AssignBody{UserID: testUser, RelayHostID: testHostID, CellID: testCell, AssignmentEpoch: 1, Devices: &devices}, now); err != nil {
		t.Fatal(err)
	}
	otherHost := body
	otherHost.RelayHostID = "otherhost0000001"
	if result := mustVerify(t, store, testCell, otherHost); result.Outcome != "not_here" {
		t.Fatalf("other host = %+v", result)
	}
	store.FreezeForExport(now)
	if result := mustVerify(t, store, testCell, body); result.Outcome != "not_here" {
		t.Fatalf("frozen = %+v", result)
	}
	if _, err := store.ApplyAssignment(AssignBody{UserID: testUser, RelayHostID: testHostID, CellID: "us-c1", AssignmentEpoch: 2}, now); err != nil {
		t.Fatal(err)
	}
	if result := mustVerify(t, store, testCell, body); result.Outcome != "not_here" {
		t.Fatalf("moved = %+v", result)
	}
}

func TestAssignmentEpochRules(t *testing.T) {
	store, _ := newTestObjectStore(t)
	now := nowMs()
	apply := func(cell string, epoch int64) AssignResult {
		result, err := store.ApplyAssignment(AssignBody{UserID: testUser, RelayHostID: testHostID, CellID: cell, AssignmentEpoch: epoch}, now)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := apply(testCell, 5); result.Outcome != "applied" {
		t.Fatalf("first = %+v", result)
	}
	if result := apply(testCell, 5); result.Outcome != "unchanged" {
		t.Fatalf("retry = %+v", result)
	}
	if result := apply("other", 4); result.Outcome != "stale" || result.AssignmentEpoch != 5 {
		t.Fatalf("stale = %+v", result)
	}
	if result := apply("other", 5); result.Outcome != "conflict" {
		t.Fatalf("conflict = %+v", result)
	}
	if result := apply("other", 6); result.Outcome != "applied" {
		t.Fatalf("move = %+v", result)
	}
}

func TestObjectDBKVAndDeleteAll(t *testing.T) {
	env := &Env{Logf: func(string, ...any) {}}
	db, err := OpenObjectDB(env, "kv:test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.KVPut("a", map[string]any{"x": 1}); err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if found, err := db.KVGet("a", &value); err != nil || !found || value["x"] != float64(1) {
		t.Fatalf("KVGet = %v %v %v", found, err, value)
	}
	if err := db.DeleteAll(); err != nil {
		t.Fatal(err)
	}
	var missing map[string]any
	if found, _ := db.KVGet("a", &missing); found {
		t.Fatal("KV survived deleteAll")
	}
}

func openRawSQLite(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func mustVerify(t *testing.T, store *ObjectStore, cellID string, body VerifyBody) VerifyResult {
	t.Helper()
	result, err := verifyCredential(store, cellID, body)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
