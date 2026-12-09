package edge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

func openTestDatabase(t *testing.T) database.RelayDatabase {
	t.Helper()
	db, err := database.OpenInMemoryRelayDatabase(context.Background())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func insertAssignment(t *testing.T, db database.RelayDatabase, identity Identity, cellID string, epoch int64, lease int64, units map[string]int64) {
	t.Helper()
	_, err := db.Query(context.Background(),
		`INSERT INTO relay_assignments
     (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at, last_activity_at,
      reserved_controls, reserved_splices, reserved_invites, pending_installs,
      pending_confirmations, migration_leases)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[]any{identity.UserID, identity.RelayHostID, cellID, epoch, lease, 1,
			units["reserved_controls"], units["reserved_splices"], units["reserved_invites"],
			units["pending_installs"], units["pending_confirmations"], units["migration_leases"]})
	if err != nil {
		t.Fatalf("insert assignment: %v", err)
	}
}

func readAssignmentRow(t *testing.T, db database.RelayDatabase, identity Identity) map[string]any {
	t.Helper()
	rows, err := db.Query(context.Background(),
		`SELECT * FROM relay_assignments WHERE user_id = ? AND relay_host_id = ?`,
		[]any{identity.UserID, identity.RelayHostID})
	if err != nil {
		t.Fatalf("read assignment: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("assignment rows = %d", len(rows))
	}
	return rows[0]
}

type recordingEdgeAdmin struct {
	mutex        sync.Mutex
	assignBodies []EdgeAssignBody
	exportCalls  []string
	drainCalls   []string
	assignFn     func(body EdgeAssignBody) (EdgeAssignResult, error)
	exportFn     func(relayHostID string) (EdgeExportResult, error)
	drainFn      func(relayHostID string) (EdgeDrainResult, error)
}

func (a *recordingEdgeAdmin) Assign(_ context.Context, body EdgeAssignBody, _ *EdgeAdminCallOptions) (EdgeAssignResult, error) {
	a.mutex.Lock()
	a.assignBodies = append(a.assignBodies, body)
	fn := a.assignFn
	a.mutex.Unlock()
	if fn == nil {
		return EdgeAssignResult{Outcome: EdgeAssignApplied, AssignmentEpoch: body.AssignmentEpoch}, nil
	}
	return fn(body)
}

func (a *recordingEdgeAdmin) ExportHost(_ context.Context, relayHostID string) (EdgeExportResult, error) {
	a.mutex.Lock()
	a.exportCalls = append(a.exportCalls, relayHostID)
	fn := a.exportFn
	a.mutex.Unlock()
	if fn == nil {
		return EdgeExportResult{Outcome: "busy"}, nil
	}
	return fn(relayHostID)
}

func (a *recordingEdgeAdmin) Drain(_ context.Context, relayHostID string) (EdgeDrainResult, error) {
	a.mutex.Lock()
	a.drainCalls = append(a.drainCalls, relayHostID)
	fn := a.drainFn
	a.mutex.Unlock()
	if fn == nil {
		return EdgeDrainResult{Outcome: "idle"}, nil
	}
	return fn(relayHostID)
}

func (a *recordingEdgeAdmin) bodies() []EdgeAssignBody {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	return append([]EdgeAssignBody{}, a.assignBodies...)
}

func (a *recordingEdgeAdmin) exports() []string {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	return append([]string{}, a.exportCalls...)
}

var testIdentity = Identity{UserID: "user-1", RelayHostID: "abcdefghijklmnop"}

func newTestAssignments(db database.RelayDatabase, admin EdgeAdmin, now int64) *EdgeAssignments {
	return NewEdgeAssignments(db, EdgeRelayConfig{
		CellURL:        "https://edge.example",
		RolloutPercent: 100,
	}, func() int64 { return now }, admin)
}

func TestMoveToEdgeMintsAboveRowAndFloor(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, "cell-1", 5, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 5_000 }, admin)
	moved, err := assignments.MoveToEdge(ctx, testIdentity, 10, nil)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.CellID != EDGE_CELL_ID || moved.AssignmentEpoch != 11 {
		t.Fatalf("answer = %+v", moved)
	}
	if moved.LeaseExpiresAt != 5_000+90_000 {
		t.Fatalf("lease = %d", moved.LeaseExpiresAt)
	}
	bodies := admin.bodies()
	if len(bodies) != 1 {
		t.Fatalf("push calls = %d", len(bodies))
	}
	if bodies[0].AssignmentEpoch != 11 || bodies[0].Devices == nil || len(*bodies[0].Devices) != 0 {
		t.Fatalf("push body = %+v", bodies[0])
	}
	if bodies[0].LocationHint == nil || *bodies[0].LocationHint != EdgeLocationHintEnam {
		t.Fatalf("location hint = %v", bodies[0].LocationHint)
	}
	row := readAssignmentRow(t, db, testIdentity)
	if cell, _ := text(row, "cell_id"); cell != EDGE_CELL_ID {
		t.Fatalf("cell = %q", cell)
	}
	if epoch, _ := integer(row, "assignment_epoch"); epoch != 11 {
		t.Fatalf("epoch = %d", epoch)
	}
}

func TestMoveToEdgeConflictRemintsAboveEdgeEpoch(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, "cell-1", 5, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	admin.assignFn = func(body EdgeAssignBody) (EdgeAssignResult, error) {
		if body.AssignmentEpoch == 6 {
			return EdgeAssignResult{Outcome: EdgeAssignConflict, AssignmentEpoch: 6}, nil
		}
		return EdgeAssignResult{Outcome: EdgeAssignApplied, AssignmentEpoch: body.AssignmentEpoch}, nil
	}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 1_000 }, admin)
	moved, err := assignments.MoveToEdge(ctx, testIdentity, 0, nil)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.AssignmentEpoch != 7 {
		t.Fatalf("epoch = %d", moved.AssignmentEpoch)
	}
	bodies := admin.bodies()
	if len(bodies) != 2 || bodies[0].AssignmentEpoch != 6 || bodies[1].AssignmentEpoch != 7 {
		t.Fatalf("bodies = %+v", bodies)
	}
	row := readAssignmentRow(t, db, testIdentity)
	if epoch, _ := integer(row, "assignment_epoch"); epoch != 7 {
		t.Fatalf("row epoch = %d", epoch)
	}
}

func TestMoveToEdgeNewRowPushes(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	admin := &recordingEdgeAdmin{}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 2_000 }, admin)
	moved, err := assignments.MoveToEdge(ctx, testIdentity, 40, nil)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.AssignmentEpoch != 41 {
		t.Fatalf("epoch = %d", moved.AssignmentEpoch)
	}
	row := readAssignmentRow(t, db, testIdentity)
	if epoch, _ := integer(row, "assignment_epoch"); epoch != 41 {
		t.Fatalf("row epoch = %d", epoch)
	}
	if lease, _ := integer(row, "lease_expires_at"); lease != 92_000 {
		t.Fatalf("lease = %d", lease)
	}
}

func TestMoveToEdgeReaskOnEdgeKeepsEpoch(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, EDGE_CELL_ID, 9, 1, map[string]int64{"reserved_controls": 3})
	admin := &recordingEdgeAdmin{}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 7_000 }, admin)
	moved, err := assignments.MoveToEdge(ctx, testIdentity, 100, nil)
	if err != nil {
		t.Fatalf("move: %v", err)
	}
	if moved.AssignmentEpoch != 9 {
		t.Fatalf("epoch = %d", moved.AssignmentEpoch)
	}
	if len(admin.bodies()) != 0 {
		t.Fatal("a re-ask on the edge pushed")
	}
	row := readAssignmentRow(t, db, testIdentity)
	if lease, _ := integer(row, "lease_expires_at"); lease != 97_000 {
		t.Fatalf("lease = %d", lease)
	}
}

func TestMoveToEdgeUnitsHeldDefers(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, "cell-1", 3, 1, map[string]int64{"reserved_splices": 1})
	admin := &recordingEdgeAdmin{}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 1_000 }, admin)
	_, err := assignments.MoveToEdge(ctx, testIdentity, 0, nil)
	var deferred *EdgeMoveDeferredError
	if !errors.As(err, &deferred) || deferred.Reason != "units_held" {
		t.Fatalf("error = %v", err)
	}
	if len(admin.bodies()) != 0 {
		t.Fatal("a deferred move pushed")
	}
	row := readAssignmentRow(t, db, testIdentity)
	if cell, _ := text(row, "cell_id"); cell != "cell-1" {
		t.Fatalf("cell changed to %q", cell)
	}
}

func TestMoveToEdgeLockedCallCapDefers(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, "cell-1", 3, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 1_000 }, admin)
	assignments.lockedCalls = EDGE_LOCKED_CALLS_MAX
	_, err := assignments.MoveToEdge(ctx, testIdentity, 0, nil)
	var deferred *EdgeMoveDeferredError
	if !errors.As(err, &deferred) || deferred.Reason != "edge_busy" {
		t.Fatalf("error = %v", err)
	}
	if len(admin.bodies()) != 0 {
		t.Fatal("a deferred move pushed")
	}
}

func TestMoveToEdgePushFailureDefersAndRollsBack(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, "cell-1", 3, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	admin.assignFn = func(EdgeAssignBody) (EdgeAssignResult, error) {
		return EdgeAssignResult{}, &EdgeAdminUnavailableError{Reason: "network"}
	}
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 1_000 }, admin)
	_, err := assignments.MoveToEdge(ctx, testIdentity, 0, nil)
	var deferred *EdgeMoveDeferredError
	if !errors.As(err, &deferred) || deferred.Reason != "push_failed" {
		t.Fatalf("error = %v", err)
	}
	row := readAssignmentRow(t, db, testIdentity)
	if cell, _ := text(row, "cell_id"); cell != "cell-1" {
		t.Fatalf("cell = %q", cell)
	}
	if epoch, _ := integer(row, "assignment_epoch"); epoch != 3 {
		t.Fatalf("epoch = %d", epoch)
	}
}

func TestFenceEdgeConflictGoesOneAbove(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	admin := &recordingEdgeAdmin{}
	admin.assignFn = func(body EdgeAssignBody) (EdgeAssignResult, error) {
		if body.AssignmentEpoch == 4 {
			return EdgeAssignResult{Outcome: EdgeAssignConflict, AssignmentEpoch: 4}, nil
		}
		return EdgeAssignResult{Outcome: EdgeAssignApplied, AssignmentEpoch: body.AssignmentEpoch}, nil
	}
	landed, err := FenceEdge(ctx, db, admin, fenceTarget{Identity: testIdentity, CellID: "cell-2", AssignmentEpoch: 4}, 3, 1_000)
	if err != nil || !landed {
		t.Fatalf("fence = %v %v", landed, err)
	}
	bodies := admin.bodies()
	if len(bodies) != 2 || bodies[0].AssignmentEpoch != 4 || bodies[1].AssignmentEpoch != 5 {
		t.Fatalf("bodies = %+v", bodies)
	}
	pending, err := db.Query(ctx, `SELECT attempts FROM relay_edge_fence_pending`, nil)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending = %v %v", pending, err)
	}
}

func TestFenceEdgeStaleRecordsPending(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	admin := &recordingEdgeAdmin{}
	admin.assignFn = func(EdgeAssignBody) (EdgeAssignResult, error) {
		return EdgeAssignResult{Outcome: EdgeAssignStale, AssignmentEpoch: 0}, nil
	}
	landed, err := FenceEdge(ctx, db, admin, fenceTarget{Identity: testIdentity, CellID: "cell-2", AssignmentEpoch: 4}, 3, 1_000)
	if err != nil || landed {
		t.Fatalf("fence = %v %v", landed, err)
	}
	if len(admin.bodies()) != 1 {
		t.Fatalf("stale retried: %d calls", len(admin.bodies()))
	}
	pending, err := db.Query(ctx,
		`SELECT cell_id, assignment_epoch, attempts, next_attempt_at FROM relay_edge_fence_pending
     WHERE user_id = ? AND relay_host_id = ?`,
		[]any{testIdentity.UserID, testIdentity.RelayHostID})
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %v %v", pending, err)
	}
	row := pending[0]
	if cell, _ := text(row, "cell_id"); cell != "cell-2" {
		t.Fatalf("cell = %q", cell)
	}
	if epoch, _ := integer(row, "assignment_epoch"); epoch != 4 {
		t.Fatalf("epoch = %d", epoch)
	}
	if attempts, _ := integer(row, "attempts"); attempts != 0 {
		t.Fatalf("attempts = %d", attempts)
	}
	if next, _ := integer(row, "next_attempt_at"); next != 61_000 {
		t.Fatalf("next attempt = %d", next)
	}
}

func TestFenceEdgeUnavailableRetriesThenRecords(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	admin := &recordingEdgeAdmin{}
	admin.assignFn = func(EdgeAssignBody) (EdgeAssignResult, error) {
		return EdgeAssignResult{}, &EdgeAdminUnavailableError{Reason: "network"}
	}
	landed, err := FenceEdge(ctx, db, admin, fenceTarget{Identity: testIdentity, CellID: "cell-2", AssignmentEpoch: 4}, 3, 1_000)
	if err != nil || landed {
		t.Fatalf("fence = %v %v", landed, err)
	}
	if len(admin.bodies()) != 3 {
		t.Fatalf("calls = %d", len(admin.bodies()))
	}
	pending, err := db.Query(ctx, `SELECT attempts FROM relay_edge_fence_pending`, nil)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %v %v", pending, err)
	}
}

func TestFenceRetryDelay(t *testing.T) {
	vectors := map[int64]int64{
		0:  EDGE_FENCE_RETRY_BASE_MS,
		1:  60_000,
		2:  120_000,
		5:  960_000,
		6:  EDGE_FENCE_RETRY_MAX_MS,
		9:  EDGE_FENCE_RETRY_MAX_MS,
		10: EDGE_FENCE_RETRY_MAX_MS,
		56: EDGE_FENCE_RETRY_MAX_MS,
	}
	for attempts, want := range vectors {
		if got := EdgeFenceRetryDelayMs(attempts); got != want {
			t.Fatalf("delay(%d) = %d, want %d", attempts, got, want)
		}
	}
}

func TestRetryPendingFencesUsesCurrentRow(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	insertAssignment(t, db, testIdentity, "cell-2", 8, 1, map[string]int64{})
	if _, err := db.Query(ctx,
		`INSERT INTO relay_edge_fence_pending (user_id, relay_host_id, cell_id, assignment_epoch, attempts, next_attempt_at)
     VALUES (?, ?, 'cell-old', 3, 0, 0)`,
		[]any{testIdentity.UserID, testIdentity.RelayHostID}); err != nil {
		t.Fatalf("insert pending: %v", err)
	}
	admin := &recordingEdgeAdmin{}
	left, err := RetryPendingFences(ctx, db, admin, EDGE_CELL_ID, func() int64 { return 5_000 })
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if left {
		t.Fatal("fence left behind")
	}
	bodies := admin.bodies()
	if len(bodies) != 1 || bodies[0].CellID != "cell-2" || bodies[0].AssignmentEpoch != 8 {
		t.Fatalf("bodies = %+v", bodies)
	}
	pending, err := db.Query(ctx, `SELECT attempts FROM relay_edge_fence_pending`, nil)
	if err != nil || len(pending) != 0 {
		t.Fatalf("pending = %v %v", pending, err)
	}
}

func TestLeaveEdgeExportsDevicesBack(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	assignments := newTestAssignments(db, nil, 10_000)
	if err := assignments.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	insertAssignment(t, db, testIdentity, EDGE_CELL_ID, 7, 1, map[string]int64{})
	if _, err := db.Query(ctx,
		`INSERT INTO relay_devices (user_id, relay_host_id, relay_device_id, current_hash, current_version,
       current_expires_at, grace_hash, grace_version, grace_expires_at, revoked_at, updated_at)
     VALUES (?, ?, 'old', 'hash', 1, 2, NULL, NULL, NULL, NULL, 3)`,
		[]any{testIdentity.UserID, testIdentity.RelayHostID}); err != nil {
		t.Fatalf("insert device: %v", err)
	}
	admin := &recordingEdgeAdmin{}
	admin.exportFn = func(relayHostID string) (EdgeExportResult, error) {
		return EdgeExportResult{
			Outcome:    "exported",
			Assignment: &EdgeExportAssignment{UserID: testIdentity.UserID, CellID: "cell-9", AssignmentEpoch: 7},
			Devices: []json.RawMessage{json.RawMessage(fmt.Sprintf(
				`{"user_id":%q,"relay_host_id":%q,"relay_device_id":"new","current_hash":"hash2","current_version":4,"current_expires_at":5,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":6}`,
				testIdentity.UserID, testIdentity.RelayHostID))},
		}, nil
	}
	assignments.admin = admin
	left, err := assignments.LeaveEdge(ctx, testIdentity)
	if err != nil || !left {
		t.Fatalf("leave = %v %v", left, err)
	}
	devices, err := db.Query(ctx,
		`SELECT relay_device_id, current_version FROM relay_devices WHERE user_id = ? AND relay_host_id = ?`,
		[]any{testIdentity.UserID, testIdentity.RelayHostID})
	if err != nil || len(devices) != 1 {
		t.Fatalf("devices = %v %v", devices, err)
	}
	if id, _ := text(devices[0], "relay_device_id"); id != "new" {
		t.Fatalf("device id = %q", id)
	}
	if version, _ := integer(devices[0], "current_version"); version != 4 {
		t.Fatalf("version = %d", version)
	}
}

func TestLeaveEdgeRejectsForeignDevice(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	assignments := newTestAssignments(db, nil, 10_000)
	if err := assignments.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	insertAssignment(t, db, testIdentity, EDGE_CELL_ID, 7, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	admin.exportFn = func(string) (EdgeExportResult, error) {
		return EdgeExportResult{
			Outcome:    "exported",
			Assignment: &EdgeExportAssignment{},
			Devices: []json.RawMessage{json.RawMessage(
				`{"user_id":"someone-else","relay_host_id":"abcdefghijklmnop","relay_device_id":"new","current_hash":"hash2","current_version":4,"current_expires_at":5,"grace_hash":null,"grace_version":null,"grace_expires_at":null,"revoked_at":null,"updated_at":6}`)},
		}, nil
	}
	assignments.admin = admin
	_, err := assignments.LeaveEdge(ctx, testIdentity)
	if err == nil || err.Error() != "relay_edge_export_foreign_device" {
		t.Fatalf("error = %v", err)
	}
}

func TestLeaveEdgeDownModeSkipsExport(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	assignments := newTestAssignments(db, nil, 10_000)
	assignments.Config.Control = func() EdgeControlFlags { return EdgeControlFlags{Mode: EdgeControlModeDown} }
	if err := assignments.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	insertAssignment(t, db, testIdentity, EDGE_CELL_ID, 7, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	assignments.admin = admin
	left, err := assignments.LeaveEdge(ctx, testIdentity)
	if err != nil || !left {
		t.Fatalf("leave = %v %v", left, err)
	}
	if len(admin.exports()) != 0 {
		t.Fatal("down mode exported")
	}
}

func TestLeaveEdgeUnavailableHonoursSkipAfter(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	skipAfter := int64(0)
	assignments := newTestAssignments(db, nil, 10_000)
	assignments.Config.ExportSkipAfterMs = &skipAfter
	if err := assignments.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	insertAssignment(t, db, testIdentity, EDGE_CELL_ID, 7, 1, map[string]int64{})
	admin := &recordingEdgeAdmin{}
	admin.exportFn = func(string) (EdgeExportResult, error) {
		return EdgeExportResult{}, &EdgeAdminUnavailableError{Reason: "network"}
	}
	assignments.admin = admin
	left, err := assignments.LeaveEdge(ctx, testIdentity)
	if err != nil || !left {
		t.Fatalf("leave = %v %v", left, err)
	}

	// Without the override the first failure is a retry, not a skip.
	db2 := openTestDatabase(t)
	assignments2 := newTestAssignments(db2, admin, 10_000)
	if err := assignments2.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	insertAssignment(t, db2, testIdentity, EDGE_CELL_ID, 7, 1, map[string]int64{})
	_, err = assignments2.LeaveEdge(ctx, testIdentity)
	var busy *EdgeMoveBusyError
	if !errors.As(err, &busy) {
		t.Fatalf("error = %v", err)
	}
}

func TestEdgeAssignmentAnswersOnlyOnEdge(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	assignments := newTestAssignments(db, nil, 10_000)
	if got, err := assignments.EdgeAssignment(ctx, testIdentity); err != nil || got != nil {
		t.Fatalf("unseeded answer = %v %v", got, err)
	}
	if err := assignments.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	insertAssignment(t, db, testIdentity, "cell-1", 4, 900, map[string]int64{})
	if got, err := assignments.EdgeAssignment(ctx, testIdentity); err != nil || got != nil {
		t.Fatalf("off-edge answer = %v %v", got, err)
	}
	insertAssignment(t, db, Identity{UserID: "user-2", RelayHostID: "host-2"}, EDGE_CELL_ID, 6, 1_000, map[string]int64{})
	answer, err := assignments.EdgeAssignment(ctx, Identity{UserID: "user-2", RelayHostID: "host-2"})
	if err != nil || answer == nil {
		t.Fatalf("edge answer = %v %v", answer, err)
	}
	if answer.AssignmentEpoch != 6 || answer.CellURL != "https://edge.example" {
		t.Fatalf("answer = %+v", answer)
	}
}
