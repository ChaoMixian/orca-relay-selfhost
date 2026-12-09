package admission_test

// Ports the cell-admission-selector suite from
// cloud/apps/relay/src/cell/admission/cell-admission-selector.test.ts.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/admission"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

func TestMembershipEncodingSortsAndDetectsDuplicates(t *testing.T) {
	membership := admission.CellAdmissionMembership{
		ExistingOnly:  []string{"c2", "c1"},
		MigrationOnly: []string{"c4"},
		General:       []string{"c3"},
	}
	encoded := admission.EncodeMembership(membership)
	want := `{"existingOnly":["c1","c2"],"migrationOnly":["c4"],"general":["c3"]}`
	if encoded != want {
		t.Fatalf("encoded = %s", encoded)
	}
	decoded, err := admission.DecodeMembership(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.ExistingOnly) != 2 || decoded.ExistingOnly[0] != "c1" || decoded.General[0] != "c3" {
		t.Fatalf("decoded = %+v", decoded)
	}
	if _, err := admission.NormalizeMembershipChecked(admission.CellAdmissionMembership{ExistingOnly: []string{"c1"}, General: []string{"c1"}}); err == nil || err.Error() != "admission_selector_duplicate_cell" {
		t.Fatalf("duplicate membership error = %v", err)
	}
	for _, invalid := range []string{`{}`, `{"existingOnly":["c1"],"migrationOnly":[],"general":null}`, `not-json`} {
		if _, err := admission.DecodeMembership(invalid); err == nil {
			t.Fatalf("expected invalid membership for %s", invalid)
		}
	}
}

func TestStagingAsiaProofMembershipTransitions(t *testing.T) {
	current := admission.CellAdmissionMembership{
		ExistingOnly:  []string{"other"},
		MigrationOnly: []string{admission.STAGING_ASIA_PROOF_CELL_ID},
		General:       []string{"c3"},
	}
	next, err := admission.StagingAsiaProofMembership(current, "general")
	if err != nil {
		t.Fatal(err)
	}
	if len(next.MigrationOnly) != 0 || len(next.General) != 2 || next.General[1] != admission.STAGING_ASIA_PROOF_CELL_ID {
		t.Fatalf("general membership = %+v", next)
	}
	back, err := admission.StagingAsiaProofMembership(next, "migration-only")
	if err != nil {
		t.Fatal(err)
	}
	if len(back.MigrationOnly) != 1 || back.MigrationOnly[0] != admission.STAGING_ASIA_PROOF_CELL_ID {
		t.Fatalf("migration membership = %+v", back)
	}
	if _, err := admission.StagingAsiaProofMembership(admission.CellAdmissionMembership{ExistingOnly: []string{admission.STAGING_ASIA_PROOF_CELL_ID}}, "general"); err == nil {
		t.Fatal("expected existing-only proof cell to be untransitionable")
	}
}

func TestCellConnectionCapDerivation(t *testing.T) {
	row := database.SqlRow{
		"configured_hard_cap": int64(1000),
		"reported_hard_cap":   int64(600),
		"effective_hard_cap":  int64(600),
		"unobserved_bound":    int64(60),
	}
	cap := admission.ReadCellConnectionCap(row)
	if cap.HardCap != 1000 || cap.ReportedHardCap == nil || *cap.ReportedHardCap != 600 {
		t.Fatalf("cap = %+v", cap)
	}
	if cap.OrdinaryConnectionLimit != 500 || cap.NormalAdmissionPause != 440 {
		t.Fatalf("derived = %+v", cap)
	}
	report := admission.ReportedHardCapWithinLimit(database.SqlRow{
		"hard_cap": int64(1000), "unobserved_bound": int64(60),
	}, struct {
		ConnectionHardCap         *int64
		ConnectionUnobservedBound *int64
	}{new(int64(1000)), new(int64(60))})
	if report == nil || *report != 1000 {
		t.Fatalf("report = %v", report)
	}
	invalid := admission.ReportedHardCapWithinLimit(database.SqlRow{
		"hard_cap": int64(1000), "unobserved_bound": int64(60),
	}, struct {
		ConnectionHardCap         *int64
		ConnectionUnobservedBound *int64
	}{new(int64(1001)), new(int64(60))})
	if invalid != nil {
		t.Fatalf("invalid report = %v", invalid)
	}
}

func TestAdmissionSelectorAppliesGenerationWithSQLite(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for index, cellID := range []string{"c1", "c2", "c3"} {
		if _, err := db.Query(ctx, `INSERT INTO relay_cells
      (cell_id, cell_url, enabled, capacity_requests, reserved_requests, observed_requests,
       last_heartbeat_at, updated_at) VALUES (?, ?, 1, 20, 0, 0, 0, 0)`,
			[]any{cellID, "https://" + cellID + ".example.com"}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Query(ctx, `INSERT INTO relay_cell_admission
      (cell_id, admission_state, updated_at) VALUES (?, 'general', 0)`, []any{cellID}); err != nil {
			t.Fatal(err)
		}
		_ = index
	}
	base := admission.CellAdmissionMembership{General: []string{"c1", "c2", "c3"}}
	digest := sha256.Sum256([]byte(admission.EncodeMembership(base)))
	fingerprint := hex.EncodeToString(digest[:])
	selector := admission.NewRelayCellAdmissionSelector(db, func() int64 { return 100 })
	result, err := selector.Apply(ctx, admission.CellAdmissionApplyInput{
		AttemptID:                "cutover_001",
		ExpectedGeneration:       0,
		ExpectedMembershipSHA256: &fingerprint,
		Membership: admission.CellAdmissionMembership{
			ExistingOnly:  []string{"c1"},
			MigrationOnly: []string{"c2"},
			General:       []string{"c3"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Changed || result.Selector.Generation != 1 {
		t.Fatalf("result = %+v", result)
	}
	inspection, err := selector.Inspect(ctx, new("cutover_001"))
	if err != nil {
		t.Fatal(err)
	}
	if inspection.Intent == nil || inspection.Intent.State != "committed" {
		t.Fatalf("inspection = %+v", inspection)
	}
	if err := admission.SetCellAdmissionBeforeBoundary(ctx, db, "c1", admission.CellAdmissionGeneral, 200); err == nil ||
		err.Error() != "admission_selector_boundary_active" {
		t.Fatalf("boundary error = %v", err)
	}
	if state, err := admission.ReadCellAdmissionState(ctx, db, "c1"); err != nil || state != admission.CellAdmissionExistingOnly {
		t.Fatalf("state = %s err=%v", state, err)
	}
}

var selectorTestCells = []assignment.RelayCellConfig{
	{ID: "c1", URL: "https://c1.example.com", CapacityRequests: 20},
	{ID: "c2", URL: "https://c2.example.com", CapacityRequests: 20},
	{ID: "c3", URL: "https://c3.example.com", CapacityRequests: 20},
}

var initialSelectorMembership = admission.CellAdmissionMembership{
	ExistingOnly:  []string{"c1"},
	MigrationOnly: []string{"c2"},
	General:       []string{"c3"},
}

var baseSelectorMembership = admission.CellAdmissionMembership{
	ExistingOnly:  []string{},
	MigrationOnly: []string{},
	General:       []string{"c1", "c2", "c3"},
}

func selectorFingerprint(membership admission.CellAdmissionMembership) string {
	return admission.MembershipSHA256(admission.EncodeMembership(membership))
}

func newSelectorStore(t *testing.T, now *int64, requireLive bool) (*assignment.RelayAssignmentStore, database.RelayDatabase) {
	t.Helper()
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	options := assignment.RelayAssignmentStoreOptions{}
	if requireLive {
		options.RequireLiveCells = new(true)
		options.HeartbeatTTLMs = new(int64(45_000))
	}
	store := assignment.NewRelayAssignmentStore(db, func() int64 { return *now }, options)
	if err := store.ReconcileCells(ctx, selectorTestCells, false); err != nil {
		t.Fatal(err)
	}
	return store, db
}

func applyInitialSelector(t *testing.T, store *assignment.RelayAssignmentStore, now int64) {
	t.Helper()
	fingerprint := selectorFingerprint(baseSelectorMembership)
	changed, selector, err := store.ApplyCellAdmissionSelector(context.Background(), assignment.CellAdmissionApplyInput{
		AttemptID: "cutover_001", ExpectedGeneration: 0,
		ExpectedMembershipSHA256: &fingerprint, Membership: initialSelectorMembership,
	})
	if err != nil || !changed || selector.Generation != 1 {
		t.Fatalf("initial selector = %+v changed=%v err=%v", selector, changed, err)
	}
}

func selectorHeartbeat(t *testing.T, store *assignment.RelayAssignmentStore, cell assignment.RelayCellConfig, incarnation string) {
	t.Helper()
	if err := store.RecordCellHeartbeat(context.Background(), assignment.CellHeartbeat{
		CellID: cell.ID, CellURL: cell.URL, CellIncarnation: incarnation,
		StartedAt: 50, Ready: true, ObservedRequests: 0,
	}); err != nil {
		t.Fatal(err)
	}
}

// TestSelectorPreservesStickyPlacementAndReservesGeneralPlacement ports
// "preserves sticky assignments while reserving ordinary placement for general
// cells".
func TestSelectorPreservesStickyPlacementAndReservesGeneralPlacement(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	store, _ := newSelectorStore(t, &now, false)
	existing := assignment.AssignmentIdentity{UserID: "existing", RelayHostID: "host000000000001"}
	assigned, err := store.Assign(ctx, existing, nil, nil, assignment.CellInventoryLockRequest, assignment.AssignOptions{})
	if err != nil || assigned.CellID != "c1" {
		t.Fatalf("initial assignment = %+v err=%v", assigned, err)
	}
	applyInitialSelector(t, store, now)

	sticky, err := store.Assign(ctx, existing, nil, nil, assignment.CellInventoryLockRequest, assignment.AssignOptions{})
	if err != nil || sticky.CellID != "c1" {
		t.Fatalf("sticky assignment = %+v err=%v", sticky, err)
	}
	fresh, err := store.Assign(ctx, assignment.AssignmentIdentity{UserID: "new", RelayHostID: "host000000000002"}, nil, nil, assignment.CellInventoryLockRequest, assignment.AssignOptions{})
	if err != nil || fresh.CellID != "c3" {
		t.Fatalf("fresh assignment = %+v err=%v", fresh, err)
	}
	migration, err := store.StartEvacuation(ctx, existing, "c2")
	if err != nil || migration == nil || migration.SourceCellID != "c1" || migration.TargetCellID != "c2" {
		t.Fatalf("migration = %+v err=%v", migration, err)
	}
}

// TestSelectorDoesNotRecoverUnfencedDeadExistingOnlyAssignment ports
// "does not recover an unfenced dead existing-only assignment".
func TestSelectorDoesNotRecoverUnfencedDeadExistingOnlyAssignment(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	store, _ := newSelectorStore(t, &now, true)
	for index, cell := range selectorTestCells {
		selectorHeartbeat(t, store, cell, string(rune('1'+index))+"1111111-1111-4111-8111-111111111111")
	}
	identity := assignment.AssignmentIdentity{UserID: "dead-source", RelayHostID: "host000000000001"}
	assigned, err := store.Assign(ctx, identity, nil, nil, assignment.CellInventoryLockRequest, assignment.AssignOptions{})
	if err != nil || assigned.CellID != "c1" {
		t.Fatalf("assignment = %+v err=%v", assigned, err)
	}
	applyInitialSelector(t, store, now)

	now += 45_001
	selectorHeartbeat(t, store, selectorTestCells[1], "21111111-1111-4111-8111-111111111111")
	selectorHeartbeat(t, store, selectorTestCells[2], "31111111-1111-4111-8111-111111111111")
	evacuated, err := store.EvacuateDeadCells(ctx, 100)
	if err != nil || evacuated != 0 {
		t.Fatalf("evacuated = %d err=%v", evacuated, err)
	}
	resolved, err := store.Resolve(ctx, identity, false)
	if err != nil || resolved != nil {
		t.Fatalf("resolved = %+v err=%v", resolved, err)
	}
}

// TestSelectorRejectsGenerationZeroChangeBetweenIntentAndCommit ports
// "rejects a generation-zero membership change between intent and commit".
func TestSelectorRejectsGenerationZeroChangeBetweenIntentAndCommit(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	_, db := newSelectorStore(t, &now, false)
	delegate := &afterTransactionDatabase{RelayDatabase: db}
	wrapped := assignment.NewRelayAssignmentStore(delegate, func() int64 { return now }, assignment.RelayAssignmentStoreOptions{})
	inspected, err := wrapped.InspectCellAdmissionSelector(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	changedMembership := assignment.CellAdmissionMembership{
		ExistingOnly: []string{"c2"}, MigrationOnly: []string{}, General: []string{"c1", "c3"},
	}
	delegate.runAfterNextTransaction(func() error {
		return db.Transaction(ctx, func(ctx context.Context, transaction database.RelayDatabase) error {
			if _, err := transaction.Query(ctx, `UPDATE relay_cells SET enabled = 0 WHERE cell_id = ?`, []any{"c2"}); err != nil {
				return err
			}
			if _, err := transaction.Query(ctx, `UPDATE relay_cell_admission SET admission_state = ? WHERE cell_id = ?`, []any{"existing-only", "c2"}); err != nil {
				return err
			}
			_, err := transaction.Query(ctx,
				`UPDATE relay_admission_selectors SET membership_json = ?
                 WHERE selector_id = ? AND generation = 0`,
				[]any{admission.EncodeMembership(changedMembership), "general"})
			return err
		}, nil)
	})
	fingerprint := selectorFingerprint(inspected.Selector.Membership)
	if _, _, err := wrapped.ApplyCellAdmissionSelector(ctx, assignment.CellAdmissionApplyInput{
		AttemptID: "cutover_race_001", ExpectedGeneration: 0,
		ExpectedMembershipSHA256: &fingerprint, Membership: inspected.Selector.Membership,
	}); err == nil || err.Error() != "admission_selector_membership_mismatch" {
		t.Fatalf("membership race error = %v", err)
	}
	if _, _, err := wrapped.ApplyCellAdmissionSelector(ctx, assignment.CellAdmissionApplyInput{
		AttemptID: "cutover_race_001", ExpectedGeneration: 0,
		Membership: inspected.Selector.Membership,
	}); err == nil || err.Error() != "admission_selector_membership_fingerprint_required" {
		t.Fatalf("fingerprint error = %v", err)
	}
	after, err := wrapped.InspectCellAdmissionSelector(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if after.Selector.Generation != 0 || admission.EncodeMembership(after.Selector.Membership) != admission.EncodeMembership(changedMembership) {
		t.Fatalf("selector = %+v", after.Selector)
	}
}

// TestSelectorPreservesAdmissionAgeForUnchangedCells ports
// "preserves admission age for cells unchanged by a selector CAS".
func TestSelectorPreservesAdmissionAgeForUnchangedCells(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	store, db := newSelectorStore(t, &now, false)
	applyInitialSelector(t, store, now)
	now = 200
	if _, _, err := store.ApplyCellAdmissionSelector(ctx, assignment.CellAdmissionApplyInput{
		AttemptID: "cutover_age_002", ExpectedGeneration: 1,
		Membership: assignment.CellAdmissionMembership{
			ExistingOnly: []string{"c1"}, MigrationOnly: []string{}, General: []string{"c2", "c3"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(ctx,
		`SELECT cell_id, admission_state, updated_at FROM relay_cell_admission ORDER BY cell_id`, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		cellID string
		state  string
		at     int64
	}{
		{"c1", "existing-only", 100},
		{"c2", "general", 200},
		{"c3", "general", 100},
	}
	if len(rows) != len(want) {
		t.Fatalf("rows = %+v", rows)
	}
	for index, expected := range want {
		if rows[index]["cell_id"] != expected.cellID || rows[index]["admission_state"] != expected.state ||
			rows[index]["updated_at"] != expected.at {
			t.Fatalf("row %d = %+v", index, rows[index])
		}
	}
}

// TestSelectorAllowsOneCASAndNeverReenablesLegacyCells ports
// "allows only one concurrent CAS and never re-enables legacy cells".
func TestSelectorAllowsOneCASAndNeverReenablesLegacyCells(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	store, _ := newSelectorStore(t, &now, false)
	applyInitialSelector(t, store, now)
	if err := store.SetCellEnabled(ctx, "c1", true); err == nil || err.Error() != "admission_selector_boundary_active" {
		t.Fatalf("set enabled error = %v", err)
	}
	nextMembership := assignment.CellAdmissionMembership{
		ExistingOnly: []string{"c1"}, MigrationOnly: []string{}, General: []string{"c2", "c3"},
	}
	type result struct {
		changed bool
		err     error
	}
	results := make(chan result, 2)
	var wait sync.WaitGroup
	for _, attemptID := range []string{"promote_001", "promote_002"} {
		wait.Add(1)
		go func(attemptID string) {
			defer wait.Done()
			changed, _, err := store.ApplyCellAdmissionSelector(ctx, assignment.CellAdmissionApplyInput{
				AttemptID: attemptID, ExpectedGeneration: 1, Membership: nextMembership,
			})
			results <- result{changed: changed, err: err}
		}(attemptID)
	}
	wait.Wait()
	close(results)
	fulfilled, rejected := 0, 0
	for outcome := range results {
		if outcome.err == nil {
			fulfilled++
			if !outcome.changed {
				t.Fatal("fulfilled CAS reported unchanged")
			}
		} else {
			rejected++
		}
	}
	if fulfilled != 1 || rejected != 1 {
		t.Fatalf("fulfilled=%d rejected=%d", fulfilled, rejected)
	}
	if _, _, err := store.ApplyCellAdmissionSelector(ctx, assignment.CellAdmissionApplyInput{
		AttemptID: "reenable_001", ExpectedGeneration: 2,
		Membership: assignment.CellAdmissionMembership{
			ExistingOnly: []string{}, MigrationOnly: []string{}, General: []string{"c1", "c2", "c3"},
		},
	}); err == nil || err.Error() != "admission_selector_legacy_reenable" {
		t.Fatalf("reenable error = %v", err)
	}
}

// TestSelectorAddsExactMigrationCellsAfterBoundary ports
// "atomically adds exact migration-only cells after the selector boundary".
func TestSelectorAddsExactMigrationCellsAfterBoundary(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	store, _ := newSelectorStore(t, &now, false)
	applyInitialSelector(t, store, now)
	input := assignment.AddMigrationCellsInput{
		AttemptID: "add_cells_001", ExpectedGeneration: 1,
		Cells: []assignment.MigrationCellRegistration{
			{
				ID: "c5", URL: "https://c5.example.com", CapacityRequests: 4_000,
				ConnectionHardCap: 1_000, ConnectionUnobservedBound: 60,
			},
			{
				ID: "c4", URL: "https://c4.example.com", CapacityRequests: 4_000,
				ConnectionHardCap: 600, ConnectionUnobservedBound: 60,
			},
		},
	}
	changed, selector, err := store.AddMigrationCells(ctx, input)
	if err != nil || !changed || selector.Generation != 2 || selector.AttemptID == nil ||
		*selector.AttemptID != input.AttemptID {
		t.Fatalf("add = %+v changed=%v err=%v", selector, changed, err)
	}
	wantMembership := admission.CellAdmissionMembership{
		ExistingOnly: []string{"c1"}, MigrationOnly: []string{"c2", "c4", "c5"}, General: []string{"c3"},
	}
	if admission.EncodeMembership(selector.Membership) != admission.EncodeMembership(wantMembership) {
		t.Fatalf("membership = %+v", selector.Membership)
	}
	replayed, replayedSelector, err := store.AddMigrationCells(ctx, input)
	if err != nil || replayed || replayedSelector.Generation != 2 {
		t.Fatalf("replay = %+v changed=%v err=%v", replayedSelector, replayed, err)
	}
	inspection, err := store.InspectCellAdmissionSelector(ctx, new(input.AttemptID))
	if err != nil || inspection.Intent == nil || inspection.Intent.State != "committed" {
		t.Fatalf("inspection = %+v err=%v", inspection, err)
	}
	c4, err := store.CellDeploymentStatus(ctx, "c4")
	if err != nil {
		t.Fatal(err)
	}
	if !c4.Enabled || c4.AdmissionState != admission.CellAdmissionMigrationOnly ||
		c4.CellURL != "https://c4.example.com" || c4.CapacityRequests != 4_000 ||
		c4.ConnectionCapacity == nil || c4.ConnectionCapacity.HardCap != 600 ||
		c4.ConnectionCapacity.UnobservedBound != 60 {
		t.Fatalf("c4 = %+v", c4)
	}
	c5, err := store.CellDeploymentStatus(ctx, "c5")
	if err != nil {
		t.Fatal(err)
	}
	if c5.ConnectionCapacity == nil || c5.ConnectionCapacity.HardCap != 1_000 ||
		c5.ConnectionCapacity.OrdinaryConnectionLimit != 900 ||
		c5.ConnectionCapacity.NormalAdmissionPause != 840 {
		t.Fatalf("c5 = %+v", c5)
	}
}

// TestSelectorRejectsAdditiveCellsBeforeCutoverAndReusedAttempts ports
// "rejects additive cells before cutover and exact-attempt config reuse".
func TestSelectorRejectsAdditiveCellsBeforeCutoverAndReusedAttempts(t *testing.T) {
	ctx := context.Background()
	now := int64(100)
	store, _ := newSelectorStore(t, &now, false)
	cell := assignment.MigrationCellRegistration{
		ID: "c4", URL: "https://c4.example.com", CapacityRequests: 4_000,
		ConnectionHardCap: 600, ConnectionUnobservedBound: 60,
	}
	if _, _, err := store.AddMigrationCells(ctx, assignment.AddMigrationCellsInput{
		AttemptID: "add_cells_002", ExpectedGeneration: 0, Cells: []assignment.MigrationCellRegistration{cell},
	}); err == nil || err.Error() != "admission_selector_boundary_inactive" {
		t.Fatalf("pre-cutover error = %v", err)
	}
	applyInitialSelector(t, store, now)
	if _, _, err := store.AddMigrationCells(ctx, assignment.AddMigrationCellsInput{
		AttemptID: "add_cells_002", ExpectedGeneration: 1, Cells: []assignment.MigrationCellRegistration{cell},
	}); err != nil {
		t.Fatal(err)
	}
	changedCell := cell
	changedCell.CapacityRequests = 3_999
	if _, _, err := store.AddMigrationCells(ctx, assignment.AddMigrationCellsInput{
		AttemptID: "add_cells_002", ExpectedGeneration: 1, Cells: []assignment.MigrationCellRegistration{changedCell},
	}); err == nil || err.Error() != "admission_selector_attempt_mismatch" {
		t.Fatalf("reused add error = %v", err)
	}
	if _, _, err := store.ApplyCellAdmissionSelector(ctx, assignment.CellAdmissionApplyInput{
		AttemptID: "add_cells_002", ExpectedGeneration: 2,
		Membership: assignment.CellAdmissionMembership{
			ExistingOnly: []string{"c1"}, MigrationOnly: []string{"c2", "c4"}, General: []string{"c3"},
		},
	}); err == nil || err.Error() != "admission_selector_attempt_mismatch" {
		t.Fatalf("reused selector error = %v", err)
	}
}

// afterTransactionDatabase runs an injected operation after the next
// transaction commits, matching the TS AfterTransactionDatabase harness.
type afterTransactionDatabase struct {
	database.RelayDatabase
	after func() error
}

func (d *afterTransactionDatabase) runAfterNextTransaction(operation func() error) {
	d.after = operation
}

func (d *afterTransactionDatabase) Transaction(ctx context.Context, operation func(context.Context, database.RelayDatabase) error, options *database.RelayTransactionOptions) error {
	err := d.RelayDatabase.Transaction(ctx, operation, options)
	after := d.after
	d.after = nil
	if err == nil && after != nil {
		return after()
	}
	return err
}
