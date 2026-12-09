package assignment

// Port of cloud/apps/relay/src/assignment/migrations/migration-recovery-postgres.test.ts.

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type recoveryCell struct {
	ID               string
	URL              string
	CapacityRequests int64
}

type recoveryFixture struct {
	store           *RelayAssignmentStore
	identity        AssignmentIdentity
	migration       *RelayAssignmentMigration
	sourceControlID string
	targetControlID string
	cellIncarnation string
	cells           struct {
		Source      recoveryCell
		Failed      recoveryCell
		Replacement recoveryCell
	}
	advancePastHeartbeat func()
	advance              func(milliseconds int64)
	heartbeat            func(cell recoveryCell) error
}

func TestPostgresMigrationRecovery(t *testing.T) {
	databaseURL := os.Getenv("ORCA_RELAY_TEST_POSTGRES_URL")
	if databaseURL == "" {
		databaseURL = os.Getenv("DATABASE_URL")
	}
	if databaseURL == "" {
		t.Skip("ORCA_RELAY_TEST_POSTGRES_URL is not configured")
	}
	ctx := context.Background()
	db, err := database.OpenRelayDatabase(ctx, database.RelayDatabaseOpenInput{DatabaseURL: databaseURL})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	sequence := 0
	query := func(t *testing.T, sql string, params ...any) []database.SqlRow {
		t.Helper()
		rows, err := db.Query(ctx, sql, params)
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	cleanup := func() {
		statements := []string{
			`DELETE FROM relay_control_connection_reservations WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_post_drain_migration_pins WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_assignment_migration_incarnations WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_assignment_activity_leases WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_assignment_migrations WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_control_capabilities WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_assignments WHERE user_id LIKE 'recovery-user-%'`,
			`DELETE FROM relay_cell_fence_apply_invocations WHERE attempt_id IN (
         SELECT attempt_id FROM relay_cell_fence_attempts WHERE cell_id LIKE 'recovery-cell-%')`,
			`DELETE FROM relay_cell_committed_fences WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cell_legacy_fence_adoptions WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cell_fence_plan_bindings WHERE attempt_id IN (
         SELECT attempt_id FROM relay_cell_fence_attempts WHERE cell_id LIKE 'recovery-cell-%')`,
			`DELETE FROM relay_cell_fence_attempts WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cell_fences WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cell_runtime WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cell_admission WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cell_regions WHERE cell_id LIKE 'recovery-cell-%'`,
			`DELETE FROM relay_cells WHERE cell_id LIKE 'recovery-cell-%'`,
		}
		for _, statement := range statements {
			if _, err := db.Query(ctx, statement, nil); err != nil {
				t.Logf("cleanup: %v", err)
			}
		}
	}
	defer cleanup()

	fixture := func(t *testing.T, replacementCapacity int64) *recoveryFixture {
		t.Helper()
		cleanup()
		sequence++
		now := int64(100)
		suffix := strconv.Itoa(sequence)
		cellIncarnation := "11111111-1111-4111-8111-" + strings.Repeat("0", 12-len(suffix)) + suffix
		cells := struct {
			Source      recoveryCell
			Failed      recoveryCell
			Replacement recoveryCell
		}{
			Source:      recoveryCell{ID: "recovery-cell-" + suffix + "-source", URL: "https://recovery-" + suffix + "-source.example.com", CapacityRequests: 20},
			Failed:      recoveryCell{ID: "recovery-cell-" + suffix + "-failed", URL: "https://recovery-" + suffix + "-failed.example.com", CapacityRequests: 20},
			Replacement: recoveryCell{ID: "recovery-cell-" + suffix + "-replacement", URL: "https://recovery-" + suffix + "-replacement.example.com", CapacityRequests: replacementCapacity},
		}
		store := NewRelayAssignmentStore(db, func() int64 { return now }, RelayAssignmentStoreOptions{
			RequireLiveCells: new(true), HeartbeatTTLMs: new(int64(45_000)),
		})
		configs := []RelayCellConfig{
			{ID: cells.Source.ID, URL: cells.Source.URL, CapacityRequests: cells.Source.CapacityRequests},
			{ID: cells.Failed.ID, URL: cells.Failed.URL, CapacityRequests: cells.Failed.CapacityRequests},
			{ID: cells.Replacement.ID, URL: cells.Replacement.URL, CapacityRequests: cells.Replacement.CapacityRequests},
		}
		if err := store.ReconcileCells(ctx, configs, false); err != nil {
			t.Fatal(err)
		}
		heartbeat := func(cell recoveryCell) error {
			return store.RecordCellHeartbeat(ctx, CellHeartbeat{
				CellID: cell.ID, CellURL: cell.URL, CellIncarnation: cellIncarnation,
				StartedAt: 50, Ready: true, ObservedRequests: 0,
			})
		}
		for _, cell := range []recoveryCell{cells.Source, cells.Failed, cells.Replacement} {
			if err := heartbeat(cell); err != nil {
				t.Fatal(err)
			}
		}
		identity := AssignmentIdentity{UserID: "recovery-user-" + suffix, RelayHostID: "recoveryhost" + strings.Repeat("0", 4-len(suffix)) + suffix}
		sourceControlID := "control:" + cells.Source.ID + ":1"
		if _, err := db.Query(ctx,
			`INSERT INTO relay_assignments
       (user_id, relay_host_id, cell_id, assignment_epoch, lease_expires_at,
        last_activity_at, reserved_controls, reserved_splices, reserved_invites,
        pending_installs, pending_confirmations, migration_leases)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, cells.Source.ID, 1, 90_100, now, 1, 0, 0, 0, 0, 0}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Query(ctx,
			`INSERT INTO relay_assignment_activity_leases
       (user_id, relay_host_id, activity_id, activity_kind, cell_id,
        request_units, expires_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			[]any{identity.UserID, identity.RelayHostID, sourceControlID, "control", cells.Source.ID, 1, 90_100, now}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Query(ctx, `UPDATE relay_cells SET reserved_requests = 1 WHERE cell_id = ?`, []any{cells.Source.ID}); err != nil {
			t.Fatal(err)
		}
		if err := store.SetCellEnabled(ctx, cells.Source.ID, false); err != nil {
			t.Fatal(err)
		}
		migration, err := store.StartEvacuation(ctx, identity, cells.Failed.ID)
		if err != nil {
			t.Fatal(err)
		}
		targetControlID, err := store.ActivateControl(ctx, identity, ControlActivationInput{
			CellID: cells.Failed.ID, AssignmentEpoch: migration.AssignmentEpoch, Generation: 1,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.MarkMigrationTargetRegistered(ctx, identity, cells.Failed.ID, migration.AssignmentEpoch); err != nil {
			t.Fatal(err)
		}
		return &recoveryFixture{
			store: store, identity: identity, migration: migration,
			sourceControlID: sourceControlID, targetControlID: targetControlID,
			cellIncarnation: cellIncarnation, cells: cells,
			advancePastHeartbeat: func() { now += 45_001 },
			advance:              func(milliseconds int64) { now += milliseconds },
			heartbeat:            heartbeat,
		}
	}

	completeSourceFence := func(t *testing.T, input *recoveryFixture) {
		t.Helper()
		attemptID := input.cellIncarnation
		invocationID := input.cellIncarnation
		requestReason := "relay-recovery-test/" + attemptID
		evidence := CellFenceAttemptEvidence{
			AttemptID: attemptID, Environment: "production", CellID: input.cells.Source.ID,
			CellIncarnation: input.cellIncarnation, MigName: input.cells.Source.ID,
			InstanceGroup:      "https://compute.example/instanceGroups/" + input.cells.Source.ID,
			GenerationIdentity: "https://compute.example/instanceTemplates/" + input.cells.Source.ID,
			FenceCommit:        strings.Repeat("a", 40), PlanSha256: strings.Repeat("b", 64),
			PlanObjectName:       "relay-fence-plans/" + attemptID + ".tfplan",
			PlanObjectGeneration: new("1"),
			VarFileSha256:        strings.Repeat("c", 64), TerraformStateLineage: input.cellIncarnation,
			TerraformStateSerial: 1, TerraformStateObjectGeneration: "1",
			TerraformStateObjectSha256: strings.Repeat("d", 64), RequestReason: requestReason,
		}
		if _, err := input.store.PrepareCellFenceAttempt(ctx, evidence); err != nil {
			t.Fatalf("prepare: %v", err)
		}
		if _, err := input.store.BindCellFencePlanGeneration(ctx, evidence, "1"); err != nil {
			t.Fatalf("bind: %v", err)
		}
		if _, _, err := input.store.StartCellFenceApply(ctx, evidence, invocationID, requestReason+"/"+invocationID); err != nil {
			t.Fatalf("start: %v", err)
		}
		if _, _, err := input.store.RecordCellFenceOperation(ctx, evidence, invocationID, requestReason+"/"+invocationID, "operation-"+input.cells.Source.ID); err != nil {
			t.Fatalf("operation: %v", err)
		}
		if _, _, err := input.store.AttestCellFenceAttempt(ctx, evidence, "operation-"+input.cells.Source.ID); err != nil {
			t.Fatalf("attest: %v", err)
		}
	}

	t.Run("reaps immediately after the retired source has a durable completed fence", func(t *testing.T) {
		input := fixture(t, 20)
		if _, err := input.store.ReleaseActivity(ctx, input.identity, input.sourceControlID); err != nil {
			t.Fatal(err)
		}
		if _, err := input.store.ReleaseActivity(ctx, input.identity, input.targetControlID); err != nil {
			t.Fatal(err)
		}
		input.advancePastHeartbeat()
		completeSourceFence(t, input)
		input.advance(relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs + 1)
		aborted, err := input.store.AbortExpiredEvacuations(ctx)
		if err != nil || aborted != 1 {
			t.Fatalf("abort = %d, %v", aborted, err)
		}
		rows := query(t, `SELECT assignment.cell_id, assignment.assignment_epoch,
           (migration.completed_at IS NOT NULL) AS completed, migration.aborted_at
         FROM relay_assignments assignment
         JOIN relay_assignment_migrations migration
           ON migration.user_id = assignment.user_id
          AND migration.relay_host_id = assignment.relay_host_id
          AND migration.assignment_epoch = assignment.assignment_epoch
         WHERE assignment.user_id = ? AND assignment.relay_host_id = ?`,
			input.identity.UserID, input.identity.RelayHostID)
		if len(rows) != 1 || sqlText(rows[0], "cell_id") != input.cells.Failed.ID ||
			sqlInt(rows[0], "assignment_epoch") != 2 || rows[0]["completed"] != true ||
			rows[0]["aborted_at"] != nil {
			t.Fatalf("rows = %+v", rows)
		}
	})

	t.Run("restores the 24-hour guard when the fenced source heartbeats again", func(t *testing.T) {
		input := fixture(t, 20)
		if _, err := input.store.ReleaseActivity(ctx, input.identity, input.sourceControlID); err != nil {
			t.Fatal(err)
		}
		if _, err := input.store.ReleaseActivity(ctx, input.identity, input.targetControlID); err != nil {
			t.Fatal(err)
		}
		input.advancePastHeartbeat()
		completeSourceFence(t, input)
		input.advance(relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs + 1)
		if err := input.heartbeat(input.cells.Source); err != nil {
			t.Fatal(err)
		}
		aborted, err := input.store.AbortExpiredEvacuations(ctx)
		if err != nil || aborted != 0 {
			t.Fatalf("abort = %d, %v", aborted, err)
		}
		rows := query(t, `SELECT completed_at, aborted_at FROM relay_assignment_migrations
         WHERE user_id = ? AND relay_host_id = ?`, input.identity.UserID, input.identity.RelayHostID)
		if len(rows) != 1 || rows[0]["completed_at"] != nil || rows[0]["aborted_at"] != nil {
			t.Fatalf("rows = %+v", rows)
		}
		input.advance(RegisteredMigrationAbandonMS)
		aborted, err = input.store.AbortExpiredEvacuations(ctx)
		if err != nil || aborted != 1 {
			t.Fatalf("abort = %d, %v", aborted, err)
		}
	})

	t.Run("rolls an abandoned disabled target back to its source", func(t *testing.T) {
		input := fixture(t, 20)
		if _, err := input.store.ReleaseActivity(ctx, input.identity, input.sourceControlID); err != nil {
			t.Fatal(err)
		}
		if _, err := input.store.ReleaseActivity(ctx, input.identity, input.targetControlID); err != nil {
			t.Fatal(err)
		}
		if err := input.store.SetCellEnabled(ctx, input.cells.Failed.ID, false); err != nil {
			t.Fatal(err)
		}
		input.advance(relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs + RegisteredMigrationAbandonMS + 1)
		aborted, err := input.store.AbortExpiredEvacuations(ctx)
		if err != nil || aborted != 1 {
			t.Fatalf("abort = %d, %v", aborted, err)
		}
		rows := query(t, `SELECT assignment.cell_id, assignment.assignment_epoch,
           migration.completed_at, (migration.aborted_at IS NOT NULL) AS aborted
         FROM relay_assignments assignment
         JOIN relay_assignment_migrations migration
           ON migration.user_id = assignment.user_id
          AND migration.relay_host_id = assignment.relay_host_id
         WHERE assignment.user_id = ? AND assignment.relay_host_id = ?
         ORDER BY migration.assignment_epoch`, input.identity.UserID, input.identity.RelayHostID)
		if len(rows) != 1 || sqlText(rows[0], "cell_id") != input.cells.Source.ID ||
			sqlInt(rows[0], "assignment_epoch") != 3 || rows[0]["completed_at"] != nil ||
			rows[0]["aborted"] != true {
			t.Fatalf("rows = %+v", rows)
		}
	})

	t.Run("supersedes a registered migration with exact accounting and idempotency", func(t *testing.T) {
		input := fixture(t, 20)
		if _, err := db.Query(ctx,
			`INSERT INTO relay_control_connection_reservations
       (reservation_id, idempotency_key, user_id, relay_host_id,
        assignment_epoch, cell_id, state, inclusion_watermark,
        claim_activity_id, created_at, timeout_at, claimed_at, released_at,
        updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 'late-arrival-debt', NULL, NULL, 100, 100, NULL, NULL, 100)`,
			[]any{"superseded-" + input.identity.UserID, "superseded-" + input.identity.UserID,
				input.identity.UserID, input.identity.RelayHostID, input.migration.AssignmentEpoch, input.cells.Failed.ID}); err != nil {
			t.Fatal(err)
		}
		if err := input.store.SetCellEnabled(ctx, input.cells.Failed.ID, false); err != nil {
			t.Fatal(err)
		}
		input.advancePastHeartbeat()
		if err := input.heartbeat(input.cells.Source); err != nil {
			t.Fatal(err)
		}
		if err := input.heartbeat(input.cells.Replacement); err != nil {
			t.Fatal(err)
		}
		if _, err := input.store.AttestCellFence(ctx, input.cells.Failed.ID, input.cellIncarnation); err != nil {
			t.Fatal(err)
		}
		supersession := RegisteredEvacuationSupersessionInput{
			AssignmentEpoch: input.migration.AssignmentEpoch, SourceCellID: input.cells.Source.ID,
			CurrentTargetCellID: input.cells.Failed.ID, ReplacementTargetCellID: input.cells.Replacement.ID,
		}
		first, err := input.store.SupersedeRegisteredEvacuation(ctx, input.identity, supersession)
		if err != nil {
			t.Fatal(err)
		}
		retry, err := input.store.SupersedeRegisteredEvacuation(ctx, input.identity, supersession)
		if err != nil {
			t.Fatal(err)
		}
		if retry == nil || first == nil || retry.AssignmentEpoch != first.AssignmentEpoch ||
			first.PreviousEpoch != 2 || first.AssignmentEpoch != 3 {
			t.Fatalf("first=%+v retry=%+v", first, retry)
		}
		reservation := query(t, `SELECT state FROM relay_control_connection_reservations
         WHERE reservation_id = ?`, "superseded-"+input.identity.UserID)
		if len(reservation) != 1 || sqlText(reservation[0], "state") != "released" {
			t.Fatalf("reservation = %+v", reservation)
		}
		reservations := recoveryReservations(t, db, input.cells)
		if reservations["source"] != 1 || reservations["failed"] != 0 || reservations["replacement"] != 2 {
			t.Fatalf("reservations = %+v", reservations)
		}
		migrations := query(t, `SELECT assignment_epoch, completed_at, aborted_at
         FROM relay_assignment_migrations WHERE user_id = ?
         ORDER BY assignment_epoch`, input.identity.UserID)
		if len(migrations) != 2 || sqlInt(migrations[0], "assignment_epoch") != 2 ||
			migrations[0]["completed_at"] != nil || sqlInt(migrations[0], "aborted_at") != 45101 ||
			sqlInt(migrations[1], "assignment_epoch") != 3 || migrations[1]["completed_at"] != nil ||
			migrations[1]["aborted_at"] != nil {
			t.Fatalf("migrations = %+v", migrations)
		}
	})

	t.Run("rolls back every supersession change when replacement capacity is insufficient", func(t *testing.T) {
		input := fixture(t, 1)
		if err := input.store.SetCellEnabled(ctx, input.cells.Failed.ID, false); err != nil {
			t.Fatal(err)
		}
		input.advancePastHeartbeat()
		if err := input.heartbeat(input.cells.Source); err != nil {
			t.Fatal(err)
		}
		if err := input.heartbeat(input.cells.Replacement); err != nil {
			t.Fatal(err)
		}
		if _, err := input.store.AttestCellFence(ctx, input.cells.Failed.ID, input.cellIncarnation); err != nil {
			t.Fatal(err)
		}
		_, err := input.store.SupersedeRegisteredEvacuation(ctx, input.identity, RegisteredEvacuationSupersessionInput{
			AssignmentEpoch: input.migration.AssignmentEpoch, SourceCellID: input.cells.Source.ID,
			CurrentTargetCellID: input.cells.Failed.ID, ReplacementTargetCellID: input.cells.Replacement.ID,
		})
		if err == nil || err.Error() != "relay_capacity_exhausted" {
			t.Fatalf("err = %v", err)
		}
		reservations := recoveryReservations(t, db, input.cells)
		if reservations["source"] != 1 || reservations["failed"] != 2 || reservations["replacement"] != 0 {
			t.Fatalf("reservations = %+v", reservations)
		}
		assignments := query(t, `SELECT cell_id, assignment_epoch FROM relay_assignments WHERE user_id = ?`,
			input.identity.UserID)
		if len(assignments) != 1 || sqlText(assignments[0], "cell_id") != input.cells.Failed.ID ||
			sqlInt(assignments[0], "assignment_epoch") != 2 {
			t.Fatalf("assignments = %+v", assignments)
		}
		migrations := query(t, `SELECT assignment_epoch, aborted_at FROM relay_assignment_migrations
         WHERE user_id = ?`, input.identity.UserID)
		if len(migrations) != 1 || sqlInt(migrations[0], "assignment_epoch") != 2 ||
			migrations[0]["aborted_at"] != nil {
			t.Fatalf("migrations = %+v", migrations)
		}
	})
}

func recoveryReservations(t *testing.T, db database.RelayDatabase, cells struct {
	Source      recoveryCell
	Failed      recoveryCell
	Replacement recoveryCell
}) map[string]int64 {
	t.Helper()
	rows, err := db.Query(context.Background(),
		`SELECT cell_id, reserved_requests FROM relay_cells
       WHERE cell_id IN (?, ?, ?) ORDER BY cell_id`,
		[]any{cells.Source.ID, cells.Failed.ID, cells.Replacement.ID})
	if err != nil {
		t.Fatal(err)
	}
	result := make(map[string]int64)
	for _, row := range rows {
		cellID := sqlText(row, "cell_id")
		name := "replacement"
		switch {
		case strings.HasSuffix(cellID, "-source"):
			name = "source"
		case strings.HasSuffix(cellID, "-failed"):
			name = "failed"
		}
		result[name] = sqlInt(row, "reserved_requests")
	}
	return result
}
