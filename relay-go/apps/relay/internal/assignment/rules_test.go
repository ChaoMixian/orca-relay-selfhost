package assignment

import (
	"context"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func TestHostCohortBucketIsStableAndBounded(t *testing.T) {
	identity := AssignmentIdentity{UserID: "user", RelayHostID: "host"}
	first := HostCohortBucket(identity)
	for index := 0; index < 5; index++ {
		if value := HostCohortBucket(identity); value != first {
			t.Fatalf("bucket changed: %d != %d", value, first)
		}
		if first < 0 || first >= 100 {
			t.Fatalf("bucket out of range: %d", first)
		}
	}
}

func TestAssignmentIdentityQueueSerializesPerHost(t *testing.T) {
	queue := NewAssignmentIdentityQueue()
	ctx := context.Background()
	identity := AssignmentIdentity{UserID: "user", RelayHostID: "host"}
	var mutex sync.Mutex
	active, maximum := 0, 0
	var wait sync.WaitGroup
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			_ = queue.Run(ctx, identity, func() error {
				mutex.Lock()
				active++
				if active > maximum {
					maximum = active
				}
				mutex.Unlock()
				time.Sleep(2 * time.Millisecond)
				mutex.Lock()
				active--
				mutex.Unlock()
				return nil
			})
		}()
	}
	wait.Wait()
	if maximum != 1 {
		t.Fatalf("maximum concurrent = %d", maximum)
	}
}

func TestPlacementLoadBandSpreadsIntakeAndFallsBack(t *testing.T) {
	band := NewPlacementLoadBand(func() float64 { return 0 }, func(string) {})
	candidates := []LoadBandCandidate{{CellID: "a", LoadRatio: 0.1}, {CellID: "b", LoadRatio: 0.11}}
	first, ok := band.Pick(candidates, 1_000)
	if !ok || first.CellID != "a" {
		t.Fatalf("first = %+v", first)
	}
	second, ok := band.Pick(candidates, 1_000)
	if !ok || second.CellID != "a" {
		t.Fatalf("second = %+v", second)
	}
	picked, ok := band.Pick(candidates, 1_000)
	if !ok || picked.CellID != "b" {
		t.Fatalf("third = %+v", picked)
	}
}

func TestReservePlacerPicksLowestRatioAndPaces(t *testing.T) {
	now := int64(14_000)
	placer := NewReservePlacer(func() int64 { return now }, func() float64 { return 0 }, 5)
	polled := now - 1_000
	ceiling := int64(10)
	cells := []PlacementCell{
		{CellID: "a", Region: relaycontract.RelayRegionUSCentral1, Reserve: true, General: true, PolledAt: &polled, Seats: 4, Ceiling: &ceiling, IntakePerSec: 20},
		{CellID: "b", Region: relaycontract.RelayRegionUSCentral1, Reserve: true, General: true, PolledAt: &polled, Seats: 1, Ceiling: &ceiling, IntakePerSec: 20},
	}
	for _, cell := range cells {
		_ = placer.HasBudget(cell, 14_000)
	}
	now = 15_000
	picked := placer.Pick(cells, relaycontract.RelayRegionUSCentral1, map[string]bool{})
	if picked == nil || picked.CellID != "b" {
		t.Fatalf("picked = %+v", picked)
	}
	result, err := placer.Place(cells, relaycontract.RelayRegionUSCentral1, 1, func(string, int64) (ReserveAttempt, error) {
		return ReserveAttempt{Outcome: "intake"}, nil
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.Kind != "pace" || result.RetryAfterSeconds < ReservePaceMinSeconds || result.RetryAfterSeconds > ReservePaceMaxSeconds {
		t.Fatalf("result = %+v", result)
	}
}

func TestClassifyAssignmentLease(t *testing.T) {
	key := []byte("test-signing-key")
	now := time.Now()
	sign := func(claims jwt.MapClaims) string {
		token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
		token.Header["kid"] = AssignmentLeaseKeyID(key)
		signed, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	valid := sign(jwt.MapClaims{
		"purpose": "cell-assignment", "sub": "user", "cellId": "cell",
		"assignmentEpoch": 3, "relayHostId": "host", "aud": AssignmentLeaseAudience,
		"exp": now.Add(time.Hour).Unix(),
	})
	check := func(lease *string, epoch int64) AssignmentLeaseClass {
		return ClassifyAssignmentLease(AssignmentLeaseInput{
			Lease: lease, Key: key, CellID: "cell", UserID: "user", RelayHostID: "host", HelloEpoch: epoch,
		})
	}
	if got := check(&valid, 3); got != AssignmentLeaseValid {
		t.Fatalf("valid = %s", got)
	}
	if got := check(&valid, 2); got != AssignmentLeaseEpochAhead {
		t.Fatalf("ahead = %s", got)
	}
	if got := check(&valid, 4); got != AssignmentLeaseEpochBehind {
		t.Fatalf("behind = %s", got)
	}
	if got := check(nil, 3); got != AssignmentLeaseAbsent {
		t.Fatalf("absent = %s", got)
	}
	otherCell := sign(jwt.MapClaims{
		"purpose": "cell-assignment", "sub": "user", "cellId": "other",
		"assignmentEpoch": 3, "relayHostId": "host", "aud": AssignmentLeaseAudience,
		"exp": now.Add(time.Hour).Unix(),
	})
	if got := check(&otherCell, 3); got != AssignmentLeaseWrongCell {
		t.Fatalf("wrong-cell = %s", got)
	}
	expired := sign(jwt.MapClaims{
		"purpose": "cell-assignment", "sub": "user", "cellId": "cell",
		"assignmentEpoch": 3, "relayHostId": "host", "aud": AssignmentLeaseAudience,
		"exp": now.Add(-time.Hour).Unix(),
	})
	if got := check(&expired, 3); got != AssignmentLeaseExpired {
		t.Fatalf("expired = %s", got)
	}
}

func TestPublicAssignmentAdmissionRejectsInFlightHost(t *testing.T) {
	admission := NewRelayPublicAssignmentAdmission(RelayPublicAssignmentAdmissionOptions{
		MaxConcurrent: 1, MinIntervalMs: 0,
	})
	ctx := context.Background()
	lease, rejection := admission.Acquire(ctx, "host", nil)
	if lease == nil || rejection != "" {
		t.Fatalf("first lease=%v rejection=%s", lease, rejection)
	}
	second, rejection := admission.Acquire(ctx, "host", nil)
	if second != nil || rejection != AdmissionHostInFlight {
		t.Fatalf("second lease=%v rejection=%s", second, rejection)
	}
	lease.Release()
	third, rejection := admission.Acquire(ctx, "host", nil)
	if third == nil || rejection != "" {
		t.Fatalf("third lease=%v rejection=%s", third, rejection)
	}
	third.Release()
}

func TestRejectionLogWindowSuppressesUntilClose(t *testing.T) {
	type sample struct{ host string }
	type closedEvent struct {
		key        string
		suppressed int64
		sample     sample
	}
	closed := make(chan closedEvent, 1)
	window := NewAssignmentRejectionLogWindow[struct{ host string }](AssignmentRejectionLogWindowOptions[struct{ host string }]{
		WindowMs: 10,
		OnWindowClosed: func(key string, suppressed int64, value struct{ host string }) {
			closed <- closedEvent{key, suppressed, sample(value)}
		},
	})
	if !window.Admit("key", struct{ host string }{"first"}) {
		t.Fatal("first admission should log")
	}
	if window.Admit("key", struct{ host string }{"second"}) {
		t.Fatal("second admission should suppress")
	}
	select {
	case event := <-closed:
		if event.suppressed != 1 || event.sample.host != "second" {
			t.Fatalf("closed = %+v", event)
		}
	case <-time.After(time.Second):
		t.Fatal("window did not close")
	}
}

func TestRegionalRehomeSafetyFailureAndSustain(t *testing.T) {
	now := int64(1_000_000)
	if reason := RegionalRehomeSafetyFailure(RegionalRehomeSafetySnapshot{}, now, 1); reason == nil || *reason != "monitoring_stale" {
		t.Fatalf("stale = %v", reason)
	}
	safety := RegionalRehomeSafetySnapshot{ObservedAt: now - 1_000, SQLFailures: RegionalRehomeSQLFailuresLimit + 1}
	if reason := RegionalRehomeSafetyFailure(safety, now, 1); reason == nil || *reason != "sql_failures" {
		t.Fatalf("sql = %v", reason)
	}
	breach := NextRegionalRehomeSQLFailuresBreach(nil, RegionalRehomeSQLFailuresLimit+1, now)
	if breach == nil {
		t.Fatal("breach should start")
	}
	step := now
	for step < now+RegionalRehomeSQLFailuresSustainMS {
		step += RegionalRehomeSQLFailuresObservationGapMS - 1_000
		breach = NextRegionalRehomeSQLFailuresBreach(breach, RegionalRehomeSQLFailuresLimit+1, step)
	}
	continued := NextRegionalRehomeSQLFailuresBreach(breach, RegionalRehomeSQLFailuresLimit+1, now+RegionalRehomeSQLFailuresSustainMS)
	if continued == nil || continued.Since != 1_000_000 {
		t.Fatal("breach should persist")
	}
	if !RegionalRehomeSQLFailuresSustained(&RegionalRehomeSQLFailuresBreach{Since: now, LastSeenAt: now + RegionalRehomeSQLFailuresSustainMS}) {
		t.Fatal("breach should be sustained")
	}
	if NextRegionalRehomeSQLFailuresBreach(breach, 0, now+1) != nil {
		t.Fatal("breach should clear below limit")
	}
}

func TestIdleRehomeCandidateIsDeterministicUUID(t *testing.T) {
	row := database.SqlRow{"user_id": "user", "relay_host_id": "host", "assignment_epoch": int64(2), "generation": int64(1)}
	source := IdleRehomeSourceCell{CellID: "cell-a", CellIncarnation: "inc", CellURL: "https://a"}
	first := idleRehomeCandidate(row, source, "cell-b")
	second := idleRehomeCandidate(row, source, "cell-b")
	if first.AttemptID != second.AttemptID {
		t.Fatalf("attempt ids differ: %s %s", first.AttemptID, second.AttemptID)
	}
	if len(first.AttemptID) != 36 || first.AttemptID[14] != '5' {
		t.Fatalf("attempt id = %s", first.AttemptID)
	}
	if first.AttemptID[19] != '8' && first.AttemptID[19] != '9' &&
		first.AttemptID[19] != 'a' && first.AttemptID[19] != 'b' {
		t.Fatalf("variant = %s", first.AttemptID)
	}
	encoded, _ := json.Marshal(first.IdleRegionalRehomeRequest)
	if len(encoded) == 0 {
		t.Fatal("empty request")
	}
}

func TestReserveRehomeRules(t *testing.T) {
	now := int64(1_000_000)
	policy := NewReserveRehome(100, func(int64) bool { return true })
	input := ReserveRehomeAdmitInput{
		Identity:     AssignmentIdentity{UserID: "user", RelayHostID: "host"},
		SourceCellID: "source", SourceControls: 60,
		Target: RehomeTargetRoom{Free: 20, Ceiling: 100, Bookable: true}, Now: now,
	}
	if skip := policy.Admit(input); skip == nil || *skip != RehomeSkipSourceBudget {
		t.Fatalf("initial budget skip = %v", skip)
	}
	input.Now = now + 3_000_000
	if skip := policy.Admit(input); skip != nil {
		t.Fatalf("admit = %v", *skip)
	}
	policy = NewReserveRehome(0, func(int64) bool { return true })
	if skip := policy.Admit(ReserveRehomeAdmitInput{Now: now}); skip == nil || *skip != RehomeSkipCohort {
		t.Fatalf("cohort skip = %v", skip)
	}
	policy = NewReserveRehome(100, func(int64) bool { return false })
	if skip := policy.Admit(ReserveRehomeAdmitInput{Now: now}); skip == nil || *skip != RehomeSkipSwitch {
		t.Fatalf("switch skip = %v", skip)
	}
}

func TestStoreAssignActivateReleaseSmoke(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	now := int64(1_000)
	store := NewRelayAssignmentStore(db, func() int64 { return now }, RelayAssignmentStoreOptions{
		RequireLiveCells: new(true), HeartbeatTTLMs: new(int64(45_000)),
	})
	cells := []RelayCellConfig{
		{ID: "cell-a", URL: "https://cell-a.example", CapacityRequests: 10},
		{ID: "cell-b", URL: "https://cell-b.example", CapacityRequests: 10},
	}
	if err := store.ReconcileCells(ctx, cells, false); err != nil {
		t.Fatal(err)
	}
	for _, cell := range cells {
		if err := store.RecordCellHeartbeat(ctx, CellHeartbeat{
			CellID: cell.ID, CellURL: cell.URL, CellIncarnation: "11111111-1111-4111-8111-111111111111",
			StartedAt: 1, Ready: true, ObservedRequests: 0,
		}); err != nil {
			t.Fatal(err)
		}
	}
	identity := AssignmentIdentity{UserID: "user", RelayHostID: "host0000000000000"}
	assigned, err := store.Assign(ctx, identity, nil, nil, CellInventoryLockRequest, AssignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !assigned.Placed || assigned.CellID != "cell-a" || assigned.AssignmentEpoch != 1 {
		t.Fatalf("assigned = %+v", assigned)
	}
	resolved, err := store.Resolve(ctx, identity, false)
	if err != nil || resolved == nil || resolved.CellID != "cell-a" {
		t.Fatalf("resolved = %+v, %v", resolved, err)
	}
	activityID, err := store.ActivateControl(ctx, identity, ControlActivationInput{
		CellID: "cell-a", AssignmentEpoch: 1, Generation: 1,
	})
	if err != nil || activityID != "control:cell-a:1" {
		t.Fatalf("activity = %s, %v", activityID, err)
	}
	released, err := store.ReleaseActivity(ctx, identity, activityID)
	if err != nil || !released {
		t.Fatalf("released = %v, %v", released, err)
	}
	migration, err := store.StartEvacuation(ctx, identity, "cell-b")
	if err != nil || migration == nil || migration.AssignmentEpoch != 2 {
		t.Fatalf("migration = %+v, %v", migration, err)
	}
	if _, err := store.MarkMigrationTargetRegistered(ctx, identity, "cell-b", migration.AssignmentEpoch); err != nil {
		t.Fatal(err)
	}
}

func TestStoreSweepsAndInventoryOnEmptyDatabase(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	now := int64(1_000)
	store := NewRelayAssignmentStore(db, func() int64 { return now }, RelayAssignmentStoreOptions{})
	operations := []struct {
		name string
		run  func() (int64, error)
	}{
		{"refresh", func() (int64, error) { return store.RefreshRegionalRehomeLeases(ctx, 100) }},
		{"complete-evacuations", func() (int64, error) { return store.CompleteReadyEvacuations(ctx, 100) }},
		{"complete-rehomes", func() (int64, error) { return store.CompleteReadyRegionalRehomes(ctx, 10) }},
		{"abort-evacuations", func() (int64, error) { return store.AbortExpiredEvacuations(ctx) }},
		{"abort-unarrived", func() (int64, error) { return store.AbortUnarrivedRegionalRehomes(ctx, 100) }},
		{"abort-expired", func() (int64, error) { return store.AbortExpiredRegionalRehomes(ctx, 100) }},
		{"reap", func() (int64, error) { return store.ReapRegionalRehomeAttempts(ctx) }},
		{"release-leases", func() (int64, error) { return store.ReleaseExpiredActivityLeases(ctx) }},
		{"prune", func() (int64, error) { return store.PruneReleasedControlReservations(ctx) }},
		{"release-activity", func() (int64, error) { return store.ReleaseExpiredActivity(ctx) }},
		{"release-preferences", func() (int64, error) { return store.ReleaseExpiredRegionPreferences(ctx) }},
		{"evacuate", func() (int64, error) { return store.EvacuateDeadCells(ctx, 100) }},
	}
	for _, operation := range operations {
		if _, err := operation.run(); err != nil {
			t.Fatalf("%s: %v", operation.name, err)
		}
	}
	if _, err := store.InspectRegionalRehomeControl(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegionalRehomeFleetSafety(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PreviewRegionalRehomeEligibility(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PreviewRegionCorrection(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegionCorrectionOutcomes(ctx); err != nil {
		t.Fatal(err)
	}
	snapshot, err := ReadAssignmentInventorySnapshot(ctx, db, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(FormatAssignmentInventorySnapshot(snapshot)) < 2 {
		t.Fatal("inventory snapshot too short")
	}
	if _, err := ReadRegisteredMigrationInventory(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SeatFeedCells(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegionCatalog(ctx); err != nil {
		t.Fatal(err)
	}
	RunAssignmentCleanup(ctx, store, func(string) {})
}

func TestPostgresEmptyStoreSweeps(t *testing.T) {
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
	now := int64(1_000_000)
	store := NewRelayAssignmentStore(db, func() int64 { return now }, RelayAssignmentStoreOptions{})
	if _, err := store.InspectRegionalRehomeControl(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ApplyRegionalRehomeControl(ctx, ApplyRegionalRehomeControlInput{
		ExpectedGeneration: 0, Enabled: false, NotBefore: 0, RatePerMinute: 10,
		PreferenceMaxAgeMs: 24 * 60 * 60_000, HostCooldownMs: database.RegionalRehomeDefaultHostCooldownMS,
		DrainGraceMs: 60 * 60_000,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegionalRehomeFleetSafety(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PreviewRegionalRehomeEligibility(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RefreshRegionalRehomeLeases(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CompleteReadyRegionalRehomes(ctx, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReapRegionalRehomeAttempts(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReleaseExpiredActivityLeases(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReleaseExpiredActivity(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ReleaseExpiredRegionPreferences(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PreviewRegionCorrection(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegionCorrectionOutcomes(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadAssignmentInventorySnapshot(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegisteredMigrationInventory(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SeatFeedCells(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.RegionCatalog(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestStoreCellConnectionHeartbeatRegionCorrectionAndAdmission(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	now := int64(1_000)
	store := NewRelayAssignmentStore(db, func() int64 { return now }, RelayAssignmentStoreOptions{
		RequireLiveCells: new(true), HeartbeatTTLMs: new(int64(45_000)),
	})
	cells := []RelayCellConfig{
		{ID: "cell-a", URL: "https://cell-a.example", CapacityRequests: 10,
			ConnectionHardCap: new(int64(600)), ConnectionUnobservedBound: new(int64(50))},
		{ID: "cell-b", URL: "https://cell-b.example", CapacityRequests: 10,
			ConnectionHardCap: new(int64(600)), ConnectionUnobservedBound: new(int64(50))},
	}
	if err := store.ReconcileCells(ctx, cells, false); err != nil {
		t.Fatal(err)
	}
	zero := int64(0)
	watermark := int64(1)
	for _, cell := range cells {
		if err := store.RecordCellHeartbeat(ctx, CellHeartbeat{
			CellID: cell.ID, CellURL: cell.URL, CellIncarnation: "11111111-1111-4111-8111-111111111111",
			StartedAt: 1, Ready: true, ObservedRequests: 0,
			TotalConnections: &zero, InFlightConnections: &zero, ReservedConnectionUnits: &zero,
			EnforcedConnectionUnits: &zero, ConnectionInclusionWatermark: &watermark,
			ConnectionHardCap: new(int64(600)), ConnectionUnobservedBound: new(int64(50)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RecordCellRegionalRehomeStatus(ctx, CellRegionalRehomeStatus{
		CellID: "cell-a", CellIncarnation: "11111111-1111-4111-8111-111111111111",
		RegionalRehomeProtocol: 3,
		Safety:                 RegionalRehomeSafetySnapshot{ObservedAt: now, SQLFailures: 0, Reconnects: 0},
	}); err != nil {
		t.Fatal(err)
	}
	identity := AssignmentIdentity{UserID: "user", RelayHostID: "host0000000000000"}
	assigned, err := store.Assign(ctx, identity, nil, nil, CellInventoryLockRequest, AssignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	status, err := store.CellDeploymentStatus(ctx, assigned.CellID)
	if err != nil {
		t.Fatal(err)
	}
	if status.ConnectionCapacity == nil || !status.ConnectionCapacity.HeartbeatFresh {
		t.Fatalf("status = %+v", status)
	}
	reserveAware, err := store.ReserveAwareCellDeploymentStatus(ctx, assigned.CellID)
	if err != nil || reserveAware.AdmitMode != "db" {
		t.Fatalf("reserve aware = %+v, %v", reserveAware, err)
	}
	window, err := store.ExchangeRegionCorrection(ctx, identity, relaycontract.RegionCorrectionRequest{
		V: 1, Action: relaycontract.RegionCorrectionActionIssueWindow,
	}, 1)
	if err != nil || window.Window == nil {
		t.Fatalf("window = %+v, %v", window, err)
	}
	report, err := store.ExchangeRegionCorrection(ctx, identity, relaycontract.RegionCorrectionRequest{
		V: 1, Action: relaycontract.RegionCorrectionActionReport, Generation: window.Window.Generation,
		AssignmentEpoch: 1, PolicyVersion: 1, Outcome: relaycontract.RegionCorrectionOutcomeConclusive,
		Measurements: &relaycontract.RegionMeasurements{USCentral1: 100, AsiaEast2: 10},
	}, 1)
	if err != nil || report.ReportStatus == nil || *report.ReportStatus != relaycontract.RegionReportStatusAccepted {
		t.Fatalf("report = %+v, %v", report, err)
	}
	if _, err := store.PreviewRegionCorrection(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := store.InspectRegionalRehomeControl(ctx); err != nil {
		t.Fatal(err)
	}
	currentMembership := CellAdmissionMembership{ExistingOnly: []string{}, MigrationOnly: []string{}, General: []string{"cell-a", "cell-b"}}
	fingerprint := membershipSHA256(encodeMembership(currentMembership))
	changed, selector, err := store.ApplyCellAdmissionSelector(ctx, CellAdmissionApplyInput{
		AttemptID: "attempt-00000001", ExpectedGeneration: 0,
		ExpectedMembershipSHA256: &fingerprint, Membership: currentMembership,
	})
	if err != nil || !changed || selector.Generation != 1 {
		t.Fatalf("selector = %+v, changed=%v, %v", selector, changed, err)
	}
	added, selector, err := store.AddMigrationCells(ctx, AddMigrationCellsInput{
		AttemptID: "attempt-00000002", ExpectedGeneration: 1,
		Cells: []MigrationCellRegistration{{
			ID: "cell-c", URL: "https://cell-c.example", CapacityRequests: 10,
			ConnectionHardCap: 600, ConnectionUnobservedBound: 50,
		}},
	})
	if err != nil || !added || selector.Generation != 2 {
		t.Fatalf("add cells = %+v, added=%v, %v", selector, added, err)
	}
	if inspection, err := store.InspectCellAdmissionSelector(ctx, new("attempt-00000002")); err != nil ||
		inspection.Intent == nil || inspection.Intent.State != "committed" {
		t.Fatalf("inspection = %+v, %v", inspection, err)
	}
	if err := store.SetCellAdmitMode(ctx, "cell-b", "reserve"); err != nil {
		t.Fatal(err)
	}
	if mode, _, err := store.CellAdmitMode(ctx, "cell-b"); err != nil || mode != "reserve" {
		t.Fatalf("mode = %s, %v", mode, err)
	}
	// Draining a switched-on cell is refused until it is flipped back (assignment-store.ts).
	if _, _, err := store.PrepareCellDrainAttempt(ctx, CellDrainPrepareInput{
		AttemptID: "drain-reserve", CellID: "cell-b", CellIncarnation: "11111111-1111-4111-8111-111111111111",
		TraceValue: "trace", PlannedGraceMs: 60_000,
	}); err == nil || err.Error() != "cell_in_reserve_mode" {
		t.Fatalf("reserve drain error = %v", err)
	}
	if err := store.SetCellAdmitMode(ctx, "cell-b", "db"); err != nil {
		t.Fatal(err)
	}
	// Draining also requires the cell to be disabled for admission; move it to
	// existing-only through the selector rather than mutating enabled directly.
	nextMembership := CellAdmissionMembership{
		ExistingOnly: []string{"cell-b"}, MigrationOnly: []string{"cell-c"}, General: []string{"cell-a"},
	}
	if _, _, err := store.ApplyCellAdmissionSelector(ctx, CellAdmissionApplyInput{
		AttemptID: "attempt-00000003", ExpectedGeneration: 2,
		Membership: nextMembership,
	}); err != nil {
		t.Fatal(err)
	}
	now += 60_000
	drain, shouldSend, err := store.PrepareCellDrainAttempt(ctx, CellDrainPrepareInput{
		AttemptID: "drain-1", CellID: "cell-b", CellIncarnation: "11111111-1111-4111-8111-111111111111",
		TraceValue: "trace", PlannedGraceMs: 60_000,
	})
	if err != nil || drain.State != CellDrainPrepared || shouldSend {
		t.Fatalf("drain = %+v, send=%v, %v", drain, shouldSend, err)
	}
	sent, shouldSend, err := store.BeginCellDrainSend(ctx, CellDrainSendInput{
		AttemptID: "drain-1", CellID: "cell-b", CellIncarnation: "11111111-1111-4111-8111-111111111111",
	})
	if err != nil || !shouldSend || sent.State != CellDrainSendMayHaveStarted {
		t.Fatalf("send = %+v, send=%v, %v", sent, shouldSend, err)
	}
	receipt, err := store.RecordCellDrainApplicationReceipt(ctx, CellDrainReceiptInput{
		AttemptID: "drain-1", CellID: "cell-b", CellIncarnation: "11111111-1111-4111-8111-111111111111",
		TraceValue: "trace", BackendStatus: 200,
	})
	if err != nil || receipt.State != CellDrainApplicationReceipt {
		t.Fatalf("receipt = %+v, %v", receipt, err)
	}
	now += 120_000
	recovery, err := store.PrepareCellDrainRecovery(ctx, CellDrainRecoveryInput{
		CellID: "cell-b", CellIncarnation: "11111111-1111-4111-8111-111111111111",
	})
	if err != nil || !recovery.ShouldSend {
		t.Fatalf("recovery = %+v, %v", recovery, err)
	}
}
