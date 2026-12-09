package edge

import (
	"context"
	"strconv"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func TestEdgeCohortBucketMatchesTypeScriptHash(t *testing.T) {
	vectors := []struct {
		host     string
		bucket   int64
		permille int64
	}{
		{"host-a", 69, 693},
		{"abcdefghijklmnop", 43, 431},
		{"00000000-0000-4000-8000-000000000000", 9, 97},
		{"zzz", 17, 170},
	}
	for _, vector := range vectors {
		if got := EdgeCohortBucket(vector.host); got != vector.bucket {
			t.Fatalf("bucket(%q) = %d, want %d", vector.host, got, vector.bucket)
		}
		if got := edgeCohortBucketPermille(vector.host); got != vector.permille {
			t.Fatalf("permille(%q) = %d, want %d", vector.host, got, vector.permille)
		}
	}
	// The percent bucket times ten plus a digit: a host under P percent is
	// under P * 10 permille exactly.
	for _, host := range []string{"host-a", "zzz", "a", "relay-host-123"} {
		if edgeCohortBucketPermille(host)/10 != EdgeCohortBucket(host) {
			t.Fatalf("permille/10 differs from bucket for %q", host)
		}
	}
}

func TestInEdgeCohortOrdering(t *testing.T) {
	control := func(flags EdgeControlFlags) func() EdgeControlFlags {
		return func() EdgeControlFlags { return flags }
	}
	base := EdgeRelayConfig{
		CellURL:        "https://edge.example",
		RolloutPercent: 50,
		AllowHosts:     map[string]struct{}{"host-a": {}},
		AllowUsers:     map[string]struct{}{"user-1": {}},
		DenyHosts:      map[string]struct{}{"zzz": {}},
		Regions:        map[relaycontract.RelayRegion]struct{}{relaycontract.RelayRegionUSCentral1: {}},
	}
	user := "someone"
	hostA := "host-a"
	zzz := "zzz"
	// zzz is under the rollout (170 < 500) but deny wins.
	if InEdgeCohort(&base, zzz, EdgeRequestedRegion(nil), &user) {
		t.Fatal("deny list did not win")
	}
	// host-a is above the rollout (693) but host allow wins over both.
	if !InEdgeCohort(&base, hostA, EdgeRequestedRegion(nil), &user) {
		t.Fatal("host allow did not win")
	}
	// A host outside the rollout and off the lists follows its bucket.
	inside := "abcdefghijklmnop" // permille 431
	if !InEdgeCohort(&base, inside, EdgeRequestedRegion(nil), &user) {
		t.Fatal("host under the rollout was excluded")
	}
	outside := ""
	for candidate := 0; candidate < 10_000; candidate++ {
		id := "outside-" + strconv.Itoa(candidate)
		if edgeCohortBucketPermille(id) >= 500 {
			outside = id
			break
		}
	}
	if outside == "" || InEdgeCohort(&base, outside, EdgeRequestedRegion(nil), &user) {
		t.Fatal("host above the rollout was included")
	}
	// Region scope: asia-east2 is outside config.Regions, so a host under the
	// rollout is excluded there unless the account is allowed.
	asia := relaycontract.RelayRegionAsiaEast2
	if InEdgeCohort(&base, inside, EdgeRequestedRegion(&asia), nil) {
		t.Fatal("region outside the scope was admitted")
	}
	if !InEdgeCohort(&base, inside, EdgeAnyRegion, nil) {
		t.Fatal("region 'any' did not skip the region scope")
	}
	allowUser := "user-1"
	if InEdgeCohort(&base, inside, EdgeRequestedRegion(&asia), &allowUser) {
		t.Fatal("account allow bypassed the region scope")
	}
	// Within the region, an allowed account joins regardless of its bucket.
	if !InEdgeCohort(&base, outside, EdgeRequestedRegion(nil), &allowUser) {
		t.Fatal("account allow did not include an above-rollout host")
	}
	// mode off or down empties the cohort, even for allowed hosts.
	for _, mode := range []EdgeControlMode{EdgeControlModeOff, EdgeControlModeDown} {
		config := base
		config.Control = control(EdgeControlFlags{Mode: mode})
		if InEdgeCohort(&config, hostA, EdgeAnyRegion, nil) {
			t.Fatalf("mode %s admitted a host", mode)
		}
	}
}

func TestMayBeOnEdgeCeiling(t *testing.T) {
	ceiling := int64(500)
	config := EdgeRelayConfig{
		RolloutPercent: 20,
		AllowHosts:     map[string]struct{}{"allowed": {}},
		DenyHosts:      map[string]struct{}{"denied": {}},
		Regions:        map[relaycontract.RelayRegion]struct{}{},
		Control: func() EdgeControlFlags {
			return EdgeControlFlags{Mode: EdgeControlModeOn, LeaveCeilingPermille: &ceiling}
		},
	}
	if !MayBeOnEdge(&config, "allowed", nil) || !MayBeOnEdge(&config, "denied", nil) {
		t.Fatal("allow/deny hosts must be considered")
	}
	if !MayBeOnEdge(&config, "zzz", nil) {
		t.Fatal("host under the ceiling must be considered")
	}
	if MayBeOnEdge(&config, "host-a", nil) {
		t.Fatal("host above the ceiling and rollout must be skipped")
	}
	// Unset ceiling: every host may.
	unset := config
	unset.Control = func() EdgeControlFlags { return EdgeControlFlags{Mode: EdgeControlModeOn} }
	if !MayBeOnEdge(&unset, "host-a", nil) {
		t.Fatal("unset ceiling must admit every host")
	}
	// The env percent also raises the ceiling.
	envOnly := EdgeRelayConfig{RolloutPercent: 70, Control: unset.Control}
	if !MayBeOnEdge(&envOnly, "host-a", nil) {
		t.Fatal("env rollout must raise the ceiling")
	}
}

func TestMapEpochFloor(t *testing.T) {
	if got := MapEpochFloor(nil, Identity{UserID: "u", RelayHostID: "h"}, 1); got != 0 {
		t.Fatalf("nil source floor = %d", got)
	}
	booking := assignment.BookedJoin{Epoch: 4}
	source := fakeEpochSource{
		seats:   []assignment.ShadowSeat{{Epoch: 2}, {Epoch: 7}},
		recent:  []assignment.RecentlyLeftSeat{{Epoch: 5}},
		booking: &booking,
	}
	if got := MapEpochFloor(source, Identity{UserID: "u", RelayHostID: "h"}, 1); got != 7 {
		t.Fatalf("floor = %d, want 7", got)
	}
}

type fakeEpochSource struct {
	seats   []assignment.ShadowSeat
	recent  []assignment.RecentlyLeftSeat
	booking *assignment.BookedJoin
}

func (f fakeEpochSource) SeatsOf(string, string) []assignment.ShadowSeat { return f.seats }
func (f fakeEpochSource) RecentlyLeftOf(string, string, int64) []assignment.RecentlyLeftSeat {
	return f.recent
}
func (f fakeEpochSource) BookingOf(string, string) *assignment.BookedJoin { return f.booking }

func TestParseEdgeControl(t *testing.T) {
	parsed, ok := ParseEdgeControl(map[string]any{
		"v": float64(1),
		"flags": map[string]any{
			"mode":                 "off",
			"rolloutPermille":      float64(250),
			"leaveCeilingPermille": float64(300),
			"futureKey":            true,
		},
	})
	if !ok {
		t.Fatal("valid object voided")
	}
	if parsed.Flags.Mode != EdgeControlModeOff || parsed.Flags.RolloutPermille == nil || *parsed.Flags.RolloutPermille != 250 {
		t.Fatalf("flags = %+v", parsed.Flags)
	}
	if len(parsed.IgnoredKeys) != 1 || parsed.IgnoredKeys[0] != "futureKey" {
		t.Fatalf("ignoredKeys = %v", parsed.IgnoredKeys)
	}
	// A known key with a bad value voids the object.
	invalid := []any{
		map[string]any{"v": float64(2), "flags": map[string]any{}},
		map[string]any{"v": float64(1), "flags": map[string]any{"mode": "sideways"}},
		map[string]any{"v": float64(1), "flags": map[string]any{"rolloutPermille": float64(1001)}},
		map[string]any{"v": float64(1), "flags": map[string]any{"rolloutPermille": 1.5}},
		map[string]any{"v": float64(1), "flags": map[string]any{"rolloutPermille": float64(300), "leaveCeilingPermille": float64(200)}},
		map[string]any{"v": float64(1), "flags": "nope"},
		map[string]any{"v": float64(1)},
		nil,
	}
	for _, body := range invalid {
		if _, ok := ParseEdgeControl(body); ok {
			t.Fatalf("accepted invalid object %v", body)
		}
	}
	// Missing mode defaults to on.
	parsed, ok = ParseEdgeControl(map[string]any{"v": float64(1), "flags": map[string]any{}})
	if !ok || parsed.Flags.Mode != EdgeControlModeOn {
		t.Fatalf("default mode = %+v ok=%v", parsed.Flags, ok)
	}
	if got := EdgeRolloutPermille(37, EdgeControlFlags{Mode: EdgeControlModeOn}); got != 370 {
		t.Fatalf("env permille = %d", got)
	}
	rollout := int64(123)
	if got := EdgeRolloutPermille(37, EdgeControlFlags{RolloutPermille: &rollout}); got != 123 {
		t.Fatalf("flag permille = %d", got)
	}
}

func TestEnsureEdgeCell(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	assignments := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge.example"}, func() int64 { return 1_000 }, nil)
	if assignments.Ready() {
		t.Fatal("ready before the seed")
	}
	if err := assignments.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if !assignments.Ready() {
		t.Fatal("not ready after the seed")
	}
	rows, err := db.Query(ctx, `SELECT cell_url, enabled, capacity_requests FROM relay_cells WHERE cell_id = ?`, []any{EDGE_CELL_ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("edge cell: %v %v", rows, err)
	}
	if url, _ := rows[0]["cell_url"].(string); url != "https://edge.example" {
		t.Fatalf("cell_url = %v", rows[0]["cell_url"])
	}
	if enabled, _ := integer(rows[0], "enabled"); enabled != 0 {
		t.Fatalf("edge cell enabled = %d", enabled)
	}
	admission, err := db.Query(ctx, `SELECT admission_state FROM relay_cell_admission WHERE cell_id = ?`, []any{EDGE_CELL_ID})
	if err != nil || len(admission) != 1 {
		t.Fatalf("edge admission: %v %v", admission, err)
	}
	if state, _ := text(admission[0], "admission_state"); state != "existing-only" {
		t.Fatalf("admission state = %q", state)
	}
	selector, err := assignment.LockedSelector(ctx, db)
	if err != nil {
		t.Fatalf("selector: %v", err)
	}
	found := false
	for _, cellID := range selector.Membership.ExistingOnly {
		if cellID == EDGE_CELL_ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("selector membership = %+v", selector.Membership)
	}
	// A second seed with a new URL updates it and stays idempotent.
	moved := NewEdgeAssignments(db, EdgeRelayConfig{CellURL: "https://edge2.example"}, func() int64 { return 2_000 }, nil)
	if err := moved.EnsureEdgeCell(ctx); err != nil {
		t.Fatalf("reseed: %v", err)
	}
	rows, err = db.Query(ctx, `SELECT cell_url FROM relay_cells WHERE cell_id = ?`, []any{EDGE_CELL_ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("edge cell after reseed: %v %v", rows, err)
	}
	if url, _ := rows[0]["cell_url"].(string); url != "https://edge2.example" {
		t.Fatalf("cell_url after reseed = %v", rows[0]["cell_url"])
	}
}
