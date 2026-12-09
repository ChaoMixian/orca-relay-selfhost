package edge

import (
	"context"
	"testing"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func TestEvacuationSweepDrainsLeavingHostsAndCoolsDown(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	first := Identity{UserID: "user-1", RelayHostID: "host-1"}
	second := Identity{UserID: "user-2", RelayHostID: "host-2"}
	onCell := Identity{UserID: "user-3", RelayHostID: "host-3"}
	insertAssignment(t, db, first, EDGE_CELL_ID, 1, 1, map[string]int64{})
	insertAssignment(t, db, second, EDGE_CELL_ID, 1, 1, map[string]int64{})
	insertAssignment(t, db, onCell, "cell-1", 1, 1, map[string]int64{})

	now := int64(1_000)
	config := EdgeRelayConfig{
		CellURL:        "https://edge.example",
		RolloutPercent: 0,
		Control:        func() EdgeControlFlags { return EdgeControlFlags{Mode: EdgeControlModeOn} },
	}
	admin := &recordingEdgeAdmin{}
	evacuation := NewEdgeEvacuation(db, &config, admin, EDGE_CELL_ID, func() int64 { return now }, func() float64 { return 0 })
	answered, err := evacuation.Sweep(ctx)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if answered != 2 || len(admin.drainCalls) != 2 {
		t.Fatalf("answered = %d drains = %v", answered, admin.drainCalls)
	}
	// The same hosts are in cooldown for 10 minutes.
	if answered, err = evacuation.Sweep(ctx); err != nil || answered != 0 {
		t.Fatalf("second sweep = %d %v", answered, err)
	}
	now += edgeEvacuationCooldownMs
	if answered, err = evacuation.Sweep(ctx); err != nil || answered != 2 {
		t.Fatalf("sweep after cooldown = %d %v", answered, err)
	}
}

func TestEvacuationSweepSkipsCohortHosts(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	identity := Identity{UserID: "user-1", RelayHostID: "host-a"}
	insertAssignment(t, db, identity, EDGE_CELL_ID, 1, 1, map[string]int64{})
	config := EdgeRelayConfig{
		CellURL:        "https://edge.example",
		RolloutPercent: 100,
		Regions:        map[relaycontract.RelayRegion]struct{}{},
		Control:        func() EdgeControlFlags { return EdgeControlFlags{Mode: EdgeControlModeOn} },
	}
	admin := &recordingEdgeAdmin{}
	evacuation := NewEdgeEvacuation(db, &config, admin, EDGE_CELL_ID, func() int64 { return 1_000 }, func() float64 { return 0 })
	answered, err := evacuation.Sweep(ctx)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if answered != 0 || len(admin.drainCalls) != 0 {
		t.Fatalf("answered = %d drains = %v", answered, admin.drainCalls)
	}
}

func TestEvacuationDrainUnavailableIsNotAnswered(t *testing.T) {
	ctx := context.Background()
	db := openTestDatabase(t)
	identity := Identity{UserID: "user-1", RelayHostID: "host-1"}
	insertAssignment(t, db, identity, EDGE_CELL_ID, 1, 1, map[string]int64{})
	config := EdgeRelayConfig{
		CellURL:        "https://edge.example",
		RolloutPercent: 0,
		Control:        func() EdgeControlFlags { return EdgeControlFlags{Mode: EdgeControlModeOff} },
	}
	admin := &recordingEdgeAdmin{}
	admin.drainFn = func(string) (EdgeDrainResult, error) {
		return EdgeDrainResult{}, &EdgeAdminUnavailableError{Reason: "network"}
	}
	evacuation := NewEdgeEvacuation(db, &config, admin, EDGE_CELL_ID, func() int64 { return 1_000 }, func() float64 { return 0 })
	answered, err := evacuation.Sweep(ctx)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if answered != 0 {
		t.Fatalf("answered = %d", answered)
	}
}
