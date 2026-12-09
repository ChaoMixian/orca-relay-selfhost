package reservations

import (
	"fmt"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
)

func TestReserveDeadManWindowIsStableAndBounded(t *testing.T) {
	first := ReserveDeadManWindowMs("cell-a")
	if first != ReserveDeadManWindowMs("cell-a") {
		t.Fatal("window is not stable")
	}
	if first < RESERVE_DEAD_MAN_MS || first > RESERVE_DEAD_MAN_MS+reserveDeadManSpreadMs {
		t.Fatalf("window out of range: %d", first)
	}
	if ReserveDeadManWindowMs("cell-a") == ReserveDeadManWindowMs("cell-b") {
		t.Fatal("expected different windows for different cells")
	}
}

func TestReserveDeadManTripsAndHonoursHeldSlot(t *testing.T) {
	now := int64(1_000)
	lines := make([]string, 0)
	deadMan := NewReserveDeadMan("cell-a", func() int64 { return now }, RESERVE_DEAD_MAN_MS, func(line string) {
		lines = append(lines, line)
	}, 0)
	slots := int64(3)
	applied := controlflags.AppliedControlFlags[controlflags.CellFlags]{
		Generation: 1,
		Flags:      controlflags.CellFlags{AdmitMode: "reserve", DeadManTripSlots: &slots},
	}
	if mode := deadMan.Mode(applied); mode != "reserve" {
		t.Fatalf("mode = %s", mode)
	}
	now += RESERVE_DEAD_MAN_MS + 1
	if mode := deadMan.Mode(applied); mode != "reserve" {
		t.Fatalf("held mode = %s", mode)
	}
	if pending := deadMan.PendingTrip(); pending == nil || pending.Generation != 1 || pending.Slots != 3 {
		t.Fatalf("pending = %+v", pending)
	}
	deadMan.Permit(1)
	if mode := deadMan.Mode(applied); mode != "db" {
		t.Fatalf("permitted mode = %s", mode)
	}
	if len(lines) != 2 {
		t.Fatalf("log lines = %v", lines)
	}

	// Contact does not unlatch a trip; only a new reserve write does.
	deadMan.Contact()
	if mode := deadMan.Mode(applied); mode != "db" {
		t.Fatalf("contacted mode = %s", mode)
	}
}

func TestReserveDeadManBootGraceAndSwitchOff(t *testing.T) {
	now := int64(1_000)
	deadMan := NewReserveDeadMan("cell-a", func() int64 { return now }, RESERVE_DEAD_MAN_MS, nil, RESERVE_DEAD_MAN_BOOT_GRACE_MS)
	applied := controlflags.AppliedControlFlags[controlflags.CellFlags]{
		Generation: 1,
		Flags:      controlflags.CellFlags{AdmitMode: "reserve"},
	}
	now += RESERVE_DEAD_MAN_MS + 1
	if mode := deadMan.Mode(applied); mode != "reserve" {
		t.Fatalf("boot grace mode = %s", mode)
	}
	// A new reserve write starts its own window at the write's clock.
	now += RESERVE_DEAD_MAN_MS + RESERVE_DEAD_MAN_BOOT_GRACE_MS + 1
	if mode := deadMan.Mode(applied); mode != "db" {
		t.Fatalf("tripped mode = %s", mode)
	}
	off := controlflags.AppliedControlFlags[controlflags.CellFlags]{
		Generation: 2,
		Flags:      controlflags.CellFlags{AdmitMode: "db"},
	}
	if mode := deadMan.Mode(off); mode != "db" {
		t.Fatalf("off mode = %s", mode)
	}
	if deadMan.PendingTrip() != nil {
		t.Fatal("pending trip survived switch off")
	}
}

type fakeUnit struct{ released *int }

func (u *fakeUnit) Release() { *u.released++ }

type fakeCapacity struct {
	units    int
	released int
}

func (c *fakeCapacity) TryReserve() BookingUnit {
	if c.units <= 0 {
		return nil
	}
	c.units--
	return &fakeUnit{released: &c.released}
}

func (c *fakeCapacity) CanReserve() bool { return c.units > 0 }

func TestCellReserveBookStickyAndEpochRules(t *testing.T) {
	now := int64(1_000)
	capacity := &fakeCapacity{units: 2}
	book := NewCellReserveBook(capacity, func() float64 { return 5 }, func() int64 { return now }, CELL_INTAKE_BURST)
	seated := int64(0)
	context := ReserveContext{
		Mode:        CellAdmitModeReserve,
		SeatedEpoch: func(string, string) *int64 { return &seated },
	}
	item := ReserveItem{UserID: "u", RelayHostID: "host000000000001", Epoch: 3, TTLMs: 30_000}
	if outcome := book.Reserve("director", item, context, false); outcome.Outcome != ReserveOutcomeOK {
		t.Fatalf("first outcome = %+v", outcome)
	}
	if outcome := book.Reserve("director", item, context, false); outcome.Outcome != ReserveOutcomeSeatedNewer || outcome.Epoch == nil || *outcome.Epoch != 3 {
		t.Fatalf("newer outcome = %+v", outcome)
	}
	if !book.Has("u", item.RelayHostID) {
		t.Fatal("booking missing")
	}
	if booking := book.Take("u", item.RelayHostID, 3); booking == nil || booking.Epoch != 3 {
		t.Fatalf("take = %+v", booking)
	}
	if book.Has("u", item.RelayHostID) {
		t.Fatal("take left booking")
	}

	sticky := item
	sticky.Sticky = true
	seated = 3
	if outcome := book.Reserve("director", sticky, context, false); outcome.Outcome != ReserveOutcomeOK {
		t.Fatalf("seated sticky outcome = %+v", outcome)
	}
	seated = 4
	if outcome := book.Reserve("director", sticky, context, false); outcome.Outcome != ReserveOutcomeSeatedNewer {
		t.Fatalf("seated newer outcome = %+v", outcome)
	}
}

func TestCellReserveBookIntakeDrainingAndDryRun(t *testing.T) {
	now := int64(1_000)
	capacity := &fakeCapacity{units: 100}
	book := NewCellReserveBook(capacity, func() float64 { return 0 }, func() int64 { return now }, 0)
	item := ReserveItem{UserID: "u", RelayHostID: "host000000000001", Epoch: 1, TTLMs: 30_000}
	context := ReserveContext{Mode: CellAdmitModeDB, SeatedEpoch: func(string, string) *int64 { return nil }}
	if outcome := book.Reserve("d", item, context, false); outcome.Outcome != ReserveOutcomeOff {
		t.Fatalf("db outcome = %+v", outcome)
	}
	if outcome := book.Reserve("d", item, context, true); outcome.Outcome != ReserveOutcomeOK {
		t.Fatalf("dry-run outcome = %+v", outcome)
	}
	context.Mode = CellAdmitModeReserve
	context.Draining = true
	if outcome := book.Reserve("d", item, context, false); outcome.Outcome != ReserveOutcomeDraining {
		t.Fatalf("draining outcome = %+v", outcome)
	}
	context.Draining = false
	// Zero burst: the first token is still spent because 20 tokens start full.
	book = NewCellReserveBook(capacity, func() float64 { return 0 }, func() int64 { return now }, CELL_INTAKE_BURST)
	for index := range CELL_INTAKE_BURST {
		next := item
		next.RelayHostID = fmt.Sprintf("host%012d", index)
		if outcome := book.Reserve("d", next, context, false); outcome.Outcome != ReserveOutcomeOK {
			t.Fatalf("intake %d outcome = %+v", index, outcome)
		}
	}
	if outcome := book.Reserve("d", ReserveItem{UserID: "u", RelayHostID: "host000000000099", Epoch: 1, TTLMs: 30_000}, context, false); outcome.Outcome != ReserveOutcomeIntake {
		t.Fatalf("exhausted outcome = %+v", outcome)
	}
}
