package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-reserve-dead-man.ts.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
)

const (
	// RESERVE_DEAD_MAN_MS: without placing-director contact, memory-only reserve
	// ownership cannot supersede hosts; flip back to db and re-register as a
	// switch flip would.
	RESERVE_DEAD_MAN_MS    = 60_000
	reserveDeadManSpreadMs = 60_000
	// RESERVE_DEAD_MAN_BOOT_GRACE_MS: a fresh process waits for its load balancer
	// before any director poll can reach it.
	RESERVE_DEAD_MAN_BOOT_GRACE_MS = 180_000
)

// ReserveDeadManWindowMs returns a stable 60–120s per-cell window so fleet-wide
// fallback DB re-registration staggers over one minute.
func ReserveDeadManWindowMs(cellID string) int64 {
	digest := sha256.Sum256([]byte(cellID))
	value := binary.BigEndian.Uint32(digest[:4])
	return RESERVE_DEAD_MAN_MS + int64(value%(reserveDeadManSpreadMs+1))
}

// PendingTrip is a held trip's slot claim, as of the last Mode() read.
type PendingTrip struct {
	Generation int64
	Slots      int64
}

// ReserveDeadMan latches reserve fallback per switch generation.
type ReserveDeadMan struct {
	cellID      string
	now         func() int64
	windowMs    int64
	log         func(line string)
	bootGraceMs int64

	lastContactAt       int64
	reserveGeneration   *int64
	trippedGeneration   *int64
	permittedGeneration *int64
	pending             *PendingTrip
	contacted           bool
}

// NewReserveDeadMan constructs the fallback latch.
func NewReserveDeadMan(cellID string, now func() int64, windowMs int64, log func(line string), bootGraceMs int64) *ReserveDeadMan {
	if now == nil {
		now = func() int64 { return 0 }
	}
	if log == nil {
		log = func(line string) {}
	}
	if windowMs == 0 {
		windowMs = RESERVE_DEAD_MAN_MS
	}
	return &ReserveDeadMan{
		cellID:        cellID,
		now:           now,
		windowMs:      windowMs,
		log:           log,
		bootGraceMs:   bootGraceMs,
		lastContactAt: now(),
	}
}

// Contact records a feed poll marked reserver=1, or a real (not dry-run)
// booking.
func (d *ReserveDeadMan) Contact() {
	d.lastContactAt = d.now()
	d.contacted = true
	// A claim still in flight is for a silence that has ended.
	d.pending = nil
	d.permittedGeneration = nil
}

// Mode latches fallback per switch generation; returning directors cannot flap
// mode until a new reserve write.
func (d *ReserveDeadMan) Mode(applied controlflags.AppliedControlFlags[controlflags.CellFlags]) string {
	if applied.Flags.AdmitMode != "reserve" {
		d.reserveGeneration = nil
		d.pending = nil
		return "db"
	}
	now := d.now()
	if d.reserveGeneration == nil || *d.reserveGeneration != applied.Generation {
		// A new reserve write starts its own window.
		generation := applied.Generation
		d.reserveGeneration = &generation
		d.trippedGeneration = nil
		d.permittedGeneration = nil
		if d.lastContactAt < now {
			d.lastContactAt = now
		}
	}
	if d.trippedGeneration != nil && *d.trippedGeneration == applied.Generation {
		return "db"
	}
	windowMs := d.windowMs
	if !d.contacted {
		windowMs += d.bootGraceMs
	}
	if now-d.lastContactAt <= windowMs {
		d.pending = nil
		return "reserve"
	}
	slots := applied.Flags.DeadManTripSlots
	if slots != nil && (d.permittedGeneration == nil || *d.permittedGeneration != applied.Generation) {
		// Held: it keeps serving its hosts from memory, and the database path
		// places nothing on it.
		if d.pending == nil || d.pending.Generation != applied.Generation {
			d.logJSON(map[string]any{
				"event":      "orca_relay_cell_reserve_dead_man_held",
				"cellId":     d.cellID,
				"generation": applied.Generation,
				"silentMs":   now - d.lastContactAt,
				"slots":      *slots,
			})
		}
		d.pending = &PendingTrip{Generation: applied.Generation, Slots: *slots}
		return "reserve"
	}
	d.pending = nil
	generation := applied.Generation
	d.trippedGeneration = &generation
	d.logJSON(map[string]any{
		"event":      "orca_relay_cell_reserve_dead_man_tripped",
		"cellId":     d.cellID,
		"generation": applied.Generation,
		"silentMs":   now - d.lastContactAt,
	})
	return "db"
}

// PendingTrip returns the held trip as of the last Mode() read.
func (d *ReserveDeadMan) PendingTrip() *PendingTrip {
	if d.pending == nil {
		return nil
	}
	copied := *d.pending
	return &copied
}

// Permit records that the claim landed. Ignored once contact or a new switch
// write has ended that silence.
func (d *ReserveDeadMan) Permit(generation int64) {
	if d.pending != nil && d.pending.Generation == generation {
		value := generation
		d.permittedGeneration = &value
	}
}

func (d *ReserveDeadMan) logJSON(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	d.log(string(encoded))
}
