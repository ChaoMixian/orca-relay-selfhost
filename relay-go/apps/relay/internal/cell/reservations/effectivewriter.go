package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-admit-effective-writer.ts.

import (
	"encoding/json"
	"sync"
)

const (
	// CELL_ADMIT_EFFECTIVE_REFRESH_MS publishes raw mode so DB placement can use
	// tripped reserve cells despite unreachable feeds.
	CELL_ADMIT_EFFECTIVE_REFRESH_MS = 15_000
	cellAdmitEffectiveFailureLogMs  = 60_000
	// DEAD_MAN_SLOT_CLAIM_RETRY_MS: a held dead-man asks for a trip slot this
	// often; each ask is one short locked transaction.
	DEAD_MAN_SLOT_CLAIM_RETRY_MS = 30_000
	// A tripped cell's db row holds its slot, so a saturated pool still
	// refreshes it well inside the hold.
	trippedRowBusyOverrideMs = DEAD_MAN_SLOT_HOLD_MS / 2
)

// TripClaim is a held dead-man's slot claim.
type TripClaim struct {
	Slots  int64
	Permit func()
}

// CellAdmitEffectiveWriterInput configures the effective-mode writer.
type CellAdmitEffectiveWriterInput struct {
	Write func(mode string) error
	// ClaimTrip writes db only while fewer than `slots` other reserve cells'
	// rows say db; true if it did.
	ClaimTrip    func(slots int64) (bool, error)
	DatabaseBusy func() bool
	Now          func() int64
	Log          func(line string)
}

type writtenMode struct {
	mode string
	at   int64
}

// CellAdmitEffectiveWriter publishes the effective admit mode. Best effort:
// at most one write in flight; a held dead-man's slot claim goes through here
// so no reserve write in flight can land after it and hide the slot.
type CellAdmitEffectiveWriter struct {
	input CellAdmitEffectiveWriterInput

	mu              sync.Mutex
	written         *writtenMode
	inFlight        bool
	owed            bool
	failureLoggedAt int64
	claimedAt       int64
}

// NewCellAdmitEffectiveWriter constructs the writer.
func NewCellAdmitEffectiveWriter(input CellAdmitEffectiveWriterInput) *CellAdmitEffectiveWriter {
	if input.Now == nil {
		input.Now = func() int64 { return 0 }
	}
	if input.Log == nil {
		input.Log = func(line string) {}
	}
	return &CellAdmitEffectiveWriter{
		input:           input,
		failureLoggedAt: -1 << 62,
		claimedAt:       -1 << 62,
	}
}

// Tick writes when due. `switchReserve` is the applied switch file's admitMode
// (a tripped dead-man keeps it reserve, with `mode` db). `trip` is a held
// dead-man's slot claim.
func (w *CellAdmitEffectiveWriter) Tick(rawMode string, switchReserve bool, trip *TripClaim) {
	w.mu.Lock()
	if switchReserve {
		w.owed = true
	} else if !w.owed {
		w.mu.Unlock()
		return
	} else if w.written != nil && w.written.mode == "db" && !w.inFlight {
		w.owed = false
		w.mu.Unlock()
		return
	}
	at := w.input.Now()
	trippedRowOverdue := switchReserve && rawMode == "db" &&
		w.written != nil && w.written.mode == "db" &&
		at-w.written.at >= trippedRowBusyOverrideMs
	if w.inFlight || (w.input.DatabaseBusy() && !trippedRowOverdue) {
		w.mu.Unlock()
		return
	}
	if switchReserve && trip != nil && w.input.ClaimTrip != nil &&
		at-w.claimedAt >= DEAD_MAN_SLOT_CLAIM_RETRY_MS {
		w.claimedAt = at
		claim := w.input.ClaimTrip
		w.settle("db", at, switchReserve, func() (bool, error) {
			claimed, err := claim(trip.Slots)
			if err != nil {
				return false, err
			}
			if claimed && trip.Permit != nil {
				trip.Permit()
			}
			return claimed, nil
		})
		w.mu.Unlock()
		return
	}
	mode := "db"
	if switchReserve {
		mode = rawMode
	}
	due := w.written == nil || w.written.mode != mode ||
		at-w.written.at >= CELL_ADMIT_EFFECTIVE_REFRESH_MS
	if due {
		write := w.input.Write
		w.settle(mode, at, switchReserve, func() (bool, error) {
			if err := write(mode); err != nil {
				return false, err
			}
			return true, nil
		})
	}
	w.mu.Unlock()
}

// settle starts one asynchronous write. The caller holds w.mu.
func (w *CellAdmitEffectiveWriter) settle(mode string, at int64, switchReserve bool, write func() (bool, error)) {
	w.inFlight = true
	go func() {
		wrote, err := write()
		w.mu.Lock()
		defer w.mu.Unlock()
		if err != nil {
			if at-w.failureLoggedAt >= cellAdmitEffectiveFailureLogMs {
				w.failureLoggedAt = at
				reason := "unknown"
				if text := err.Error(); text != "" {
					reason = text
				}
				encoded, marshalErr := json.Marshal(map[string]any{
					"event":  "orca_relay_cell_admit_effective_write_failed",
					"mode":   mode,
					"reason": reason,
				})
				if marshalErr == nil {
					w.input.Log(string(encoded))
				}
			}
			w.inFlight = false
			return
		}
		if !wrote {
			w.inFlight = false
			return
		}
		w.written = &writtenMode{mode: mode, at: at}
		if !switchReserve {
			w.owed = false
		}
		w.inFlight = false
	}()
}
