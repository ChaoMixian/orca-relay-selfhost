package seats

// Port of cloud/apps/relay/src/cell/seats/cell-seat-drift.ts.

// CELL_SEAT_DRIFT_SWEEP_MS: how often the cell checks its seat log against its
// live sessions, on a director's feed poll.
const CELL_SEAT_DRIFT_SWEEP_MS int64 = 30_000

// SeatBackingSession is the live session store's view.
type SeatBackingSession struct {
	State           string
	HasSocket       bool
	AssignmentEpoch int64
	Generation      int64
}

// UnbackedSeatReason says why no live session backs a seat; empty means backed.
type UnbackedSeatReason string

const (
	UnbackedNoSession  UnbackedSeatReason = "no-session"
	UnbackedClosed     UnbackedSeatReason = "closed"
	UnbackedNoSocket   UnbackedSeatReason = "no-socket"
	UnbackedEpoch      UnbackedSeatReason = "epoch"
	UnbackedGeneration UnbackedSeatReason = "generation"
)

// UnbackedSeatReason: a session backs its seat only at the epoch and
// generation it joined with; anything else is a seat the feed should not list.
func UnbackedSeatReasonFor(seat CellSeat, session *SeatBackingSession) UnbackedSeatReason {
	if session == nil {
		return UnbackedNoSession
	}
	if session.State == "closed" {
		return UnbackedClosed
	}
	if !session.HasSocket {
		return UnbackedNoSocket
	}
	if session.AssignmentEpoch != seat.Epoch {
		return UnbackedEpoch
	}
	if session.Generation != seat.Generation {
		return UnbackedGeneration
	}
	return ""
}

// SeatDriftConfirmation repairs drift found on two sweeps in a row: a drained
// session's seat stays listed for the few seconds until its socket's close
// lands, and that is not drift.
type SeatDriftConfirmation struct {
	seen    map[string]struct{}
	sweptAt int64
}

// NewSeatDriftConfirmation constructs the confirmations.
func NewSeatDriftConfirmation() *SeatDriftConfirmation {
	return &SeatDriftConfirmation{seen: make(map[string]struct{}), sweptAt: -1 << 62}
}

// Due reports whether a sweep is due.
func (c *SeatDriftConfirmation) Due(now int64) bool {
	if now-c.sweptAt < CELL_SEAT_DRIFT_SWEEP_MS {
		return false
	}
	c.sweptAt = now
	return true
}

// Confirm returns the ids seen on the previous sweep too, and remembers this
// sweep's for the next.
func (c *SeatDriftConfirmation) Confirm(ids []string) map[string]struct{} {
	confirmed := make(map[string]struct{})
	next := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if _, present := c.seen[id]; present {
			confirmed[id] = struct{}{}
		}
		next[id] = struct{}{}
	}
	c.seen = next
	return confirmed
}
