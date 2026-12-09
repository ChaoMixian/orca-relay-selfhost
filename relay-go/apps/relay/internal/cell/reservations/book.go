package reservations

// Port of cloud/apps/relay/src/cell/reservations/cell-reserve-book.ts.

// BookingUnit is a connection unit held for a booked host until its hello
// consumes it or the TTL ends.
type BookingUnit interface {
	Release()
}

// BookingCapacity answers placement ceiling questions.
type BookingCapacity interface {
	// TryReserve returns nil when one more unit would cross the cell's
	// placement ceiling.
	TryReserve() BookingUnit
	CanReserve() bool
}

// CellAdmitMode is db or reserve.
type CellAdmitMode string

const (
	CellAdmitModeDB      CellAdmitMode = "db"
	CellAdmitModeReserve CellAdmitMode = "reserve"
)

// ReserveContext is the booking context.
type ReserveContext struct {
	Mode     CellAdmitMode
	Draining bool
	// SeatedEpoch is the epoch this host is seated at here, if it is.
	SeatedEpoch func(userID string, relayHostID string) *int64
}

// CellBooking is one successful booking.
type CellBooking struct {
	UserID      string
	RelayHostID string
	Epoch       int64
	DirectorID  string
	ExpiresAt   int64
}

// heldBooking is a booking that may still hold a unit.
type heldBooking struct {
	CellBooking
	unit      BookingUnit
	handedOff bool
}

func hostKey(userID, relayHostID string) string {
	return userID + "\x00" + relayHostID
}

// IntakeBucket is the token bucket for non-sticky bookings.
type IntakeBucket struct {
	ratePerSec func() float64
	burst      float64
	tokens     float64
	refilledAt int64
}

// NewIntakeBucket constructs a bucket.
func NewIntakeBucket(ratePerSec func() float64, burst float64, now int64) *IntakeBucket {
	return &IntakeBucket{ratePerSec: ratePerSec, burst: burst, tokens: burst, refilledAt: now}
}

// Available refills and returns the current tokens.
func (b *IntakeBucket) Available(now int64) float64 {
	elapsedMs := now - b.refilledAt
	if elapsedMs < 0 {
		elapsedMs = 0
	}
	b.tokens += (float64(elapsedMs) / 1_000) * b.ratePerSec()
	if b.tokens > b.burst {
		b.tokens = b.burst
	}
	b.refilledAt = now
	return b.tokens
}

// Take spends one token when available.
func (b *IntakeBucket) Take(now int64) bool {
	if b.Available(now) < 1 {
		return false
	}
	b.tokens -= 1
	return true
}

// CellReserveBook is the per-cell booking ledger. The single event loop in the
// TS original makes admission and accounting atomic without locks; callers must
// serialize calls in Go.
type CellReserveBook struct {
	capacity     BookingCapacity
	intakePerSec func() float64
	now          func() int64
	burst        float64
	bookings     map[string]*heldBooking
	intake       *IntakeBucket
}

// NewCellReserveBook constructs a book.
func NewCellReserveBook(capacity BookingCapacity, intakePerSec func() float64, now func() int64, burst float64) *CellReserveBook {
	if now == nil {
		now = func() int64 { return 0 }
	}
	if burst == 0 {
		burst = CELL_INTAKE_BURST
	}
	return &CellReserveBook{
		capacity:     capacity,
		intakePerSec: intakePerSec,
		now:          now,
		burst:        burst,
		bookings:     make(map[string]*heldBooking),
		intake:       NewIntakeBucket(intakePerSec, burst, now()),
	}
}

// Reserve books one item.
func (b *CellReserveBook) Reserve(directorID string, item ReserveItem, context ReserveContext, dryRun bool) ReserveOutcome {
	now := b.now()
	b.Sweep(now)
	if context.Mode != CellAdmitModeReserve && !dryRun {
		return OffOutcome()
	}
	if context.Draining {
		return DrainingOutcome()
	}
	key := hostKey(item.UserID, item.RelayHostID)
	var seated *int64
	if context.SeatedEpoch != nil {
		seated = context.SeatedEpoch(item.UserID, item.RelayHostID)
	}
	booked := b.bookings[key]
	known := int64(0)
	if seated != nil && *seated > known {
		known = *seated
	}
	if booked != nil && booked.Epoch > known {
		known = booked.Epoch
	}
	if item.Sticky {
		if known > item.Epoch {
			return SeatedNewerOutcome(known)
		}
		if seated != nil && *seated == item.Epoch {
			return OKOutcome()
		}
		if booked != nil && booked.Epoch == item.Epoch {
			if !dryRun {
				expires := now + item.TTLMs
				if expires > booked.ExpiresAt {
					booked.ExpiresAt = expires
				}
			}
			return OKOutcome()
		}
	} else if known >= item.Epoch {
		return SeatedNewerOutcome(known)
	}
	// A lower-epoch booking for this host hands its unit to the new one.
	var heldUnit BookingUnit
	if booked != nil && !booked.handedOff {
		heldUnit = booked.unit
	}
	if heldUnit == nil && !b.capacity.CanReserve() {
		return FullOutcome()
	}
	// The post-restart sticky re-booking books nothing new, so it takes no token.
	if !item.Sticky && b.intake.Available(now) < 1 {
		return IntakeOutcome()
	}
	if dryRun {
		return OKOutcome()
	}
	unit := heldUnit
	if unit == nil {
		unit = b.capacity.TryReserve()
	}
	if unit == nil {
		return FullOutcome()
	}
	if !item.Sticky {
		b.intake.Take(now)
	}
	b.bookings[key] = &heldBooking{
		CellBooking: CellBooking{
			UserID:      item.UserID,
			RelayHostID: item.RelayHostID,
			Epoch:       item.Epoch,
			DirectorID:  directorID,
			ExpiresAt:   now + item.TTLMs,
		},
		unit:      unit,
		handedOff: false,
	}
	return OKOutcome()
}

// Has reports whether a live booking exists.
func (b *CellReserveBook) Has(userID, relayHostID string) bool {
	booking := b.bookings[hostKey(userID, relayHostID)]
	return booking != nil && booking.ExpiresAt > b.now()
}

// HandOff takes the booking's unit to count once; the hello still needs an
// exact-epoch take when the upgrade has no epoch.
func (b *CellReserveBook) HandOff(userID, relayHostID string) {
	booking := b.bookings[hostKey(userID, relayHostID)]
	if booking == nil || booking.handedOff || booking.ExpiresAt <= b.now() {
		return
	}
	booking.handedOff = true
	booking.unit.Release()
}

// Take is the hello's rule 1: a booking for this host at exactly this epoch
// admits it once.
func (b *CellReserveBook) Take(userID, relayHostID string, epoch int64) *CellBooking {
	key := hostKey(userID, relayHostID)
	booking := b.bookings[key]
	if booking == nil || booking.Epoch != epoch || booking.ExpiresAt <= b.now() {
		return nil
	}
	delete(b.bookings, key)
	booking.unit.Release()
	copied := booking.CellBooking
	return &copied
}

// Clear voids every booking.
func (b *CellReserveBook) Clear() {
	for _, booking := range b.bookings {
		booking.unit.Release()
	}
	b.bookings = make(map[string]*heldBooking)
}

// Sweep drops expired bookings.
func (b *CellReserveBook) Sweep(now int64) {
	for key, booking := range b.bookings {
		if booking.ExpiresAt > now {
			continue
		}
		delete(b.bookings, key)
		booking.unit.Release()
	}
}

// Count returns the number of live bookings (expired entries are swept first
// only by callers; this mirrors the TS map size).
func (b *CellReserveBook) Count() int {
	return len(b.bookings)
}

// IntakeSnapshot is the feed's intake shape.
type IntakeSnapshot struct {
	PerSec float64 `json:"perSec"`
	Burst  float64 `json:"burst"`
	Tokens float64 `json:"tokens"`
}

// IntakeSnapshot reports the token bucket.
func (b *CellReserveBook) IntakeSnapshot() IntakeSnapshot {
	tokens := b.intake.Available(b.now())
	return IntakeSnapshot{
		PerSec: b.intakePerSec(),
		Burst:  b.burst,
		Tokens: float64(int(tokens*100)) / 100,
	}
}
