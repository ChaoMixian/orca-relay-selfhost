package connections

// Port of cloud/apps/relay/src/connections/relay-connection-ledger.ts.

import (
	"errors"
	"sync"
)

// RelayConnectionLedgerCounts is the current ledger counts.
type RelayConnectionLedgerCounts struct {
	PhysicalConnections     int64
	InFlightConnections     int64
	ReservedConnectionUnits int64
	EnforcedConnectionUnits int64
}

// RelayConnectionLedgerSnapshot adds the inclusion watermark.
type RelayConnectionLedgerSnapshot struct {
	RelayConnectionLedgerCounts
	InclusionWatermark int64
}

// PendingHostDataReservation is a phone's capacity unit held until its host
// data socket arrives (or the phone gives up).
type PendingHostDataReservation interface {
	Bind(connectionID string) error
	Release()
}

type reservationState int

const (
	reservationReserved reservationState = iota
	reservationClaimed
	reservationConsumed
	reservationReleased
)

type upgradeState int

const (
	upgradeInFlight upgradeState = iota
	upgradePhysical
	upgradeReleased
)

var (
	errHostDataReservationAlreadyBound = errors.New("host_data_reservation_already_bound")
	errHostDataReservationUnavailable  = errors.New("host_data_reservation_unavailable")
	errHostDataReservationConflict     = errors.New("host_data_reservation_conflict")
	errConnectionUpgradeNotInFlight    = errors.New("connection_upgrade_not_in_flight")
	errInvalidConnectionLedgerCapacity = errors.New("invalid_connection_ledger_capacity")
)

type hostDataReservation struct {
	ledger       *RelayConnectionLedger
	state        reservationState
	connectionID *string
}

func (r *hostDataReservation) Bind(connectionID string) error {
	if r.state != reservationReserved || r.connectionID != nil {
		return errHostDataReservationAlreadyBound
	}
	r.connectionID = &connectionID
	return r.ledger.bindHostData(connectionID, r)
}

func (r *hostDataReservation) Release() {
	if r.state == reservationReserved {
		r.ledger.releaseReserved(r)
	}
	if r.state != reservationConsumed {
		r.state = reservationReleased
	}
}

func (r *hostDataReservation) claim() error {
	if r.state != reservationReserved {
		return errHostDataReservationUnavailable
	}
	r.state = reservationClaimed
	return nil
}

func (r *hostDataReservation) consume() bool {
	if r.state != reservationClaimed {
		return false
	}
	r.state = reservationConsumed
	return true
}

func (r *hostDataReservation) restore() {
	if r.state != reservationClaimed {
		return
	}
	if r.ledger.restoreReserved(r) {
		r.state = reservationReserved
	} else {
		r.state = reservationReleased
	}
}

func (r *hostDataReservation) matches(connectionID string) bool {
	return r.connectionID != nil && *r.connectionID == connectionID
}

func (r *hostDataReservation) boundConnectionID() *string {
	return r.connectionID
}

// RelayConnectionUpgrade is one connection unit's lifecycle.
type RelayConnectionUpgrade struct {
	ledger              *RelayConnectionLedger
	InclusionWatermark  int64
	hostDataReservation *hostDataReservation
	state               upgradeState
}

func newRelayConnectionUpgrade(ledger *RelayConnectionLedger, watermark int64, reservation *hostDataReservation) *RelayConnectionUpgrade {
	return &RelayConnectionUpgrade{
		ledger:              ledger,
		InclusionWatermark:  watermark,
		hostDataReservation: reservation,
		state:               upgradeInFlight,
	}
}

// Promote marks the upgrade physical and releases it when the socket closes.
func (u *RelayConnectionUpgrade) Promote(socket Socket) error {
	if u.state != upgradeInFlight {
		return errConnectionUpgradeNotInFlight
	}
	u.state = upgradePhysical
	u.ledger.promoteUpgrade()
	socket.OnClose(func(int, string) { u.Release() })
	return nil
}

// CommitHostData consumes the reservation this upgrade carried, if any.
func (u *RelayConnectionUpgrade) CommitHostData() bool {
	if u.hostDataReservation == nil {
		return false
	}
	return u.hostDataReservation.consume()
}

// Release returns the upgrade's unit.
func (u *RelayConnectionUpgrade) Release() {
	if u.state == upgradeReleased {
		return
	}
	if u.state == upgradeInFlight {
		u.ledger.releaseUpgrade()
	} else {
		u.ledger.releasePhysical()
	}
	u.state = upgradeReleased
	if u.hostDataReservation != nil {
		u.hostDataReservation.restore()
	}
}

// PhoneConnectionAdmission is a phone's reserved upgrade and host-data unit.
type PhoneConnectionAdmission struct {
	Upgrade  *RelayConnectionUpgrade
	HostData PendingHostDataReservation
}

// BookingRelease releases a booking's connection unit.
type BookingRelease interface {
	Release()
}

type bookingRelease struct {
	ledger   *RelayConnectionLedger
	released bool
}

func (b *bookingRelease) Release() {
	if b.released {
		return
	}
	b.released = true
	b.ledger.mu.Lock()
	b.ledger.advanceWatermarkLocked()
	b.ledger.reserved--
	b.ledger.mu.Unlock()
}

// RelayConnectionLedger accounts physical, in-flight, reserved and enforced
// connection units exactly as the TypeScript class.
type RelayConnectionLedger struct {
	mu sync.Mutex

	hardCap        int64
	controlReserve int64
	physical       int64
	inFlight       int64
	reserved       int64
	watermark      int64
	hostDataByID   map[string]*hostDataReservation
}

// NewRelayConnectionLedger builds a ledger. hardCap must be positive and the
// control reserve strictly smaller.
func NewRelayConnectionLedger(hardCap, controlReserve int64) (*RelayConnectionLedger, error) {
	if hardCap <= 0 || controlReserve < 0 || controlReserve >= hardCap {
		return nil, errInvalidConnectionLedgerCapacity
	}
	return &RelayConnectionLedger{
		hardCap:        hardCap,
		controlReserve: controlReserve,
		hostDataByID:   make(map[string]*hostDataReservation),
	}, nil
}

// TryReserveControl reserves a control unit, up to the hard cap on a rebind.
func (l *RelayConnectionLedger) TryReserveControl(rebind bool) *RelayConnectionUpgrade {
	limit := l.normalAdmissionLimit()
	if rebind {
		limit = l.hardCap
	}
	return l.reserveUpgrade(limit)
}

// TryReservePhone reserves a phone upgrade and host-data unit.
func (l *RelayConnectionLedger) TryReservePhone() *PhoneConnectionAdmission {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.enforcedConnectionUnitsLocked()+2 > l.normalAdmissionLimit() {
		return nil
	}
	reservation := &hostDataReservation{ledger: l, state: reservationReserved}
	watermark := l.advanceWatermarkLocked()
	l.inFlight++
	l.reserved++
	return &PhoneConnectionAdmission{
		Upgrade:  newRelayConnectionUpgrade(l, watermark, nil),
		HostData: reservation,
	}
}

// TryReserveHostData claims a pending host-data reservation for connectionID,
// or falls back to a normal upgrade admission.
func (l *RelayConnectionLedger) TryReserveHostData(connectionID string) (*RelayConnectionUpgrade, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	reservation, ok := l.hostDataByID[connectionID]
	if ok && reservation.matches(connectionID) {
		delete(l.hostDataByID, connectionID)
		if err := reservation.claim(); err != nil {
			return nil, err
		}
		watermark := l.advanceWatermarkLocked()
		l.reserved--
		l.inFlight++
		return newRelayConnectionUpgrade(l, watermark, reservation), nil
	}
	return l.reserveUpgradeLocked(l.normalAdmissionLimit()), nil
}

// TryReserveBooking reserves a booking unit up to limit.
func (l *RelayConnectionLedger) TryReserveBooking(limit int64) BookingRelease {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.canReserveBookingLocked(limit) {
		return nil
	}
	l.advanceWatermarkLocked()
	l.reserved++
	return &bookingRelease{ledger: l}
}

// CanReserveBooking reports whether one booking unit fits.
func (l *RelayConnectionLedger) CanReserveBooking(limit int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.canReserveBookingLocked(limit)
}

func (l *RelayConnectionLedger) canReserveBookingLocked(limit int64) bool {
	ceiling := min(limit, l.normalAdmissionLimit())
	return l.enforcedConnectionUnitsLocked()+1 <= ceiling
}

// Counts returns the current counts.
func (l *RelayConnectionLedger) Counts() RelayConnectionLedgerCounts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.countsLocked()
}

func (l *RelayConnectionLedger) countsLocked() RelayConnectionLedgerCounts {
	return RelayConnectionLedgerCounts{
		PhysicalConnections:     l.physical,
		InFlightConnections:     l.inFlight,
		ReservedConnectionUnits: l.reserved,
		EnforcedConnectionUnits: l.enforcedConnectionUnitsLocked(),
	}
}

// Snapshot returns the counts plus a freshly advanced watermark.
func (l *RelayConnectionLedger) Snapshot() RelayConnectionLedgerSnapshot {
	l.mu.Lock()
	defer l.mu.Unlock()
	return RelayConnectionLedgerSnapshot{
		RelayConnectionLedgerCounts: l.countsLocked(),
		InclusionWatermark:          l.advanceWatermarkLocked(),
	}
}

func (l *RelayConnectionLedger) bindHostData(connectionID string, reservation *hostDataReservation) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.hostDataByID[connectionID]; ok {
		return errHostDataReservationConflict
	}
	l.hostDataByID[connectionID] = reservation
	return nil
}

func (l *RelayConnectionLedger) releaseReserved(reservation *hostDataReservation) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if connectionID := reservation.boundConnectionID(); connectionID != nil {
		if current, ok := l.hostDataByID[*connectionID]; ok && current == reservation {
			delete(l.hostDataByID, *connectionID)
		}
	}
	l.advanceWatermarkLocked()
	l.reserved--
}

func (l *RelayConnectionLedger) restoreReserved(reservation *hostDataReservation) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	connectionID := reservation.boundConnectionID()
	if connectionID == nil {
		return false
	}
	if _, ok := l.hostDataByID[*connectionID]; ok {
		return false
	}
	l.advanceWatermarkLocked()
	l.reserved++
	l.hostDataByID[*connectionID] = reservation
	return true
}

func (l *RelayConnectionLedger) promoteUpgrade() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.advanceWatermarkLocked()
	l.inFlight--
	l.physical++
}

func (l *RelayConnectionLedger) releaseUpgrade() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.advanceWatermarkLocked()
	l.inFlight--
}

func (l *RelayConnectionLedger) releasePhysical() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.advanceWatermarkLocked()
	l.physical--
}

func (l *RelayConnectionLedger) reserveUpgrade(limit int64) *RelayConnectionUpgrade {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reserveUpgradeLocked(limit)
}

func (l *RelayConnectionLedger) reserveUpgradeLocked(limit int64) *RelayConnectionUpgrade {
	if l.enforcedConnectionUnitsLocked()+1 > limit {
		return nil
	}
	watermark := l.advanceWatermarkLocked()
	l.inFlight++
	return newRelayConnectionUpgrade(l, watermark, nil)
}

func (l *RelayConnectionLedger) advanceWatermarkLocked() int64 {
	l.watermark++
	return l.watermark
}

func (l *RelayConnectionLedger) normalAdmissionLimit() int64 {
	return l.hardCap - l.controlReserve
}

func (l *RelayConnectionLedger) enforcedConnectionUnitsLocked() int64 {
	return l.physical + l.inFlight + l.reserved
}
