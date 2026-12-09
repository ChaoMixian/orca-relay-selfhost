package assignment

// Port of cloud/apps/relay/src/assignment/reserve-placement/reserve-assignment.ts.

import (
	"context"
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	ReserveStickyRecentMS     int64 = 10 * 60_000
	ReserveStartupGateMS      int64 = 30_000
	reservePlacementSummaryMS       = 60_000
	ReserveDryRunRoomBound          = 0.01
	ReserveRowFloorTTLMS      int64 = 2 * 60 * 60_000
	reserveRowFloorMax              = 100_000
	ownBookingsMax                  = 100_000
	ReserveWrongCellRowReadMS       = 1_000
)

// ReservePlacementMode is the placement mode.
type ReservePlacementMode string

const (
	ReservePlacementOff    ReservePlacementMode = "off"
	ReservePlacementDryRun ReservePlacementMode = "dry-run"
	ReservePlacementOn     ReservePlacementMode = "on"
)

// ReservePaceError is a throttled reserve refusal.
type ReservePaceError struct {
	RetryAfterSeconds int64
	Drained           bool
}

func (e *ReservePaceError) Error() string { return "reserve_cells_paced" }

// SeatFeedCell is the assignment-facing cell row.
type SeatFeedCell struct {
	CellID              string
	CellURL             string
	Region              relaycontract.RelayRegion
	HeartbeatExpiresAt  *int64
	RequiredForComplete bool
	Incarnation         *string
	General             *bool
	CapacityRequests    *int64
}

// ShadowSeat is one seat.
type ShadowSeat struct {
	CellID      string
	Epoch       int64
	Generation  int64
	State       string
	JoinedAt    int64
	ObservedAt  int64
	Incarnation *string
}

// RecentlyLeftSeat is one recent leave.
type RecentlyLeftSeat struct {
	CellID      string
	Epoch       int64
	Generation  int64
	Incarnation *string
	CloseCode   *int
	Resync      bool
	At          int64
}

// BookedJoin is a booking-originated join.
type BookedJoin struct {
	CellID      string
	UserID      string
	RelayHostID string
	Epoch       int64
	Generation  int64
	JoinedAt    int64
	ReservedBy  string
}

// OutrankedSeat is a feed seat superseded by another cell.
type OutrankedSeat struct {
	CellID      string
	UserID      string
	RelayHostID string
	Epoch       int64
	JoinedAt    int64
	ByCellID    string
}

// DemotedSeat is one seat demote request.
type DemotedSeat struct {
	UserID      string
	RelayHostID string
	CellID      string
	Epoch       int64
	JoinedAt    int64
}

// SeatFeedCellStatus is a feed status.
type SeatFeedCellStatus string

const (
	SeatFeedStatusPending      SeatFeedCellStatus = "pending"
	SeatFeedStatusLive         SeatFeedCellStatus = "live"
	SeatFeedStatusUnverifiable SeatFeedCellStatus = "unverifiable"
	SeatFeedStatusNoFeed       SeatFeedCellStatus = "no-feed"
)

// SeatFeedIntake is the cell's intake numbers.
type SeatFeedIntake struct {
	PerSec float64
	Burst  float64
	Tokens float64
}

// SeatFeedCellState is the directory's per-cell state.
type SeatFeedCellState struct {
	CellID             string
	Status             SeatFeedCellStatus
	Incarnation        *string
	Seq                *int64
	LastAnsweredAt     *int64
	LastLiveAt         *int64
	LastFailure        *string
	Draining           *bool
	ReportedSeats      *int64
	ReportedControls   *int64
	FlagsApplied       map[string]any
	FlagsIncarnation   *string
	AdmitModeEffective *string
	AdmitModeRaw       *string
	PolledAt           *int64
	Bookings           *int64
	Units              *int64
	Ceiling            *int64
	Intake             *SeatFeedIntake
}

// ShadowSeatDirectory is the directory surface reserve placement reads.
type ShadowSeatDirectory interface {
	CellState(cellID string) *SeatFeedCellState
	PlacementModeOf(cellID string) string
	AdmitModeOf(cellID string) string
	SeatsOf(userID, relayHostID string) []ShadowSeat
	RecentlyLeftOf(userID, relayHostID string, now int64) []RecentlyLeftSeat
	BookingOf(userID, relayHostID string) *BookedJoin
	CellIDs() []string
	IsComplete() bool
}

// CellReserveItem is one reserve request item.
type CellReserveItem struct {
	UserID      string
	RelayHostID string
	Epoch       int64
	TTLMs       int64
	Sticky      bool
}

// CellReserveClient is the cell booking client surface.
type CellReserveClient interface {
	Reserve(ctx context.Context, cell SeatFeedCell, item CellReserveItem, dryRun bool) (ReserveAttempt, error)
	Demote(ctx context.Context, cell SeatFeedCell, request DemoteRequest) (string, error)
}

// DemoteRequest is one demote request.
type DemoteRequest struct {
	V           int
	UserID      string
	RelayHostID string
	Epoch       int64
	JoinedAt    int64
}

// ReservePlan is the plan result.
type ReservePlan struct {
	Kind              string // answer | retry | database
	Assignment        *RelayAssignment
	Lane              string // sticky | placement | rehome
	RetryAfterSeconds int64
	Reason            string // map-incomplete | database | paced | paced-drained
	EpochFloor        *int64
	PlaceFresh        func() (*RelayAssignment, error)
	RegionReserve     func() (*RelayAssignment, error)
	ReserveSpill      func(input ReserveSpillInput) (*RelayAssignment, error)
}

// ReserveCellStatus is the reserve-aware cell status.
type ReserveCellStatus struct {
	AdmitMode    string
	FeedStatus   string
	PolledAgeMs  int64
	Incarnation  string
	Draining     bool
	Controls     int64
	Seats        int64
	Bookings     *int64
	Units        *int64
	Ceiling      *int64
	IntakePerSec *float64
	Free         *int64
}

// ReserveCellStatusUnavailable is why a status cannot be vouched for.
type ReserveCellStatusUnavailable string

const (
	ReserveStatusPlacementOff        ReserveCellStatusUnavailable = "placement-off"
	ReserveStatusMapIncomplete       ReserveCellStatusUnavailable = "map-incomplete"
	ReserveStatusNoFeed              ReserveCellStatusUnavailable = "no-feed"
	ReserveStatusIncarnationMismatch ReserveCellStatusUnavailable = "incarnation-mismatch"
)

// ReserveAssignment is the step-5 director planner.
type ReserveAssignment struct {
	input ReserveAssignmentInput

	summary      reservePlacementSummary
	summaryAt    int64
	rowFloors    map[string]reserveRowFloor
	ownBookings  map[string]reserveOwnBooking
	drainCounted map[string]reserveDrainCounted
}

type reserveRowFloor struct {
	epoch     int64
	expiresAt int64
}

type reserveOwnBooking struct {
	cellID string
	epoch  int64
}

type reserveDrainCounted struct {
	incarnation *string
	hosts       map[string]bool
}

// ReserveAssignmentInput configures ReserveAssignment.
type ReserveAssignmentInput struct {
	Mode         ReservePlacementMode
	Directory    ShadowSeatDirectory
	Cells        func() []SeatFeedCell
	StartedAt    int64
	Placer       *ReservePlacer
	Client       CellReserveClient
	ReadRow      func(ctx context.Context, identity AssignmentIdentity) (*ReserveRow, error)
	DatabaseBusy func() bool
	Rehome       *ReserveRehome
	Now          func() int64
	Random       func() float64
	Log          func(string)
}

// ReserveRow is the host's database row.
type ReserveRow struct {
	CellID          string
	AssignmentEpoch int64
}

// NewReserveAssignment constructs a planner.
func NewReserveAssignment(input ReserveAssignmentInput) *ReserveAssignment {
	assignment := &ReserveAssignment{
		input:        input,
		rowFloors:    make(map[string]reserveRowFloor),
		ownBookings:  make(map[string]reserveOwnBooking),
		drainCounted: make(map[string]reserveDrainCounted),
	}
	assignment.summary = emptyReservePlacementSummary()
	assignment.summaryAt = assignment.now()
	return assignment
}

func (r *ReserveAssignment) now() int64 {
	if r.input.Now != nil {
		return r.input.Now()
	}
	return nowMillis()
}

func (r *ReserveAssignment) random() float64 {
	if r.input.Random != nil {
		return r.input.Random()
	}
	return randFloat()
}

func (r *ReserveAssignment) log(line string) {
	if r.input.Log != nil {
		r.input.Log(line)
		return
	}
	warnLine(line)
}

// PlacementMode reports what this director actually does.
func (r *ReserveAssignment) PlacementMode() ReservePlacementMode { return r.input.Mode }

// PlacementCells builds the placement view.
func (r *ReserveAssignment) PlacementCells(dryRun bool) []PlacementCell {
	cells := r.input.Cells()
	result := make([]PlacementCell, 0, len(cells))
	for _, cell := range cells {
		state := r.input.Directory.CellState(cell.CellID)
		if state == nil {
			continue
		}
		reserve := r.input.Directory.PlacementModeOf(cell.CellID) == "reserve"
		general := cell.General != nil && *cell.General && state.Status == SeatFeedStatusLive
		draining := state.Draining != nil && *state.Draining
		var polledAt *int64
		if state.Status == SeatFeedStatusLive {
			polledAt = state.PolledAt
		}
		units := int64(0)
		if state.Units != nil {
			units = *state.Units
		} else if state.ReportedSeats != nil {
			units = *state.ReportedSeats
		}
		bookings := int64(0)
		if state.Bookings != nil {
			bookings = *state.Bookings
		}
		seats := units - bookings
		if seats < 0 {
			seats = 0
		}
		intakePerSec := float64(0)
		intakeTokens := float64(0)
		if state.Intake != nil {
			intakePerSec = state.Intake.PerSec
			intakeTokens = state.Intake.Tokens
		}
		reserveCell := reserve
		if dryRun {
			reserveCell = state.Ceiling != nil
		}
		result = append(result, PlacementCell{
			CellID: cell.CellID, Region: cell.Region, Reserve: reserveCell,
			General: general, Draining: draining, PolledAt: polledAt,
			Seats: seats, Bookings: bookings, Ceiling: state.Ceiling,
			IntakePerSec: intakePerSec, IntakeTokens: intakeTokens,
		})
	}
	return result
}

func (r *ReserveAssignment) hasReserveCells() bool {
	for _, cellID := range r.input.Directory.CellIDs() {
		if r.input.Directory.PlacementModeOf(cellID) == "reserve" {
			return true
		}
	}
	return false
}

// Plan plans one assignment.
func (r *ReserveAssignment) Plan(ctx context.Context, identity AssignmentIdentity, request ReservePlanRequest) (ReservePlan, error) {
	r.flushSummary()
	if r.input.Mode == ReservePlacementOff {
		return ReservePlan{Kind: "database"}, nil
	}
	if r.input.Mode == ReservePlacementDryRun {
		if request.RegionCorrection {
			return ReservePlan{Kind: "database"}, nil
		}
		return ReservePlan{Kind: "database", PlaceFresh: func() (*RelayAssignment, error) {
			return r.dryRun(ctx, identity, request.Region)
		}}, nil
	}
	if !r.hasReserveCells() {
		return ReservePlan{Kind: "database"}, nil
	}
	now := r.now()
	directory := r.input.Directory
	incomplete := r.mapIncomplete(now)
	seats := directory.SeatsOf(identity.UserID, identity.RelayHostID)
	leftList := directory.RecentlyLeftOf(identity.UserID, identity.RelayHostID, now)
	var left *RecentlyLeftSeat
	for index := range leftList {
		if now-leftList[index].At <= ReserveStickyRecentMS {
			value := leftList[index]
			left = &value
		}
	}
	booking := directory.BookingOf(identity.UserID, identity.RelayHostID)
	rowFloor := r.rowFloor(identity, now)
	drainedFrom := r.drainSource(identity, seats, left, booking)
	known := make([]int64, 0, len(seats)+3)
	for _, seat := range seats {
		known = append(known, seat.Epoch)
	}
	if left != nil {
		known = append(known, left.Epoch)
	}
	if booking != nil {
		known = append(known, booking.Epoch)
	}
	if rowFloor != nil {
		known = append(known, *rowFloor)
	}
	var row *ReserveRow
	var readErr error
	leftWrongCell := left != nil && left.CloseCode != nil &&
		*left.CloseCode == int(relaycontract.RelayCloseCodeWrongCell) &&
		!(r.input.DatabaseBusy != nil && r.input.DatabaseBusy())
	if (len(known) == 0 && !request.RegionCorrection) || leftWrongCell {
		if len(known) == 0 {
			row, readErr = r.input.ReadRow(ctx, identity)
		} else {
			row, readErr = withinMs(ctx, func() (*ReserveRow, error) { return r.input.ReadRow(ctx, identity) }, ReserveWrongCellRowReadMS)
		}
		if readErr != nil {
			if len(known) == 0 {
				r.summary.Retries.Database++
				return ReservePlan{Kind: "retry", RetryAfterSeconds: 2, Reason: "database"}, nil
			}
			row = nil
		}
		if row != nil {
			known = append(known, row.AssignmentEpoch)
		}
	}
	epochFloor := int64(0)
	if len(known) > 0 {
		epochFloor = known[0]
		for _, epoch := range known[1:] {
			if epoch > epochFloor {
				epochFloor = epoch
			}
		}
	}
	var lastCellID *string
	if len(seats) > 0 {
		lastCellID = &seats[0].CellID
	} else if left != nil {
		lastCellID = &left.CellID
	} else if row != nil {
		lastCellID = &row.CellID
	}
	if request.Reconnect && request.Preferred && !incomplete && len(known) > 0 {
		floor := int64(0)
		if rowFloor != nil {
			floor = *rowFloor
		}
		rehomed, err := r.rehome(ctx, identity, request.Region, seats, left, epochFloor, floor, now)
		if err != nil {
			return ReservePlan{}, err
		}
		if rehomed != nil {
			return ReservePlan{Kind: "answer", Assignment: rehomed, Lane: "rehome"}, nil
		}
	}
	if request.RegionCorrection {
		if incomplete {
			return ReservePlan{Kind: "database"}, nil
		}
		if len(known) == 0 {
			return ReservePlan{Kind: "database", ReserveSpill: r.reserveSpill(identity, request.Region, epochFloor, seats, drainedFrom)}, nil
		}
		return ReservePlan{
			Kind:          "database",
			RegionReserve: r.regionReserve(identity, request.Region, epochFloor, seats, now, drainedFrom),
			ReserveSpill:  r.reserveSpill(identity, request.Region, epochFloor, seats, drainedFrom),
		}, nil
	}
	if incomplete {
		if lastCellID != nil {
			state := directory.CellState(*lastCellID)
			if state != nil && state.Status == SeatFeedStatusPending {
				r.summary.Retries.MapIncomplete++
				return ReservePlan{Kind: "retry", RetryAfterSeconds: 1, Reason: "map-incomplete"}, nil
			}
		}
		if lastCellID == nil {
			return ReservePlan{Kind: "database", EpochFloor: &epochFloor}, nil
		}
	}
	if request.Reconnect {
		floor := int64(0)
		if rowFloor != nil {
			floor = *rowFloor
		}
		sticky, err := r.stickyFromMemory(ctx, identity, seats, left, now, floor)
		if err != nil {
			return ReservePlan{}, err
		}
		if sticky != nil {
			r.summary.Sticky++
			return ReservePlan{Kind: "answer", Assignment: sticky, Lane: "sticky"}, nil
		}
	}
	placeFresh := func() (*RelayAssignment, error) {
		return r.placeFresh(ctx, identity, request.Region, epochFloor, seats, false, false, drainedFrom)
	}
	regionReserve := r.regionReserve(identity, request.Region, epochFloor, seats, now, drainedFrom)
	var reserveSpill func(ReserveSpillInput) (*RelayAssignment, error)
	if !incomplete {
		reserveSpill = r.reserveSpill(identity, request.Region, epochFloor, seats, drainedFrom)
	}
	lastOnReserve := lastCellID != nil && directory.PlacementModeOf(*lastCellID) == "reserve"
	if !lastOnReserve && (len(seats) > 0 || left != nil || row != nil) {
		return ReservePlan{Kind: "database", EpochFloor: &epochFloor, PlaceFresh: placeFresh, RegionReserve: regionReserve, ReserveSpill: reserveSpill}, nil
	}
	placed, err := placeFresh()
	if err != nil {
		return ReservePlan{}, err
	}
	if placed != nil {
		if drainedFrom != nil {
			r.recordDrainReplaced(identity, *drainedFrom, *placed)
		}
		return ReservePlan{Kind: "answer", Assignment: placed, Lane: "placement"}, nil
	}
	return ReservePlan{Kind: "database", EpochFloor: &epochFloor, RegionReserve: regionReserve, ReserveSpill: reserveSpill}, nil
}

// ReservePlanRequest is the plan request.
type ReservePlanRequest struct {
	Reconnect        bool
	Region           relaycontract.RelayRegion
	RegionCorrection bool
	Preferred        bool
}

func (r *ReserveAssignment) mapIncomplete(now int64) bool {
	return !r.input.Directory.IsComplete() && now-r.input.StartedAt < ReserveStartupGateMS
}

func (r *ReserveAssignment) drainSource(identity AssignmentIdentity, seats []ShadowSeat, left *RecentlyLeftSeat, booking *BookedJoin) *string {
	own, hasOwn := r.ownBookings[hostKeyIdentity(identity)]
	var newest *struct {
		CellID string
		Epoch  int64
		State  string
	}
	consider := func(cellID string, epoch int64, state string) {
		if newest == nil || epoch > newest.Epoch {
			newest = &struct {
				CellID string
				Epoch  int64
				State  string
			}{cellID, epoch, state}
		}
	}
	for _, seat := range seats {
		consider(seat.CellID, seat.Epoch, seat.State)
	}
	if left != nil {
		consider(left.CellID, left.Epoch, "")
	}
	if booking != nil {
		consider(booking.CellID, booking.Epoch, "")
	}
	if hasOwn {
		consider(own.cellID, own.epoch, "")
	}
	if newest == nil {
		return nil
	}
	drained := newest.State == "drain-only"
	if state := r.input.Directory.CellState(newest.CellID); state != nil && state.Draining != nil && *state.Draining {
		drained = true
	}
	if !drained {
		return nil
	}
	return &newest.CellID
}

func (r *ReserveAssignment) recordDrainReplaced(identity AssignmentIdentity, fromCellID string, placed RelayAssignment) {
	var incarnation *string
	if state := r.input.Directory.CellState(fromCellID); state != nil {
		incarnation = state.Incarnation
	}
	counted, present := r.drainCounted[fromCellID]
	if !present || !sameOptionalString(counted.incarnation, incarnation) {
		counted = reserveDrainCounted{incarnation: incarnation, hosts: make(map[string]bool)}
		r.drainCounted[fromCellID] = counted
	}
	key := hostKeyIdentity(identity)
	if counted.hosts[key] {
		return
	}
	counted.hosts[key] = true
	r.summary.DrainReplaced[fromCellID]++
	line, _ := json.Marshal(map[string]any{
		"event":      "orca_relay_reserve_drain_replaced",
		"fromCellId": fromCellID,
		"toCellId":   placed.CellID,
		"region":     regionString(placed.Region),
	})
	r.log(string(line))
}

// CellStatus returns the reserve-aware cell-status view.
func (r *ReserveAssignment) CellStatus(cellID string, runtimeIncarnation *string) (ReserveCellStatus, *ReserveCellStatusUnavailable) {
	now := r.now()
	if r.input.Mode != ReservePlacementOn {
		reason := ReserveStatusPlacementOff
		return ReserveCellStatus{}, &reason
	}
	if r.mapIncomplete(now) {
		reason := ReserveStatusMapIncomplete
		return ReserveCellStatus{}, &reason
	}
	directory := r.input.Directory
	state := directory.CellState(cellID)
	var placement *PlacementCell
	for _, cell := range r.PlacementCells(false) {
		if cell.CellID == cellID {
			value := cell
			placement = &value
			break
		}
	}
	if state == nil || placement == nil || state.Status == SeatFeedStatusNoFeed ||
		state.Incarnation == nil || state.PolledAt == nil || state.Draining == nil ||
		state.ReportedSeats == nil || state.ReportedControls == nil {
		reason := ReserveStatusNoFeed
		return ReserveCellStatus{}, &reason
	}
	if runtimeIncarnation == nil || *state.Incarnation != *runtimeIncarnation {
		reason := ReserveStatusIncarnationMismatch
		return ReserveCellStatus{}, &reason
	}
	var intakePerSec *float64
	if state.Intake != nil {
		value := state.Intake.PerSec
		intakePerSec = &value
	}
	var free *int64
	if state.Ceiling != nil {
		value := r.input.Placer.Free(*placement)
		free = &value
	}
	return ReserveCellStatus{
		AdmitMode:    directory.PlacementModeOf(cellID),
		FeedStatus:   string(state.Status),
		PolledAgeMs:  now - *state.PolledAt,
		Incarnation:  *state.Incarnation,
		Draining:     *state.Draining,
		Controls:     *state.ReportedControls,
		Seats:        *state.ReportedSeats,
		Bookings:     state.Bookings,
		Units:        state.Units,
		Ceiling:      state.Ceiling,
		IntakePerSec: intakePerSec,
		Free:         free,
	}, nil
}

func (r *ReserveAssignment) regionReserve(identity AssignmentIdentity, region relaycontract.RelayRegion, epochFloor int64, seats []ShadowSeat, now int64, drainedFrom *string) func() (*RelayAssignment, error) {
	hasRoom := false
	for _, cell := range r.PlacementCells(false) {
		if r.input.Placer.IsCandidate(cell, region, now) && r.input.Placer.HasSeat(cell) {
			hasRoom = true
			break
		}
	}
	if !hasRoom {
		return nil
	}
	return func() (*RelayAssignment, error) {
		placed, err := r.placeFresh(context.Background(), identity, region, epochFloor, seats, true, false, drainedFrom)
		if err != nil {
			return nil, err
		}
		if placed != nil {
			r.summary.RegionKept++
		}
		return placed, nil
	}
}

func (r *ReserveAssignment) reserveSpill(identity AssignmentIdentity, region relaycontract.RelayRegion, epochFloor int64, seats []ShadowSeat, drainedFrom *string) func(ReserveSpillInput) (*RelayAssignment, error) {
	return func(input ReserveSpillInput) (*RelayAssignment, error) {
		floor := epochFloor
		if input.RowEpoch > floor {
			floor = input.RowEpoch
		}
		now := r.now()
		var paced *ReservePaceError
		targets := []relaycontract.RelayRegion{region}
		for _, other := range relaycontract.RELAY_REGIONS {
			if other != region {
				targets = append(targets, other)
			}
		}
		for _, target := range targets {
			if input.SkipOwnRegion && target == region {
				continue
			}
			hasRoom := false
			for _, cell := range r.PlacementCells(false) {
				if r.input.Placer.IsCandidate(cell, target, now) && r.input.Placer.HasSeat(cell) {
					hasRoom = true
					break
				}
			}
			if !hasRoom {
				continue
			}
			placed, err := r.placeFresh(context.Background(), identity, target, floor, seats, true, true, drainedFrom)
			if err != nil {
				var paceError *ReservePaceError
				if !asReservePaceError(err, &paceError) {
					return nil, err
				}
				if paced == nil || paceError.RetryAfterSeconds < paced.RetryAfterSeconds {
					paced = paceError
				}
				continue
			}
			if placed != nil {
				r.recordSpill(region, target)
				return placed, nil
			}
		}
		if paced != nil {
			r.summary.Retries.Paced++
			return nil, paced
		}
		return nil, nil
	}
}

func (r *ReserveAssignment) recordSpill(fromRegion, toRegion relaycontract.RelayRegion) {
	r.summary.Spill++
	key := string(fromRegion) + ">" + string(toRegion)
	r.summary.Spills[key]++
}

type stickyCandidate struct {
	Candidate struct {
		CellID      string
		Epoch       int64
		Incarnation *string
		Seated      bool
		JoinedAt    int64
	}
	Cell      SeatFeedCell
	State     *SeatFeedCellState
	Placement PlacementCell
}

var noRejoinCloseCodes = map[int]bool{
	int(relaycontract.RelayCloseCodeDraining):  true,
	int(relaycontract.RelayCloseCodeWrongCell): true,
}

func (r *ReserveAssignment) stickyCandidates(seats []ShadowSeat, left *RecentlyLeftSeat, now int64, rowFloor int64) []stickyCandidate {
	newest := int64(0)
	for _, seat := range seats {
		if seat.Epoch > newest {
			newest = seat.Epoch
		}
	}
	if left != nil && left.Epoch > newest {
		newest = left.Epoch
	}
	if newest <= rowFloor {
		return nil
	}
	type candidate struct {
		CellID      string
		Epoch       int64
		Incarnation *string
		Seated      bool
		JoinedAt    int64
	}
	candidates := make([]candidate, 0)
	for _, seat := range seats {
		if seat.State == "active" {
			candidates = append(candidates, candidate{seat.CellID, seat.Epoch, seat.Incarnation, true, seat.JoinedAt})
		}
	}
	if left != nil && (left.CloseCode == nil || !noRejoinCloseCodes[*left.CloseCode]) {
		candidates = append(candidates, candidate{left.CellID, left.Epoch, left.Incarnation, false, -1})
	}
	filtered := make([]candidate, 0, len(candidates))
	for _, value := range candidates {
		if value.Epoch == newest {
			filtered = append(filtered, value)
		}
	}
	sort.SliceStable(filtered, func(leftIndex, rightIndex int) bool {
		return filtered[leftIndex].JoinedAt > filtered[rightIndex].JoinedAt
	})
	result := make([]stickyCandidate, 0, len(filtered))
	cells := r.input.Cells()
	for _, value := range filtered {
		var cell *SeatFeedCell
		for index := range cells {
			if cells[index].CellID == value.CellID {
				copy := cells[index]
				cell = &copy
				break
			}
		}
		state := r.input.Directory.CellState(value.CellID)
		var placement *PlacementCell
		for _, entry := range r.PlacementCells(false) {
			if entry.CellID == value.CellID {
				copy := entry
				placement = &copy
				break
			}
		}
		if cell == nil || state == nil || placement == nil ||
			!r.input.Placer.IsCandidate(*placement, cell.Region, now) {
			continue
		}
		if !value.Seated && !r.input.Placer.HasSeat(*placement) {
			continue
		}
		result = append(result, stickyCandidate{
			Candidate: struct {
				CellID      string
				Epoch       int64
				Incarnation *string
				Seated      bool
				JoinedAt    int64
			}{value.CellID, value.Epoch, value.Incarnation, value.Seated, value.JoinedAt},
			Cell: *cell, State: state, Placement: *placement,
		})
	}
	return result
}

func (r *ReserveAssignment) rehome(ctx context.Context, identity AssignmentIdentity, region relaycontract.RelayRegion, seats []ShadowSeat, left *RecentlyLeftSeat, epochFloor, rowFloor, now int64) (*RelayAssignment, error) {
	rehome := r.input.Rehome
	if rehome == nil || !rehome.Enabled() {
		return nil, nil
	}
	candidates := r.stickyCandidates(seats, left, now, rowFloor)
	if len(candidates) == 0 {
		return nil, nil
	}
	source := candidates[0]
	if !source.Placement.Reserve || source.Cell.Region == region {
		return nil, nil
	}
	regionOf := func(cellID string) *relaycontract.RelayRegion {
		for _, cell := range r.input.Cells() {
			if cell.CellID == cellID {
				value := cell.Region
				return &value
			}
		}
		return nil
	}
	leaves := make([]ReserveLeave, 0)
	for _, leave := range r.input.Directory.RecentlyLeftOf(identity.UserID, identity.RelayHostID, now) {
		closeCode := leave.CloseCode
		leaves = append(leaves, ReserveLeave{Region: regionOf(leave.CellID), CloseCode: closeCode, At: leave.At})
	}
	sourceControls := int64(0)
	if source.State.ReportedControls != nil {
		sourceControls = *source.State.ReportedControls
	}
	skip := rehome.Admit(ReserveRehomeAdmitInput{
		Identity: identity, SourceCellID: source.Cell.CellID,
		SourceControls: sourceControls, Leaves: leaves,
		Target: r.targetRoom(region, now), Now: now,
	})
	record := r.rehomeRecord(source.Cell.Region, region)
	if skip != nil {
		record.SkippedByRule[*skip]++
		return nil, nil
	}
	var placed *RelayAssignment
	var err error
	placed, err = r.placeFresh(ctx, identity, region, epochFloor, seats, true, true, nil)
	if err != nil {
		var paceError *ReservePaceError
		if !asReservePaceError(err, &paceError) {
			return nil, err
		}
		placed = nil
	}
	if placed == nil {
		rehome.Refund(source.Cell.CellID)
		record.SkippedByRule[RehomeSkipNotPlaced]++
		return nil, nil
	}
	rehome.RecordMoved(identity, now)
	record.Count++
	return placed, nil
}

func (r *ReserveAssignment) targetRoom(region relaycontract.RelayRegion, now int64) RehomeTargetRoom {
	var room RehomeTargetRoom
	for _, cell := range r.PlacementCells(false) {
		if !r.input.Placer.IsCandidate(cell, region, now) {
			continue
		}
		room.Free += r.input.Placer.Free(cell)
		if cell.Ceiling != nil {
			room.Ceiling += *cell.Ceiling
		}
		if r.input.Placer.HasSeat(cell) && r.input.Placer.HasBudget(cell, now) {
			room.Bookable = true
		}
	}
	return room
}

func (r *ReserveAssignment) rehomeRecord(fromRegion, toRegion relaycontract.RelayRegion) *reserveRehomeRecord {
	key := string(fromRegion) + ">" + string(toRegion)
	record, present := r.summary.Rehomes[key]
	if !present {
		record = &reserveRehomeRecord{SkippedByRule: make(map[RehomeSkip]int64)}
		r.summary.Rehomes[key] = record
	}
	return record
}

func (r *ReserveAssignment) stickyFromMemory(ctx context.Context, identity AssignmentIdentity, seats []ShadowSeat, left *RecentlyLeftSeat, now int64, rowFloor int64) (*RelayAssignment, error) {
	for _, candidate := range r.stickyCandidates(seats, left, now, rowFloor) {
		if candidate.Candidate.Incarnation != nil && candidate.State.Incarnation != nil &&
			*candidate.Candidate.Incarnation != *candidate.State.Incarnation {
			answer, err := r.input.Client.Reserve(ctx, candidate.Cell, CellReserveItem{
				UserID: identity.UserID, RelayHostID: identity.RelayHostID,
				Epoch: candidate.Candidate.Epoch, TTLMs: CellReserveTTLMS, Sticky: true,
			}, false)
			if err != nil {
				return nil, err
			}
			r.summary.StickyReserves++
			if answer.Outcome != "ok" {
				continue
			}
		}
		region := candidate.Cell.Region
		return &RelayAssignment{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			CellID: candidate.Cell.CellID, CellURL: candidate.Cell.CellURL,
			AssignmentEpoch: candidate.Candidate.Epoch,
			LeaseExpiresAt:  now + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs,
			Region:          &region,
		}, nil
	}
	return nil, nil
}

func (r *ReserveAssignment) placeFresh(ctx context.Context, identity AssignmentIdentity, region relaycontract.RelayRegion, epochFloor int64, seats []ShadowSeat, regionFull, spill bool, drainedFrom *string) (*RelayAssignment, error) {
	placements := r.PlacementCells(false)
	if !regionFull && r.random() >= r.input.Placer.ReservePoolShare(placements, region) {
		return nil, nil
	}
	regions := []relaycontract.RelayRegion{region}
	if !(regionFull || region == relaycontract.RELAY_DEFAULT_REGION) {
		regions = append(regions, relaycontract.RELAY_DEFAULT_REGION)
	}
	for _, target := range regions {
		result, err := r.input.Placer.Place(placements, target, MintEpoch([]int64{epochFloor}), func(cellID string, epoch int64) (ReserveAttempt, error) {
			var cell *SeatFeedCell
			for _, entry := range r.input.Cells() {
				if entry.CellID == cellID {
					copy := entry
					cell = &copy
					break
				}
			}
			if cell == nil {
				return ReserveAttempt{Outcome: "unreachable"}, nil
			}
			answer, err := r.input.Client.Reserve(ctx, *cell, CellReserveItem{
				UserID: identity.UserID, RelayHostID: identity.RelayHostID,
				Epoch: epoch, TTLMs: CellReserveTTLMS,
			}, false)
			if err != nil {
				return ReserveAttempt{}, err
			}
			r.summary.Outcomes[answer.Outcome]++
			return answer, nil
		}, regionFull)
		if err != nil {
			return nil, err
		}
		r.summary.Calls += int64(result.Calls)
		if result.Kind == "placed" {
			r.summary.Placed++
			r.rememberOwnBooking(identity, result.CellID, result.Epoch)
			r.supersede(identity, seats, result.CellID, result.Epoch)
			var cell *SeatFeedCell
			for _, entry := range r.input.Cells() {
				if entry.CellID == result.CellID {
					copy := entry
					cell = &copy
					break
				}
			}
			if cell == nil {
				return nil, nil
			}
			regionValue := cell.Region
			return &RelayAssignment{
				UserID: identity.UserID, RelayHostID: identity.RelayHostID,
				CellID: cell.CellID, CellURL: cell.CellURL,
				AssignmentEpoch: result.Epoch,
				LeaseExpiresAt:  r.now() + relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs,
				Region:          &regionValue,
			}, nil
		}
		if result.Kind == "pace" {
			if !spill {
				r.summary.Retries.Paced++
			}
			return nil, &ReservePaceError{RetryAfterSeconds: result.RetryAfterSeconds, Drained: drainedFrom != nil}
		}
		hasDatabaseCells := false
		for _, cell := range placements {
			if !cell.Reserve && cell.Region == target && cell.General && !cell.Draining {
				hasDatabaseCells = true
				break
			}
		}
		if hasDatabaseCells {
			break
		}
	}
	if !spill {
		r.summary.Database++
	}
	return nil, nil
}

func (r *ReserveAssignment) dryRun(ctx context.Context, identity AssignmentIdentity, region relaycontract.RelayRegion) (*RelayAssignment, error) {
	placements := r.PlacementCells(true)
	cell := r.input.Placer.Pick(placements, region, map[string]bool{})
	if cell == nil {
		return nil, nil
	}
	var target *SeatFeedCell
	for _, entry := range r.input.Cells() {
		if entry.CellID == cell.CellID {
			copy := entry
			target = &copy
			break
		}
	}
	if target == nil {
		return nil, nil
	}
	freeShare := float64(0)
	if cell.Ceiling != nil {
		freeShare = float64(r.input.Placer.Free(*cell)) / float64(*cell.Ceiling)
	}
	startedAt := time.Now()
	go func() {
		answer, err := r.input.Client.Reserve(context.Background(), *target, CellReserveItem{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			Epoch: 1, TTLMs: CellReserveTTLMS,
		}, true)
		if err != nil {
			return
		}
		elapsedMs := float64(time.Since(startedAt)) / float64(time.Millisecond)
		dryRun := &r.summary.DryRun
		dryRun.Outcomes[answer.Outcome]++
		dryRun.LatenciesMs = append(dryRun.LatenciesMs, elapsedMs)
		perCell, present := dryRun.Cells[cell.CellID]
		if !present {
			perCell = &reserveDryRunCellSummary{Outcomes: make(map[string]int64)}
			dryRun.Cells[cell.CellID] = perCell
		}
		perCell.Outcomes[answer.Outcome]++
		if answer.Outcome == "full" {
			if freeShare > ReserveDryRunRoomBound {
				perCell.FullWithRoom++
			}
			if perCell.MinFullFreeShare == nil || freeShare < *perCell.MinFullFreeShare {
				perCell.MinFullFreeShare = &freeShare
			}
		}
	}()
	return nil, nil
}

// RowEpochFloor reports the reconcile-taught floor.
func (r *ReserveAssignment) RowEpochFloor(identity AssignmentIdentity) int64 {
	floor := r.rowFloor(identity, r.now())
	if floor == nil {
		return 0
	}
	return *floor
}

// RaiseEpochFloor records a reconcile-demoted row.
func (r *ReserveAssignment) RaiseEpochFloor(identity AssignmentIdentity, epoch int64) {
	key := hostKeyIdentity(identity)
	current, present := r.rowFloors[key]
	delete(r.rowFloors, key)
	value := epoch
	if present && current.epoch > value {
		value = current.epoch
	}
	r.rowFloors[key] = reserveRowFloor{epoch: value, expiresAt: r.now() + ReserveRowFloorTTLMS}
	if len(r.rowFloors) > reserveRowFloorMax {
		for oldest := range r.rowFloors {
			delete(r.rowFloors, oldest)
			break
		}
	}
}

func (r *ReserveAssignment) rememberOwnBooking(identity AssignmentIdentity, cellID string, epoch int64) {
	key := hostKeyIdentity(identity)
	delete(r.ownBookings, key)
	r.ownBookings[key] = reserveOwnBooking{cellID: cellID, epoch: epoch}
	if len(r.ownBookings) > ownBookingsMax {
		for oldest := range r.ownBookings {
			delete(r.ownBookings, oldest)
			break
		}
	}
}

func (r *ReserveAssignment) rowFloor(identity AssignmentIdentity, now int64) *int64 {
	key := hostKeyIdentity(identity)
	floor, present := r.rowFloors[key]
	if !present {
		return nil
	}
	if floor.expiresAt > now {
		return &floor.epoch
	}
	delete(r.rowFloors, key)
	return nil
}

// DemoteSeat fires a demote request.
func (r *ReserveAssignment) DemoteSeat(seat DemotedSeat, via DemoteVia) bool {
	var cell *SeatFeedCell
	for _, entry := range r.input.Cells() {
		if entry.CellID == seat.CellID {
			copy := entry
			cell = &copy
			break
		}
	}
	if cell == nil {
		return false
	}
	go func() {
		outcome, err := r.input.Client.Demote(context.Background(), *cell, DemoteRequest{
			V: 1, UserID: seat.UserID, RelayHostID: seat.RelayHostID,
			Epoch: seat.Epoch, JoinedAt: seat.JoinedAt,
		})
		if err != nil {
			warnLine("[orca-relay] reserve demote outcome not recorded")
			return
		}
		r.settleDemote(seat, via, outcome)
	}()
	return true
}

// DemoteVia identifies who demoted the seat.
type DemoteVia string

const (
	DemoteViaReconcile DemoteVia = "reconcile"
	DemoteViaPlacement DemoteVia = "placement"
	DemoteViaFeed      DemoteVia = "feed"
)

func (r *ReserveAssignment) settleDemote(seat DemotedSeat, via DemoteVia, outcome string) {
	if outcome == "" {
		outcome = "unreachable"
	}
	line, _ := json.Marshal(map[string]any{
		"event":             "orca_relay_reserve_demote_outcome",
		"via":               string(via),
		"cellId":            seat.CellID,
		"epoch":             seat.Epoch,
		"relayHostIdDigest": RelayHostLogDigest(seat.RelayHostID),
		"outcome":           outcome,
	})
	r.log(string(line))
}

func (r *ReserveAssignment) supersede(identity AssignmentIdentity, seats []ShadowSeat, cellID string, epoch int64) {
	for _, seat := range seats {
		if seat.CellID == cellID || seat.Epoch >= epoch {
			continue
		}
		if r.input.Directory.AdmitModeOf(seat.CellID) != "reserve" {
			continue
		}
		r.demoteSuperseded(DemotedSeat{
			UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			CellID: seat.CellID, Epoch: seat.Epoch, JoinedAt: seat.JoinedAt,
		}, cellID, DemoteViaPlacement)
	}
}

// SupersedeOutranked demotes a feed-reported outranked seat.
func (r *ReserveAssignment) SupersedeOutranked(seat OutrankedSeat) {
	r.demoteSuperseded(DemotedSeat{
		UserID: seat.UserID, RelayHostID: seat.RelayHostID,
		CellID: seat.CellID, Epoch: seat.Epoch, JoinedAt: seat.JoinedAt,
	}, seat.ByCellID, DemoteViaFeed)
}

func (r *ReserveAssignment) demoteSuperseded(seat DemotedSeat, toCellID string, via DemoteVia) {
	if !r.DemoteSeat(seat, via) {
		return
	}
	r.summary.Supersedes++
	line, _ := json.Marshal(map[string]any{
		"event":             "orca_relay_reserve_supersede",
		"relayHostIdDigest": RelayHostLogDigest(seat.RelayHostID),
		"fromCellId":        seat.CellID,
		"toCellId":          toCellID,
		"via":               string(via),
	})
	r.log(string(line))
}

func (r *ReserveAssignment) flushSummary() {
	now := r.now()
	if now-r.summaryAt < reservePlacementSummaryMS {
		return
	}
	r.summaryAt = now
	for cellID, counted := range r.drainCounted {
		state := r.input.Directory.CellState(cellID)
		if state == nil || (state.Draining != nil && !*state.Draining) || !sameOptionalString(state.Incarnation, counted.incarnation) {
			delete(r.drainCounted, cellID)
		}
	}
	latencies := append([]float64{}, r.summary.DryRun.LatenciesMs...)
	sort.Float64s(latencies)
	percentile := func(share float64) *int64 {
		if len(latencies) == 0 {
			return nil
		}
		index := int(math.Min(float64(len(latencies)-1), math.Floor(share*float64(len(latencies)))))
		value := int64(math.Round(latencies[index]))
		return &value
	}
	payload := map[string]any{
		"event":          "orca_relay_reserve_placement_summary",
		"mode":           string(r.input.Mode),
		"sticky":         r.summary.Sticky,
		"stickyReserves": r.summary.StickyReserves,
		"placed":         r.summary.Placed,
		"regionKept":     r.summary.RegionKept,
		"spill":          r.summary.Spill,
		"calls":          r.summary.Calls,
		"database":       r.summary.Database,
		"supersedes":     r.summary.Supersedes,
		"drainReplaced":  r.summary.DrainReplaced,
		"outcomes":       r.summary.Outcomes,
		"retries":        r.summary.Retries,
		"dryRun": map[string]any{
			"outcomes": r.summary.DryRun.Outcomes,
			"count":    len(latencies),
			"p50Ms":    percentile(0.5),
			"p99Ms":    percentile(0.99),
			"cells":    r.summary.DryRun.Cells,
		},
	}
	line, _ := json.Marshal(payload)
	r.log(string(line))
	for key, count := range r.summary.Spills {
		from, to := splitRegionPair(key)
		line, _ := json.Marshal(map[string]any{"event": "orca_relay_reserve_spill", "fromRegion": from, "toRegion": to, "count": count})
		r.log(string(line))
	}
	for key, record := range r.summary.Rehomes {
		from, to := splitRegionPair(key)
		line, _ := json.Marshal(map[string]any{"event": "orca_relay_reserve_rehome", "fromRegion": from, "toRegion": to, "count": record.Count, "skippedByRule": record.SkippedByRule})
		r.log(string(line))
	}
	r.summary = emptyReservePlacementSummary()
}

type reserveRehomeRecord struct {
	Count         int64                `json:"count"`
	SkippedByRule map[RehomeSkip]int64 `json:"skippedByRule"`
}

type reservePlacementRetries struct {
	MapIncomplete int64 `json:"mapIncomplete"`
	Database      int64 `json:"database"`
	Paced         int64 `json:"paced"`
}

type reserveDryRunCellSummary struct {
	Outcomes         map[string]int64 `json:"outcomes"`
	FullWithRoom     int64            `json:"fullWithRoom"`
	MinFullFreeShare *float64         `json:"minFullFreeShare"`
}

type reserveDryRunSummary struct {
	Outcomes    map[string]int64                     `json:"outcomes"`
	LatenciesMs []float64                            `json:"-"`
	Cells       map[string]*reserveDryRunCellSummary `json:"cells"`
}

type reservePlacementSummary struct {
	Sticky         int64
	StickyReserves int64
	Placed         int64
	RegionKept     int64
	Spill          int64
	Spills         map[string]int64
	Rehomes        map[string]*reserveRehomeRecord
	Calls          int64
	Database       int64
	Supersedes     int64
	DrainReplaced  map[string]int64
	Outcomes       map[string]int64
	Retries        reservePlacementRetries
	DryRun         reserveDryRunSummary
}

func emptyReservePlacementSummary() reservePlacementSummary {
	return reservePlacementSummary{
		Spills:        make(map[string]int64),
		Rehomes:       make(map[string]*reserveRehomeRecord),
		DrainReplaced: make(map[string]int64),
		Outcomes:      make(map[string]int64),
		DryRun: reserveDryRunSummary{
			Outcomes: make(map[string]int64),
			Cells:    make(map[string]*reserveDryRunCellSummary),
		},
	}
}

func splitRegionPair(key string) (string, string) {
	parts := strings.SplitN(key, ">", 2)
	if len(parts) < 2 {
		return key, ""
	}
	return parts[0], parts[1]
}

func regionString(region *relaycontract.RelayRegion) any {
	if region == nil {
		return nil
	}
	return string(*region)
}

func sameOptionalString(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func asReservePaceError(err error, target **ReservePaceError) bool {
	if pace, ok := err.(*ReservePaceError); ok {
		*target = pace
		return true
	}
	return false
}

func withinMs(ctx context.Context, read func() (*ReserveRow, error), ms int64) (*ReserveRow, error) {
	type result struct {
		row *ReserveRow
		err error
	}
	done := make(chan result, 1)
	go func() {
		row, err := read()
		done <- result{row, err}
	}()
	timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer timer.Stop()
	select {
	case value := <-done:
		return value.row, value.err
	case <-timer.C:
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
