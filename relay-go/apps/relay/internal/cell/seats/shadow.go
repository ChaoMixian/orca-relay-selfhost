package seats

// Port of cloud/apps/relay/src/cell/seats/shadow-seat-directory.ts.

import (
	"container/list"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
)

const (
	SHADOW_SEAT_POLL_MS                 int64 = 1_000
	SHADOW_SEAT_POLL_TIMEOUT_MS         int64 = 2_000
	SHADOW_SEAT_CELL_LIST_REFRESH_MS    int64 = 30_000
	SHADOW_SEAT_RECENTLY_LEFT_TTL_MS    int64 = 24 * 60 * 60 * 1_000
	SHADOW_SEAT_RECENTLY_LEFT_MAX_HOSTS       = 100_000
	// SHADOW_SEAT_OUTRANK_SKEW_MS: cells stamp joinedAt by their own clocks: a
	// later join must clear this to outrank across cells.
	SHADOW_SEAT_OUTRANK_SKEW_MS   int64 = 1_000
	shadowSeatOutrankedReportsMax       = 100_000

	recentlyLeftPerHost   = 4
	identityTokenReuseMs  = 10 * 60_000
	summaryIntervalMs     = 60_000
	withheldLogIntervalMs = 60_000
	cellListRetryBaseMs   = 1_000
	maxPagesPerPoll       = 5
)

// SeatVersion is the epoch/joinedAt pair seat ordering compares.
type SeatVersion struct {
	Epoch    int64
	JoinedAt int64
}

// SeatOutranks reports whether a newer-epoch join outranks an older seat.
func SeatOutranks(newer, seat SeatVersion) bool {
	return newer.Epoch > seat.Epoch && newer.JoinedAt > seat.JoinedAt+SHADOW_SEAT_OUTRANK_SKEW_MS
}

// SeatFeedResponse is one leniently parsed feed page.
type SeatFeedResponse struct {
	V                  int64
	CellID             string
	Incarnation        string
	Seq                int64
	At                 int64
	Draining           *bool
	Counts             *SeatFeedCounts
	Intake             *SeatFeedIntake
	FlagsApplied       *SeatFeedFlagsApplied
	AdmitModeEffective string
	AdmitModeRaw       string
	Changes            []CellSeatChange
	More               bool
	Full               []SeatFeedSeat
	RecentlyLeft       []RecentlyLeftCellSeat
}

// SeatFeedCounts is the feed's count object.
type SeatFeedCounts struct {
	Seats    *int64
	Controls *int64
	Bookings *int64
	Units    *int64
	Ceiling  *int64
}

// SeatFeedIntake is the feed's token bucket.
type SeatFeedIntake struct {
	PerSec float64
	Burst  float64
	Tokens float64
}

// SeatFeedFlagsApplied is the applied switch object.
type SeatFeedFlagsApplied struct {
	Generation any
	Flags      map[string]any
}

// SeatFeedSeat is one full-snapshot seat.
type SeatFeedSeat struct {
	UserID      string
	RelayHostID string
	Epoch       int64
	Generation  int64
	State       string
	JoinedAt    int64
}

// SeatFeedCell is one cell list row.
type SeatFeedCell struct {
	CellID  string
	CellURL string
	Region  string
	// HeartbeatExpiresAt is when placement's liveness rule stops calling this
	// cell live; nil when not ready.
	HeartbeatExpiresAt *int64
	// RequiredForComplete: live, with capacity, and not roll-isolated.
	RequiredForComplete bool
	// Incarnation is relay_cell_runtime's: a new one means the process that
	// reported its switches is gone.
	Incarnation *string
	// General: admission state general and not roll-isolated.
	General bool
	// CapacityRequests is zero for a row that can hold no host.
	CapacityRequests *int64
}

// ShadowSeat is one seat in the mirror.
type ShadowSeat struct {
	CellID     string
	Epoch      int64
	Generation int64
	// State is active or drain-only; a newer cell may report other states.
	State       string
	JoinedAt    int64
	ObservedAt  int64
	Incarnation *string
}

// RecentlyLeftSeat is one leaver remembered by the mirror.
type RecentlyLeftSeat struct {
	CellID      string
	Epoch       int64
	Generation  int64
	Incarnation *string
	CloseCode   *int64
	// Resync is a full resync that dropped the seat, so no close code was seen.
	Resync bool
	At     int64
}

// SeatFeedCellStatus is one mirror cell status.
type SeatFeedCellStatus string

const (
	SeatFeedCellPending      SeatFeedCellStatus = "pending"
	SeatFeedCellLive         SeatFeedCellStatus = "live"
	SeatFeedCellUnverifiable SeatFeedCellStatus = "unverifiable"
	SeatFeedCellNoFeed       SeatFeedCellStatus = "no-feed"
)

// SeatFeedCellState is one cell's reported state.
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
	FlagsApplied       *SeatFeedFlagsApplied
	FlagsIncarnation   *string
	AdmitModeEffective string
	AdmitModeRaw       string
	PolledAt           *int64
	Bookings           *int64
	Units              *int64
	Ceiling            *int64
	Intake             *SeatFeedIntake
}

// BookedJoin is a join a booking admitted.
type BookedJoin struct {
	CellID      string
	UserID      string
	RelayHostID string
	Epoch       int64
	Generation  int64
	JoinedAt    int64
	ReservedBy  string
}

// OutrankedSeat is a reserve seat behind a later, newer-epoch join elsewhere.
type OutrankedSeat struct {
	CellID      string
	UserID      string
	RelayHostID string
	Epoch       int64
	JoinedAt    int64
	ByCellID    string
}

// HeartbeatSnapshot is the cell list's liveness view.
type HeartbeatSnapshot struct {
	ReadAt    int64
	ExpiresAt map[string]int64
}

type shadowCellCursor struct {
	state SeatFeedCellState
	seats *orderedMap[*ShadowSeat]
}

// ShadowSeatDirectory mirrors cell seat feeds.
type ShadowSeatDirectory struct {
	cells          *orderedMap[*shadowCellCursor]
	hosts          map[string]*orderedMap[*ShadowSeat]
	recentlyLeft   *orderedMap[[]RecentlyLeftSeat]
	required       map[string]struct{}
	heartbeats     *HeartbeatSnapshot
	databaseEpochs *orderedMap[DatabaseEpoch]
	bookings       *orderedMap[bookingEpoch]

	OnBookedJoin func(BookedJoin)
	OnOutranked  func(OutrankedSeat)

	joinedSinceApply  map[string]struct{}
	reportedOutranked *orderedMap[struct{}]
}

// DatabaseEpoch is the newest database epoch this director has seen for a host.
type DatabaseEpoch struct {
	Epoch       int64
	FirstSeenAt int64
}

// BookingRecord is the newest booking any cell reported for a host.
type BookingRecord struct {
	CellID string
	Epoch  int64
}

type bookingEpoch struct {
	cellID string
	epoch  int64
	at     int64
}

// NewShadowSeatDirectory constructs an empty mirror.
func NewShadowSeatDirectory() *ShadowSeatDirectory {
	return &ShadowSeatDirectory{
		cells:             newOrderedMap[*shadowCellCursor](),
		hosts:             make(map[string]*orderedMap[*ShadowSeat]),
		recentlyLeft:      newOrderedMap[[]RecentlyLeftSeat](),
		required:          make(map[string]struct{}),
		databaseEpochs:    newOrderedMap[DatabaseEpoch](),
		bookings:          newOrderedMap[bookingEpoch](),
		joinedSinceApply:  make(map[string]struct{}),
		reportedOutranked: newOrderedMap[struct{}](),
	}
}

func hostKey(userID, relayHostID string) string {
	return userID + "\x00" + relayHostID
}

func parseHostKey(key string) (userID, relayHostID string) {
	index := strings.IndexByte(key, 0)
	if index < 0 {
		return key, ""
	}
	return key[:index], key[index+1:]
}

// SetCells forgets cells no longer listed and starts new ones pending.
// required defaults to every listed cell.
func (d *ShadowSeatDirectory) SetCells(cellIDs []string, required []string, heartbeats *HeartbeatSnapshot) {
	wanted := make(map[string]struct{}, len(cellIDs))
	for _, cellID := range cellIDs {
		wanted[cellID] = struct{}{}
	}
	if required == nil {
		required = cellIDs
	}
	d.required = make(map[string]struct{})
	for _, cellID := range required {
		if _, present := wanted[cellID]; present {
			d.required[cellID] = struct{}{}
		}
	}
	d.heartbeats = heartbeats
	for _, cellID := range d.cells.Keys() {
		if _, present := wanted[cellID]; present {
			continue
		}
		cursor := d.cells.Get(cellID)
		for _, key := range cursor.seats.Keys() {
			d.unindex(key, cellID)
		}
		d.cells.Delete(cellID)
	}
	for _, cellID := range cellIDs {
		if !d.cells.Has(cellID) {
			d.cells.Set(cellID, &shadowCellCursor{
				state: SeatFeedCellState{CellID: cellID, Status: SeatFeedCellPending},
				seats: newOrderedMap[*ShadowSeat](),
			})
		}
	}
}

// Since returns the `since` cursor for the next poll, or false for a full
// snapshot.
func (d *ShadowSeatDirectory) Since(cellID string) (string, bool) {
	cursor := d.cells.Get(cellID)
	if cursor == nil || cursor.state.Incarnation == nil || cursor.state.Seq == nil {
		return "", false
	}
	return *cursor.state.Incarnation + ":" + strconv.FormatInt(*cursor.state.Seq, 10), true
}

// Apply applies one feed response. polledAt is when the request left; the reply
// holds every change before it.
func (d *ShadowSeatDirectory) Apply(cellID string, response SeatFeedResponse, now int64, polledAt int64) {
	d.applyResponse(cellID, response, now, polledAt)
	d.reportOutranked()
}

func (d *ShadowSeatDirectory) applyResponse(cellID string, response SeatFeedResponse, now, polledAt int64) {
	cursor := d.cells.Get(cellID)
	if cursor == nil {
		return
	}
	if response.CellID != cellID {
		d.Fail(cellID, "cell_id_mismatch")
		return
	}
	seq := response.Seq
	if response.Full != nil {
		d.replaceSeats(cursor, response.Full, now, response.Incarnation)
		for _, left := range response.RecentlyLeft {
			key := hostKey(left.UserID, left.RelayHostID)
			if cursor.seats.Has(key) {
				continue
			}
			d.rememberLeft(key, RecentlyLeftSeat{
				CellID:      cellID,
				Epoch:       left.Epoch,
				Generation:  0,
				Incarnation: stringPtr(response.Incarnation),
				CloseCode:   left.CloseCode,
				At:          left.At,
			})
		}
	} else {
		valid := cursor.state.Incarnation != nil && *cursor.state.Incarnation == response.Incarnation
		if valid {
			applied := d.applyChanges(cursor, response.Changes, now)
			if applied == nil {
				valid = false
			} else {
				seq = *applied
			}
		}
		if !valid || (seq < response.Seq && len(response.Changes) == 0) {
			cursor.state.Incarnation = nil
			cursor.state.Seq = nil
			d.Fail(cellID, "cursor_gap")
			return
		}
	}
	incarnation := response.Incarnation
	cursor.state.Incarnation = &incarnation
	seqValue := seq
	cursor.state.Seq = &seqValue
	cursor.state.Status = SeatFeedCellLive
	answered := now
	cursor.state.LastAnsweredAt = &answered
	lastLive := now
	cursor.state.LastLiveAt = &lastLive
	cursor.state.LastFailure = nil
	cursor.state.Draining = response.Draining
	cursor.state.ReportedSeats = response.Counts.seats()
	cursor.state.ReportedControls = response.Counts.controls()
	cursor.state.FlagsApplied = response.FlagsApplied
	cursor.state.FlagsIncarnation = &incarnation
	cursor.state.AdmitModeEffective = response.AdmitModeEffective
	cursor.state.AdmitModeRaw = response.AdmitModeRaw
	polled := polledAt
	cursor.state.PolledAt = &polled
	cursor.state.Bookings = response.Counts.bookings()
	cursor.state.Units = response.Counts.units()
	cursor.state.Ceiling = response.Counts.ceiling()
	cursor.state.Intake = response.Intake
}

func (c *SeatFeedCounts) seats() *int64 {
	if c == nil {
		return nil
	}
	return c.Seats
}
func (c *SeatFeedCounts) controls() *int64 {
	if c == nil {
		return nil
	}
	return c.Controls
}
func (c *SeatFeedCounts) bookings() *int64 {
	if c == nil {
		return nil
	}
	return c.Bookings
}
func (c *SeatFeedCounts) units() *int64 {
	if c == nil {
		return nil
	}
	return c.Units
}
func (c *SeatFeedCounts) ceiling() *int64 {
	if c == nil {
		return nil
	}
	return c.Ceiling
}

// BookingOf returns the newest booking any cell reported for this host.
func (d *ShadowSeatDirectory) BookingOf(userID, relayHostID string) *BookingRecord {
	key := hostKey(userID, relayHostID)
	if !d.bookings.Has(key) {
		return nil
	}
	booking := d.bookings.Get(key)
	return &BookingRecord{CellID: booking.cellID, Epoch: booking.epoch}
}

// AdmitModeOf reports applied state only: what the cell last said its switch
// is, never the desired object.
func (d *ShadowSeatDirectory) AdmitModeOf(cellID string) string {
	cursor := d.cells.Get(cellID)
	if cursor == nil {
		return "db"
	}
	if cursor.state.AdmitModeEffective != "" {
		return cursor.state.AdmitModeEffective
	}
	if cursor.state.FlagsApplied != nil && cursor.state.FlagsApplied.Flags["admitMode"] == "reserve" {
		return "reserve"
	}
	return "db"
}

// PlacementModeOf: raw db stops bookings/pacing immediately during
// re-registration; older images fall back to effective mode.
func (d *ShadowSeatDirectory) PlacementModeOf(cellID string) string {
	cursor := d.cells.Get(cellID)
	if cursor != nil && cursor.state.AdmitModeRaw != "" {
		return cursor.state.AdmitModeRaw
	}
	return d.AdmitModeOf(cellID)
}

// CellIDs returns listed cells in insertion order.
func (d *ShadowSeatDirectory) CellIDs() []string {
	return d.cells.Keys()
}

// SeatsOnCell returns every seat on one cell.
func (d *ShadowSeatDirectory) SeatsOnCell(cellID string) []struct {
	UserID      string
	RelayHostID string
	Seat        *ShadowSeat
} {
	cursor := d.cells.Get(cellID)
	if cursor == nil {
		return nil
	}
	result := make([]struct {
		UserID      string
		RelayHostID string
		Seat        *ShadowSeat
	}, 0, cursor.seats.Len())
	for _, key := range cursor.seats.Keys() {
		userID, relayHostID := parseHostKey(key)
		result = append(result, struct {
			UserID      string
			RelayHostID string
			Seat        *ShadowSeat
		}{userID, relayHostID, cursor.seats.Get(key)})
	}
	return result
}

// MarkNoFeed records an old cell (404) with no feed; its last known seats stay,
// marked by status.
func (d *ShadowSeatDirectory) MarkNoFeed(cellID string, now int64, runtimeIncarnation *string) {
	cursor := d.cells.Get(cellID)
	if cursor == nil {
		return
	}
	cursor.state.Status = SeatFeedCellNoFeed
	answered := now
	cursor.state.LastAnsweredAt = &answered
	cursor.state.Incarnation = nil
	cursor.state.Seq = nil
	// An image without the feed takes no booking.
	cursor.state.PolledAt = nil
	cursor.state.Bookings = nil
	cursor.state.Units = nil
	cursor.state.Ceiling = nil
	cursor.state.Intake = nil
	// Keep reserve stamp until feed says db or process changes; one 404 must not
	// misclassify seated reserve hosts as idle.
	reserve := cursor.state.FlagsApplied != nil && cursor.state.FlagsApplied.Flags["admitMode"] == "reserve"
	replaced := runtimeIncarnation != nil &&
		(cursor.state.FlagsIncarnation == nil || *runtimeIncarnation != *cursor.state.FlagsIncarnation)
	if !reserve || replaced {
		cursor.state.FlagsApplied = nil
		cursor.state.FlagsIncarnation = nil
		cursor.state.AdmitModeEffective = ""
		cursor.state.AdmitModeRaw = ""
	}
}

// Fail marks a feed failure.
func (d *ShadowSeatDirectory) Fail(cellID, reason string) {
	cursor := d.cells.Get(cellID)
	if cursor == nil {
		return
	}
	if cursor.state.Status != SeatFeedCellPending && cursor.state.Status != SeatFeedCellNoFeed {
		cursor.state.Status = SeatFeedCellUnverifiable
	}
	failure := reason
	cursor.state.LastFailure = &failure
}

// IsComplete: completeness waits only for required live cells' feed/404
// answers, not dead/empty/isolated cells.
func (d *ShadowSeatDirectory) IsComplete() bool {
	if len(d.required) == 0 {
		return false
	}
	for cellID := range d.required {
		cursor := d.cells.Get(cellID)
		if cursor == nil || cursor.state.LastAnsweredAt == nil {
			return false
		}
	}
	return true
}

// CellLiveness is database liveness from <=30s-old cell list;
// expired-since-read heartbeat is unknown pending refresh.
func (d *ShadowSeatDirectory) CellLiveness(cellID string, now int64) string {
	if d.heartbeats == nil {
		if d.cells.Has(cellID) {
			return "live"
		}
		return "unlive"
	}
	expiresAt, present := d.heartbeats.ExpiresAt[cellID]
	if !present {
		return "unlive"
	}
	if expiresAt > now {
		return "live"
	}
	if expiresAt > d.heartbeats.ReadAt {
		return "unknown"
	}
	return "unlive"
}

// DatabaseEpochFirstSeen returns when this director first saw the host at this
// database epoch, if it has.
func (d *ShadowSeatDirectory) DatabaseEpochFirstSeen(userID, relayHostID string, epoch int64) *int64 {
	key := hostKey(userID, relayHostID)
	if !d.databaseEpochs.Has(key) {
		return nil
	}
	known := d.databaseEpochs.Get(key)
	if known.Epoch < epoch {
		return nil
	}
	value := known.FirstSeenAt
	return &value
}

// DatabaseEpochOf returns the newest epoch this director has seen the database
// name for the host, if still kept.
func (d *ShadowSeatDirectory) DatabaseEpochOf(userID, relayHostID string) *DatabaseEpoch {
	key := hostKey(userID, relayHostID)
	if !d.databaseEpochs.Has(key) {
		return nil
	}
	known := d.databaseEpochs.Get(key)
	copied := known
	return &copied
}

// ObserveDatabaseEpoch records a sighting and returns when this director first
// saw the host at this epoch.
func (d *ShadowSeatDirectory) ObserveDatabaseEpoch(userID, relayHostID string, epoch, now int64) int64 {
	key := hostKey(userID, relayHostID)
	if d.databaseEpochs.Has(key) {
		known := d.databaseEpochs.Get(key)
		if known.Epoch >= epoch {
			return known.FirstSeenAt
		}
	}
	d.databaseEpochs.Delete(key)
	d.databaseEpochs.Set(key, DatabaseEpoch{Epoch: epoch, FirstSeenAt: now})
	for d.databaseEpochs.Len() > SHADOW_SEAT_RECENTLY_LEFT_MAX_HOSTS {
		d.databaseEpochs.Delete(d.databaseEpochs.Keys()[0])
	}
	return now
}

// SeatsOf returns the seats for one host.
func (d *ShadowSeatDirectory) SeatsOf(userID, relayHostID string) []*ShadowSeat {
	seats := d.hosts[hostKey(userID, relayHostID)]
	if seats == nil {
		return nil
	}
	result := make([]*ShadowSeat, 0, seats.Len())
	for _, cellID := range seats.Keys() {
		result = append(result, seats.Get(cellID))
	}
	return result
}

// UserIDsOf returns users the map has seen with this host id; a linear scan,
// for admin reads only.
func (d *ShadowSeatDirectory) UserIDsOf(relayHostID string) []string {
	suffix := "\x00" + relayHostID
	seen := make(map[string]struct{})
	for key := range d.hosts {
		if strings.HasSuffix(key, suffix) {
			seen[strings.TrimSuffix(key, suffix)] = struct{}{}
		}
	}
	for _, key := range d.recentlyLeft.Keys() {
		if strings.HasSuffix(key, suffix) {
			seen[strings.TrimSuffix(key, suffix)] = struct{}{}
		}
	}
	result := make([]string, 0, len(seen))
	for userID := range seen {
		result = append(result, userID)
	}
	sort.Strings(result)
	return result
}

// RecentlyLeftOf returns recent leavers for one host.
func (d *ShadowSeatDirectory) RecentlyLeftOf(userID, relayHostID string, now int64) []RecentlyLeftSeat {
	entries := d.recentlyLeft.Get(hostKey(userID, relayHostID))
	result := make([]RecentlyLeftSeat, 0, len(entries))
	for _, entry := range entries {
		if entry.At > now-SHADOW_SEAT_RECENTLY_LEFT_TTL_MS {
			result = append(result, entry)
		}
	}
	return result
}

// CellState returns one cell's reported state without its seats.
func (d *ShadowSeatDirectory) CellState(cellID string) *SeatFeedCellState {
	cursor := d.cells.Get(cellID)
	if cursor == nil {
		return nil
	}
	copied := cursor.state
	return &copied
}

// ShadowSeatSummary is the periodic mirror summary.
type ShadowSeatSummary struct {
	Cells                 int64            `json:"cells"`
	Statuses              map[string]int64 `json:"statuses"`
	Seats                 int64            `json:"seats"`
	Hosts                 int64            `json:"hosts"`
	RecentlyLeftHosts     int64            `json:"recentlyLeftHosts"`
	SeatsMismatchedCells  int64            `json:"seatsMismatchedCells"`
	ControlsBelowMapCells int64            `json:"controlsBelowMapCells"`
	OldestLiveAgeMs       int64            `json:"oldestLiveAgeMs"`
	Complete              bool             `json:"complete"`
}

// Summary returns the periodic mirror summary.
func (d *ShadowSeatDirectory) Summary(now int64) ShadowSeatSummary {
	statuses := map[string]int64{
		string(SeatFeedCellPending):      0,
		string(SeatFeedCellLive):         0,
		string(SeatFeedCellUnverifiable): 0,
		string(SeatFeedCellNoFeed):       0,
	}
	var seats, seatsMismatchedCells, controlsBelowMapCells, oldestLiveAgeMs int64
	for _, cellID := range d.cells.Keys() {
		cursor := d.cells.Get(cellID)
		statuses[string(cursor.state.Status)]++
		seatCount := int64(cursor.seats.Len())
		seats += seatCount
		if cursor.state.Status == SeatFeedCellLive {
			if cursor.state.ReportedSeats != nil && *cursor.state.ReportedSeats != seatCount {
				seatsMismatchedCells++
			}
			// A cross-check only: closing sockets keep it briefly below the map.
			if cursor.state.ReportedControls != nil && *cursor.state.ReportedControls < seatCount {
				controlsBelowMapCells++
			}
			lastLive := now
			if cursor.state.LastLiveAt != nil {
				lastLive = *cursor.state.LastLiveAt
			}
			if age := now - lastLive; age > oldestLiveAgeMs {
				oldestLiveAgeMs = age
			}
		}
	}
	return ShadowSeatSummary{
		Cells:                 int64(d.cells.Len()),
		Statuses:              statuses,
		Seats:                 seats,
		Hosts:                 int64(len(d.hosts)),
		RecentlyLeftHosts:     int64(d.recentlyLeft.Len()),
		SeatsMismatchedCells:  seatsMismatchedCells,
		ControlsBelowMapCells: controlsBelowMapCells,
		OldestLiveAgeMs:       oldestLiveAgeMs,
		Complete:              d.IsComplete(),
	}
}

func (d *ShadowSeatDirectory) applyChanges(cursor *shadowCellCursor, changes []CellSeatChange, now int64) *int64 {
	seq := int64(0)
	if cursor.state.Seq != nil {
		seq = *cursor.state.Seq
	}
	for _, change := range changes {
		if change.Seq <= seq {
			continue
		}
		if change.Seq != seq+1 {
			return nil
		}
		seq = change.Seq
		key := hostKey(change.UserID, change.RelayHostID)
		// A booking is not a seat and carries no generation.
		if change.Kind == "reserve" {
			d.rememberBooking(key, cursor.state.CellID, change.Epoch, change.At)
			continue
		}
		seat := cursor.seats.Get(key)
		// A superseded generation's leave can arrive after its successor's join.
		if seat != nil && change.Generation < seat.Generation {
			continue
		}
		switch change.Kind {
		case "join":
			state := "active"
			if change.State != nil {
				state = *change.State
			}
			d.seat(cursor, key, &ShadowSeat{
				CellID:      cursor.state.CellID,
				Epoch:       change.Epoch,
				Generation:  change.Generation,
				State:       state,
				JoinedAt:    change.At,
				ObservedAt:  now,
				Incarnation: cursor.state.Incarnation,
			})
			if change.ReservedBy != nil && d.OnBookedJoin != nil {
				d.OnBookedJoin(BookedJoin{
					CellID:      cursor.state.CellID,
					UserID:      change.UserID,
					RelayHostID: change.RelayHostID,
					Epoch:       change.Epoch,
					Generation:  change.Generation,
					JoinedAt:    change.At,
					ReservedBy:  *change.ReservedBy,
				})
			}
		case "leave":
			if seat != nil {
				d.unseat(cursor, key)
				d.rememberLeft(key, RecentlyLeftSeat{
					CellID:      cursor.state.CellID,
					Epoch:       change.Epoch,
					Generation:  change.Generation,
					Incarnation: cursor.state.Incarnation,
					CloseCode:   change.CloseCode,
					At:          change.At,
				})
			}
		case "drain-only", "active":
			// `active`: a token refresh lifted an auth-expiry drain-only.
			if seat != nil {
				seat.State = change.Kind
				seat.ObservedAt = now
			}
		}
	}
	return &seq
}

func (d *ShadowSeatDirectory) replaceSeats(cursor *shadowCellCursor, full []SeatFeedSeat, now int64, incarnation string) {
	next := newOrderedMap[*ShadowSeat]()
	for _, seat := range full {
		key := hostKey(seat.UserID, seat.RelayHostID)
		next.Set(key, &ShadowSeat{
			CellID:      cursor.state.CellID,
			Epoch:       seat.Epoch,
			Generation:  seat.Generation,
			State:       seat.State,
			JoinedAt:    seat.JoinedAt,
			ObservedAt:  now,
			Incarnation: &incarnation,
		})
	}
	for _, key := range cursor.seats.Keys() {
		if next.Has(key) {
			continue
		}
		seat := cursor.seats.Get(key)
		d.unseat(cursor, key)
		d.rememberLeft(key, RecentlyLeftSeat{
			CellID:      cursor.state.CellID,
			Epoch:       seat.Epoch,
			Generation:  seat.Generation,
			Incarnation: seat.Incarnation,
			Resync:      true,
			At:          now,
		})
	}
	for _, key := range next.Keys() {
		d.seat(cursor, key, next.Get(key))
	}
}

func (d *ShadowSeatDirectory) seat(cursor *shadowCellCursor, key string, seat *ShadowSeat) {
	cursor.seats.Set(key, seat)
	seats := d.hosts[key]
	if seats == nil {
		seats = newOrderedMap[*ShadowSeat]()
		d.hosts[key] = seats
	}
	seats.Set(cursor.state.CellID, seat)
	if d.OnOutranked != nil && seats.Len() > 1 {
		d.joinedSinceApply[key] = struct{}{}
	}
}

// Judge after full response applies mode, once per join. Later reserve
// flips/lost demotes/later lower epochs rely on silence close or reconcile.
func (d *ShadowSeatDirectory) reportOutranked() {
	keys := make([]string, 0, len(d.joinedSinceApply))
	for key := range d.joinedSinceApply {
		keys = append(keys, key)
	}
	d.joinedSinceApply = make(map[string]struct{})
	if d.OnOutranked == nil {
		return
	}
	for _, key := range keys {
		seats := d.hosts[key]
		if seats == nil {
			continue
		}
		for _, cellID := range seats.Keys() {
			seat := seats.Get(cellID)
			if seat.State != "active" || d.AdmitModeOf(seat.CellID) != "reserve" {
				continue
			}
			var by *ShadowSeat
			for _, otherCellID := range seats.Keys() {
				other := seats.Get(otherCellID)
				if SeatOutranks(SeatVersion{other.Epoch, other.JoinedAt}, SeatVersion{seat.Epoch, seat.JoinedAt}) {
					by = other
					break
				}
			}
			if by == nil {
				continue
			}
			reported := key + "\x00" + seat.CellID + "\x00" +
				strconv.FormatInt(seat.Epoch, 10) + "\x00" + strconv.FormatInt(seat.JoinedAt, 10)
			if d.reportedOutranked.Has(reported) {
				continue
			}
			d.reportedOutranked.Set(reported, struct{}{})
			for d.reportedOutranked.Len() > shadowSeatOutrankedReportsMax {
				d.reportedOutranked.Delete(d.reportedOutranked.Keys()[0])
			}
			userID, relayHostID := parseHostKey(key)
			d.OnOutranked(OutrankedSeat{
				CellID:      seat.CellID,
				UserID:      userID,
				RelayHostID: relayHostID,
				Epoch:       seat.Epoch,
				JoinedAt:    seat.JoinedAt,
				ByCellID:    by.CellID,
			})
		}
	}
}

func (d *ShadowSeatDirectory) unseat(cursor *shadowCellCursor, key string) {
	cursor.seats.Delete(key)
	d.unindex(key, cursor.state.CellID)
}

func (d *ShadowSeatDirectory) unindex(key, cellID string) {
	seats := d.hosts[key]
	if seats == nil {
		return
	}
	seats.Delete(cellID)
	if seats.Len() == 0 {
		delete(d.hosts, key)
	}
}

func (d *ShadowSeatDirectory) rememberBooking(key, cellID string, epoch, at int64) {
	if d.bookings.Has(key) {
		known := d.bookings.Get(key)
		if known.epoch > epoch {
			return
		}
	}
	d.bookings.Delete(key)
	d.bookings.Set(key, bookingEpoch{cellID: cellID, epoch: epoch, at: at})
	for d.bookings.Len() > SHADOW_SEAT_RECENTLY_LEFT_MAX_HOSTS {
		d.bookings.Delete(d.bookings.Keys()[0])
	}
}

func (d *ShadowSeatDirectory) rememberLeft(key string, entry RecentlyLeftSeat) {
	entries := append([]RecentlyLeftSeat{}, d.recentlyLeft.Get(key)...)
	d.recentlyLeft.Delete(key)
	entries = append(entries, entry)
	if len(entries) > recentlyLeftPerHost {
		entries = entries[len(entries)-recentlyLeftPerHost:]
	}
	d.recentlyLeft.Set(key, entries)
	cutoff := entry.At - SHADOW_SEAT_RECENTLY_LEFT_TTL_MS
	for d.recentlyLeft.Len() > 0 {
		keys := d.recentlyLeft.Keys()
		oldestKey := keys[0]
		oldest := d.recentlyLeft.Get(oldestKey)
		withinBound := d.recentlyLeft.Len() <= SHADOW_SEAT_RECENTLY_LEFT_MAX_HOSTS
		if withinBound && len(oldest) > 0 && oldest[len(oldest)-1].At > cutoff {
			break
		}
		d.recentlyLeft.Delete(oldestKey)
	}
}

func stringPtr(value string) *string { return &value }

// orderedMap preserves insertion order, matching JS Map iteration.
type orderedMap[T any] struct {
	values map[string]T
	order  *list.List
}

func newOrderedMap[T any]() *orderedMap[T] {
	return &orderedMap[T]{values: make(map[string]T), order: list.New()}
}

func (m *orderedMap[T]) Len() int { return len(m.values) }

func (m *orderedMap[T]) Has(key string) bool {
	_, present := m.values[key]
	return present
}

func (m *orderedMap[T]) Get(key string) T {
	return m.values[key]
}

func (m *orderedMap[T]) Set(key string, value T) {
	if _, present := m.values[key]; !present {
		m.order.PushBack(key)
	}
	m.values[key] = value
}

func (m *orderedMap[T]) Delete(key string) {
	if _, present := m.values[key]; !present {
		return
	}
	delete(m.values, key)
	for element := m.order.Front(); element != nil; element = element.Next() {
		if element.Value.(string) == key {
			m.order.Remove(element)
			break
		}
	}
}

func (m *orderedMap[T]) Keys() []string {
	keys := make([]string, 0, m.order.Len())
	for element := m.order.Front(); element != nil; element = element.Next() {
		keys = append(keys, element.Value.(string))
	}
	return keys
}

// ParseSeatFeedResponse parses a lenient seat feed body.
func ParseSeatFeedResponse(body []byte) (*SeatFeedResponse, error) {
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.UseNumber()
	var raw map[string]any
	if err := decoder.Decode(&raw); err != nil {
		return nil, err
	}
	response := &SeatFeedResponse{}
	version, ok := jsonInteger(raw["v"])
	if !ok || version != 1 {
		return nil, errors.New("invalid seat feed")
	}
	response.V = version
	if response.CellID, ok = jsonString(raw["cellId"]); !ok {
		return nil, errors.New("invalid seat feed")
	}
	if response.Incarnation, ok = jsonString(raw["incarnation"]); !ok || response.Incarnation == "" {
		return nil, errors.New("invalid seat feed")
	}
	if response.Seq, ok = jsonInteger(raw["seq"]); !ok || response.Seq < 0 {
		return nil, errors.New("invalid seat feed")
	}
	if response.At, ok = jsonInteger(raw["at"]); !ok {
		return nil, errors.New("invalid seat feed")
	}
	if value, present := raw["draining"]; present {
		parsed, ok := value.(bool)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.Draining = &parsed
	}
	if value, present := raw["counts"]; present {
		counts, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		parsed := &SeatFeedCounts{}
		if parsed.Seats, ok = mapOptionalNonNegativeInteger(counts, "seats"); !ok {
			return nil, errors.New("invalid seat feed")
		}
		if parsed.Controls, ok = mapOptionalNonNegativeInteger(counts, "controls"); !ok {
			return nil, errors.New("invalid seat feed")
		}
		if parsed.Bookings, ok = mapOptionalNonNegativeInteger(counts, "bookings"); !ok {
			return nil, errors.New("invalid seat feed")
		}
		if parsed.Units, ok = mapOptionalNonNegativeInteger(counts, "units"); !ok {
			return nil, errors.New("invalid seat feed")
		}
		if parsed.Ceiling, ok = mapOptionalNonNegativeInteger(counts, "ceiling"); !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.Counts = parsed
	}
	if value, present := raw["intake"]; present {
		intake, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		perSec, ok := jsonNumber(intake["perSec"])
		if !ok || perSec < 0 {
			return nil, errors.New("invalid seat feed")
		}
		burst, ok := jsonNumber(intake["burst"])
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		tokens, ok := jsonNumber(intake["tokens"])
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.Intake = &SeatFeedIntake{PerSec: perSec, Burst: burst, Tokens: tokens}
	}
	if value, present := raw["flagsApplied"]; present {
		flags, ok := value.(map[string]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		generation, present := flags["generation"]
		if !present {
			return nil, errors.New("invalid seat feed")
		}
		switch generation.(type) {
		case string, json.Number, float64:
		default:
			return nil, errors.New("invalid seat feed")
		}
		flagValues, ok := flags["flags"].(map[string]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.FlagsApplied = &SeatFeedFlagsApplied{Generation: generation, Flags: flagValues}
	}
	for _, field := range []struct {
		key  string
		dest *string
	}{
		{"admitModeEffective", &response.AdmitModeEffective},
		{"admitModeRaw", &response.AdmitModeRaw},
	} {
		if value, present := raw[field.key]; present {
			text, ok := value.(string)
			if !ok || (text != "db" && text != "reserve") {
				return nil, errors.New("invalid seat feed")
			}
			*field.dest = text
		}
	}
	if value, present := raw["changes"]; present {
		items, ok := value.([]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.Changes = make([]CellSeatChange, 0, len(items))
		for _, item := range items {
			change, err := parseSeatChange(item)
			if err != nil {
				return nil, err
			}
			response.Changes = append(response.Changes, change)
		}
	}
	if value, present := raw["more"]; present {
		parsed, ok := value.(bool)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.More = parsed
	}
	if value, present := raw["full"]; present {
		items, ok := value.([]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.Full = make([]SeatFeedSeat, 0, len(items))
		for _, item := range items {
			seat, err := parseSeatFeedSeat(item)
			if err != nil {
				return nil, err
			}
			response.Full = append(response.Full, seat)
		}
	}
	if value, present := raw["recentlyLeft"]; present {
		items, ok := value.([]any)
		if !ok {
			return nil, errors.New("invalid seat feed")
		}
		response.RecentlyLeft = make([]RecentlyLeftCellSeat, 0, len(items))
		for _, item := range items {
			left, err := parseRecentlyLeft(item)
			if err != nil {
				return nil, err
			}
			response.RecentlyLeft = append(response.RecentlyLeft, left)
		}
	}
	return response, nil
}

func parseSeatChange(value any) (CellSeatChange, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return CellSeatChange{}, errors.New("invalid seat feed")
	}
	change := CellSeatChange{}
	if change.Seq, ok = jsonInteger(object["seq"]); !ok || change.Seq < 0 {
		return change, errors.New("invalid seat feed")
	}
	if change.Kind, ok = jsonString(object["kind"]); !ok {
		return change, errors.New("invalid seat feed")
	}
	if change.UserID, ok = jsonString(object["userId"]); !ok {
		return change, errors.New("invalid seat feed")
	}
	if change.RelayHostID, ok = jsonString(object["relayHostId"]); !ok {
		return change, errors.New("invalid seat feed")
	}
	if change.Epoch, ok = jsonInteger(object["epoch"]); !ok {
		return change, errors.New("invalid seat feed")
	}
	if change.Generation, ok = jsonInteger(object["generation"]); !ok {
		return change, errors.New("invalid seat feed")
	}
	if value, present := object["state"]; present {
		state, ok := value.(string)
		if !ok {
			return change, errors.New("invalid seat feed")
		}
		change.State = &state
	}
	if value, present := object["closeCode"]; present {
		code, ok := jsonInteger(value)
		if !ok {
			return change, errors.New("invalid seat feed")
		}
		change.CloseCode = &code
	}
	if value, present := object["reservedBy"]; present {
		reservedBy, ok := value.(string)
		if !ok {
			return change, errors.New("invalid seat feed")
		}
		change.ReservedBy = &reservedBy
	}
	if change.At, ok = jsonInteger(object["at"]); !ok {
		return change, errors.New("invalid seat feed")
	}
	return change, nil
}

func parseSeatFeedSeat(value any) (SeatFeedSeat, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return SeatFeedSeat{}, errors.New("invalid seat feed")
	}
	seat := SeatFeedSeat{}
	if seat.UserID, ok = jsonString(object["userId"]); !ok {
		return seat, errors.New("invalid seat feed")
	}
	if seat.RelayHostID, ok = jsonString(object["relayHostId"]); !ok {
		return seat, errors.New("invalid seat feed")
	}
	if seat.Epoch, ok = jsonInteger(object["epoch"]); !ok {
		return seat, errors.New("invalid seat feed")
	}
	if seat.Generation, ok = jsonInteger(object["generation"]); !ok {
		return seat, errors.New("invalid seat feed")
	}
	if seat.State, ok = jsonString(object["state"]); !ok {
		return seat, errors.New("invalid seat feed")
	}
	if seat.JoinedAt, ok = jsonInteger(object["joinedAt"]); !ok {
		return seat, errors.New("invalid seat feed")
	}
	return seat, nil
}

func parseRecentlyLeft(value any) (RecentlyLeftCellSeat, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return RecentlyLeftCellSeat{}, errors.New("invalid seat feed")
	}
	left := RecentlyLeftCellSeat{}
	if left.UserID, ok = jsonString(object["userId"]); !ok {
		return left, errors.New("invalid seat feed")
	}
	if left.RelayHostID, ok = jsonString(object["relayHostId"]); !ok {
		return left, errors.New("invalid seat feed")
	}
	if left.Epoch, ok = jsonInteger(object["epoch"]); !ok {
		return left, errors.New("invalid seat feed")
	}
	if value, present := object["closeCode"]; present {
		code, ok := jsonInteger(value)
		if !ok {
			return left, errors.New("invalid seat feed")
		}
		left.CloseCode = &code
	}
	if left.At, ok = jsonInteger(object["at"]); !ok {
		return left, errors.New("invalid seat feed")
	}
	return left, nil
}

func jsonString(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok
}

func jsonNumber(value any) (float64, bool) {
	switch parsed := value.(type) {
	case json.Number:
		number, err := parsed.Float64()
		if err != nil {
			return 0, false
		}
		return number, true
	case float64:
		return parsed, true
	case int64:
		return float64(parsed), true
	}
	return 0, false
}

func jsonInteger(value any) (int64, bool) {
	number, ok := jsonNumber(value)
	if !ok || math.IsNaN(number) || math.IsInf(number, 0) ||
		number != math.Trunc(number) || math.Abs(number) > 1<<53-1 {
		return 0, false
	}
	return int64(number), true
}

func mapOptionalNonNegativeInteger(object map[string]any, key string) (*int64, bool) {
	value, present := object[key]
	if !present {
		return nil, true
	}
	parsed, ok := jsonInteger(value)
	if !ok || parsed < 0 {
		return nil, false
	}
	return &parsed, true
}
