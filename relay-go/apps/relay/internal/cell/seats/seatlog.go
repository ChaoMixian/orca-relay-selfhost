package seats

// Port of cloud/apps/relay/src/cell/seats/cell-seat-log.ts.
//
// v1 feed: ignore unknown fields. since=<incarnation>:<seq> returns changes or
// full for absent/stale/wrong-incarnation cursors; reply seq continues and more
// signals paging. Apply generations >= current so late superseded closes cannot
// erase successors. Full seats obey the same rules/counts. Reserve is a
// booking, reservedBy identifies join's booker, and recentlyLeft spans ten
// minutes.

import (
	"container/list"
	"encoding/json"
	"regexp"
	"strconv"
	"sync"
	"time"
)

// CellSeatState is active or drain-only.
type CellSeatState string

const (
	CellSeatActive    CellSeatState = "active"
	CellSeatDrainOnly CellSeatState = "drain-only"
)

// CellSeatChange is one feed change.
type CellSeatChange struct {
	Seq int64 `json:"seq"`
	// Active lifts a drain-only the host cleared itself (a refreshed token
	// after it expired).
	Kind        string `json:"kind"`
	UserID      string `json:"userId"`
	RelayHostID string `json:"relayHostId"`
	Epoch       int64  `json:"epoch"`
	Generation  int64  `json:"generation"`
	// State only on join: a rebind under a regional drain joins already
	// drain-only.
	State *string `json:"state,omitempty"`
	// CloseCode only on leave.
	CloseCode *int64 `json:"closeCode,omitempty"`
	// ReservedBy on reserve, and on the join a booking admitted.
	ReservedBy *string `json:"reservedBy,omitempty"`
	At         int64   `json:"at"`
}

// CellSeat is one live seat.
type CellSeat struct {
	UserID      string        `json:"userId"`
	RelayHostID string        `json:"relayHostId"`
	Epoch       int64         `json:"epoch"`
	Generation  int64         `json:"generation"`
	State       CellSeatState `json:"state"`
	JoinedAt    int64         `json:"joinedAt"`
}

// RecentlyLeftCellSeat is a leaver that may rejoin here without the database.
type RecentlyLeftCellSeat struct {
	UserID      string `json:"userId"`
	RelayHostID string `json:"relayHostId"`
	Epoch       int64  `json:"epoch"`
	CloseCode   *int64 `json:"closeCode,omitempty"`
	At          int64  `json:"at"`
}

// CellSeatPage is a changes page or a full snapshot.
type CellSeatPage struct {
	Seq          int64                  `json:"seq"`
	Changes      []CellSeatChange       `json:"changes,omitempty"`
	More         bool                   `json:"more,omitempty"`
	Full         []CellSeat             `json:"full,omitempty"`
	RecentlyLeft []RecentlyLeftCellSeat `json:"recentlyLeft,omitempty"`
	IsFull       bool                   `json:"-"`
}

// CellSeatFeedPage is a page plus the log's own seat count.
type CellSeatFeedPage struct {
	CellSeatPage
	Seats int64 `json:"seats"`
}

const (
	// CELL_SEAT_LOG_CAPACITY: ~10 minutes of a full-cell drain's joins and
	// leaves (inferred), at ~130 B each.
	CELL_SEAT_LOG_CAPACITY  int64 = 20_000
	CELL_SEAT_FEED_PAGE_MAX int64 = 2_000
	// CELL_RECENT_SEAT_MS: how long a leaver may rejoin here at the same epoch
	// without the database (step 5 rule 2).
	CELL_RECENT_SEAT_MS int64 = 10 * 60_000
	cellRecentSeatMax   int64 = 20_000
)

type seatLogRecentEntry struct {
	key   string
	value RecentlyLeftCellSeat
	elem  *list.Element
}

// CellSeatLog is the ring of changes plus current seats.
type CellSeatLog struct {
	capacity    int64
	now         func() int64
	ring        []*CellSeatChange
	mu          sync.Mutex
	seats       *orderedMap[CellSeat]
	recent      map[string]*seatLogRecentEntry
	recentOrder *list.List
	headSeq     int64
}

// NewCellSeatLog constructs a log. capacity and now default to the TS values.
func NewCellSeatLog(capacity int64, now func() int64) *CellSeatLog {
	if capacity == 0 {
		capacity = CELL_SEAT_LOG_CAPACITY
	}
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &CellSeatLog{
		capacity:    capacity,
		now:         now,
		ring:        make([]*CellSeatChange, capacity),
		seats:       newOrderedMap[CellSeat](),
		recent:      make(map[string]*seatLogRecentEntry),
		recentOrder: list.New(),
	}
}

// Append adds one change.
func (l *CellSeatLog) Append(change CellSeatChange) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.headSeq++
	change.Seq = l.headSeq
	copied := change
	l.ring[l.headSeq%l.capacity] = &copied
	l.applyToSeats(change)
}

// SeatCount returns the number of live seats.
func (l *CellSeatLog) SeatCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seats.Len()
}

// Read returns changes since a cursor, or a full snapshot.
func (l *CellSeatLog) Read(sinceSeq *int64) CellSeatPage {
	l.mu.Lock()
	defer l.mu.Unlock()
	oldestSeq := l.headSeq - l.capacity + 1
	if oldestSeq < 1 {
		oldestSeq = 1
	}
	if sinceSeq == nil || *sinceSeq > l.headSeq || *sinceSeq < oldestSeq-1 {
		full := make([]CellSeat, 0, l.seats.Len())
		for _, key := range l.seats.Keys() {
			full = append(full, l.seats.Get(key))
		}
		return CellSeatPage{Seq: l.headSeq, Full: full, RecentlyLeft: l.recentlyLeft(), IsFull: true}
	}
	lastSeq := l.headSeq
	if *sinceSeq+CELL_SEAT_FEED_PAGE_MAX < lastSeq {
		lastSeq = *sinceSeq + CELL_SEAT_FEED_PAGE_MAX
	}
	changes := make([]CellSeatChange, 0, lastSeq-*sinceSeq)
	for seq := *sinceSeq + 1; seq <= lastSeq; seq++ {
		entry := l.ring[seq%l.capacity]
		if entry != nil {
			changes = append(changes, *entry)
		}
	}
	return CellSeatPage{Seq: lastSeq, Changes: changes, More: lastSeq < l.headSeq}
}

// SeatList returns every live seat (map order in Go; TS preserves insertion).
func (l *CellSeatLog) SeatList() []CellSeat {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seatList()
}

func (l *CellSeatLog) seatList() []CellSeat {
	result := make([]CellSeat, 0, l.seats.Len())
	for _, key := range l.seats.Keys() {
		result = append(result, l.seats.Get(key))
	}
	return result
}

// SeatOf looks one seat up.
func (l *CellSeatLog) SeatOf(userID, relayHostID string) *CellSeat {
	l.mu.Lock()
	defer l.mu.Unlock()
	key := hostKeyJSON(userID, relayHostID)
	if !l.seats.Has(key) {
		return nil
	}
	seat := l.seats.Get(key)
	return &seat
}

// RecentlyLeftOf looks one recent leaver up.
func (l *CellSeatLog) RecentlyLeftOf(userID, relayHostID string) *RecentlyLeftCellSeat {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := l.recent[hostKeyJSON(userID, relayHostID)]
	if entry == nil || entry.value.At <= l.now()-CELL_RECENT_SEAT_MS {
		return nil
	}
	copied := entry.value
	return &copied
}

// The newest page's worth: an older leaver the director misses only takes the
// database path.
func (l *CellSeatLog) recentlyLeft() []RecentlyLeftCellSeat {
	cutoff := l.now() - CELL_RECENT_SEAT_MS
	live := make([]RecentlyLeftCellSeat, 0, len(l.recent))
	for element := l.recentOrder.Front(); element != nil; element = element.Next() {
		entry := l.recent[element.Value.(string)]
		if entry != nil && entry.value.At > cutoff {
			live = append(live, entry.value)
		}
	}
	if int64(len(live)) > CELL_SEAT_FEED_PAGE_MAX {
		live = live[int64(len(live))-CELL_SEAT_FEED_PAGE_MAX:]
	}
	return live
}

func (l *CellSeatLog) applyToSeats(change CellSeatChange) {
	// A booking is not a seat.
	if change.Kind == "reserve" {
		return
	}
	key := hostKeyJSON(change.UserID, change.RelayHostID)
	present := l.seats.Has(key)
	var seat CellSeat
	if present {
		seat = l.seats.Get(key)
	}
	if present && change.Generation < seat.Generation {
		return
	}
	switch change.Kind {
	case "join":
		l.deleteRecent(key)
		state := CellSeatActive
		if change.State != nil {
			state = CellSeatState(*change.State)
		}
		l.seats.Set(key, CellSeat{
			UserID:      change.UserID,
			RelayHostID: change.RelayHostID,
			Epoch:       change.Epoch,
			Generation:  change.Generation,
			State:       state,
			JoinedAt:    change.At,
		})
	case "leave":
		if !present {
			return
		}
		l.seats.Delete(key)
		l.rememberLeft(key, RecentlyLeftCellSeat{
			UserID:      change.UserID,
			RelayHostID: change.RelayHostID,
			Epoch:       seat.Epoch,
			CloseCode:   change.CloseCode,
			At:          change.At,
		})
	case "drain-only", "active":
		if present {
			if change.Kind == "active" {
				seat.State = CellSeatActive
			} else {
				seat.State = CellSeatDrainOnly
			}
			l.seats.Set(key, seat)
		}
	}
}

func (l *CellSeatLog) deleteRecent(key string) {
	entry := l.recent[key]
	if entry == nil {
		return
	}
	l.recentOrder.Remove(entry.elem)
	delete(l.recent, key)
}

func (l *CellSeatLog) rememberLeft(key string, entry RecentlyLeftCellSeat) {
	l.deleteRecent(key)
	element := l.recentOrder.PushBack(key)
	l.recent[key] = &seatLogRecentEntry{key: key, value: entry, elem: element}
	cutoff := entry.At - CELL_RECENT_SEAT_MS
	for l.recentOrder.Len() > 0 {
		oldestKey := l.recentOrder.Front().Value.(string)
		oldest := l.recent[oldestKey]
		if int64(l.recentOrder.Len()) <= cellRecentSeatMax && oldest != nil && oldest.value.At > cutoff {
			break
		}
		l.recentOrder.Remove(l.recentOrder.Front())
		delete(l.recent, oldestKey)
	}
}

// ParseCellSeatCursor parses since=<incarnation>:<seq>. Malformed cursors are a
// caller bug, so they are refused rather than resynced. A nil result means no
// cursor; invalid is true for a malformed one.
func ParseCellSeatCursor(value string) (cursor *CellSeatCursor, invalid bool) {
	if value == "" {
		return nil, false
	}
	match := cellSeatCursorPattern.FindStringSubmatch(value)
	if match == nil {
		return nil, true
	}
	seq, err := strconv.ParseInt(match[2], 10, 64)
	if err != nil {
		return nil, true
	}
	return &CellSeatCursor{Incarnation: match[1], Seq: seq}, false
}

// CellSeatCursor is a parsed since cursor.
type CellSeatCursor struct {
	Incarnation string
	Seq         int64
}

var cellSeatCursorPattern = regexp.MustCompile(`^([A-Za-z0-9-]{1,64}):(\d{1,15})$`)

func hostKeyJSON(userID, relayHostID string) string {
	encoded, _ := json.Marshal([2]string{userID, relayHostID})
	return string(encoded)
}
