package seats

import "sync"

// Port of cloud/apps/relay/src/cell/seats/cell-poll-reachability.ts.
//
// Unanswered director feed polls plus stale heartbeat (cell→director→Postgres)
// prove reserve-cell death, allowing only host-requested departure without an
// operator fence.

const (
	// CELL_POLL_DEAD_STREAK_MS: the failing streak must span this long: the
	// heartbeat TTL, so neither signal outruns the other.
	CELL_POLL_DEAD_STREAK_MS    int64 = 45_000
	CELL_POLL_DEAD_MIN_FAILURES int64 = 3
	// CELL_POLL_DEAD_MAX_GAP_MS: a gap this long (a frozen director, a stopped
	// poller) restarts the streak: unasked is not unanswered.
	CELL_POLL_DEAD_MAX_GAP_MS int64 = 5_000
	// CELL_POLL_DEAD_MIN_POLLED: never decide from a handful of cells.
	CELL_POLL_DEAD_MIN_POLLED = 6
)

type pollStreak struct {
	startedAt    int64
	failures     int64
	lastFailedAt int64
}

// NoBackendStatuses come from the load balancer, never from the cell: no
// backend took the request.
var noBackendStatuses = map[int64]struct{}{502: {}, 503: {}, 504: {}}

// IsNoBackendStatus reports load-balancer statuses.
func IsNoBackendStatus(status int64) bool {
	_, present := noBackendStatuses[status]
	return present
}

// PolledCell is a cell that has served this director a feed page.
type PolledCell struct {
	CellID string
	Region string
}

// DeadCellVerdict is one reachability judgment.
type DeadCellVerdict struct {
	Dead bool
	// Withheld says why an unreachable cell is not called dead: too few cells to
	// judge, or the failure is too wide to be the cell.
	Withheld      string
	FleetFailing  int64
	FleetPolled   int64
	RegionFailing int64
	RegionPolled  int64
}

// CellPollReachability tracks per-cell unanswered streaks.
type CellPollReachability struct {
	mu      sync.Mutex
	streaks map[string]*pollStreak
}

// NewCellPollReachability constructs the tracker.
func NewCellPollReachability() *CellPollReachability {
	return &CellPollReachability{streaks: make(map[string]*pollStreak)}
}

// Answered proves the cell alive, a 401 or 404 included.
func (r *CellPollReachability) Answered(cellID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.streaks, cellID)
}

// Unanswered records a timeout, connection failure, or load balancer that found
// no backend.
func (r *CellPollReachability) Unanswered(cellID string, now int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	streak := r.streaks[cellID]
	if streak == nil || now-streak.lastFailedAt > CELL_POLL_DEAD_MAX_GAP_MS {
		r.streaks[cellID] = &pollStreak{startedAt: now, failures: 1, lastFailedAt: now}
		return
	}
	streak.failures++
	streak.lastFailedAt = now
}

// Forget drops cells no longer listed.
func (r *CellPollReachability) Forget(cellIDs map[string]struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for cellID := range r.streaks {
		if _, present := cellIDs[cellID]; !present {
			delete(r.streaks, cellID)
		}
	}
}

// Count even young failure streaks or staggered partition starts can make the
// first dead verdict outrun its neighbors.
func (r *CellPollReachability) failingLocked(cellID string, now int64) bool {
	streak := r.streaks[cellID]
	return streak != nil && now-streak.lastFailedAt <= CELL_POLL_DEAD_MAX_GAP_MS
}

func (r *CellPollReachability) unreachableLocked(cellID string, now int64) bool {
	streak := r.streaks[cellID]
	return streak != nil &&
		streak.failures >= CELL_POLL_DEAD_MIN_FAILURES &&
		now-streak.lastFailedAt <= CELL_POLL_DEAD_MAX_GAP_MS &&
		streak.lastFailedAt-streak.startedAt >= CELL_POLL_DEAD_STREAK_MS
}

// Verdict returns nil while the cell is reachable or its failure is too young.
// Regional directors share cross-region partitions; half a region failing
// cannot prove individual cell death.
func (r *CellPollReachability) Verdict(cellID string, polled []PolledCell, now int64) *DeadCellVerdict {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.unreachableLocked(cellID, now) {
		return nil
	}
	region := ""
	found := false
	for _, cell := range polled {
		if cell.CellID == cellID {
			region = cell.Region
			found = true
			break
		}
	}
	var fleetFailing, regionFailing, regionPolled int64
	for _, cell := range polled {
		down := r.failingLocked(cell.CellID, now)
		if down {
			fleetFailing++
		}
		if !found || cell.Region != region {
			continue
		}
		regionPolled++
		if down {
			regionFailing++
		}
	}
	counts := DeadCellVerdict{
		FleetFailing:  fleetFailing,
		FleetPolled:   int64(len(polled)),
		RegionFailing: regionFailing,
		RegionPolled:  regionPolled,
	}
	withheld := ""
	if !found || len(polled) < CELL_POLL_DEAD_MIN_POLLED {
		withheld = "sample"
	} else if fleetFailing*3 > int64(len(polled)) {
		withheld = "fleet"
	} else if regionPolled > 0 && regionFailing*2 >= regionPolled {
		withheld = "region"
	}
	if withheld != "" {
		counts.Withheld = withheld
		return &counts
	}
	counts.Dead = true
	return &counts
}
