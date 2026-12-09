// Port of cloud/apps/relay/src/edge-relay-evacuation.ts: a desktop connected to
// the relay edge only asks the director again when its lease ends, so a host
// that left the edge cohort would stay there for hours. The sweep finds edge
// rows whose host is no longer in the cohort and asks the edge to drain them.
// Each pass also retries fences that did not land after a host left.

package edge

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

const (
	// EDGE_EVACUATION_INTERVAL_MS: the idle sweep interval. A cohort change
	// re-arms the sweep, so a soon pass and then a slow background pass are
	// enough.
	EDGE_EVACUATION_INTERVAL_MS int64 = 10 * 60_000
	// EDGE_EVACUATION_BUSY_INTERVAL_MS: first pass after start, and the next
	// pass while more leaving hosts are queued.
	EDGE_EVACUATION_BUSY_INTERVAL_MS int64 = 60_000
	// EDGE_EVACUATION_CONTROL_DELAY_MS: longest wait for a pass after the
	// runtime control changes, so a rollback starts at once.
	EDGE_EVACUATION_CONTROL_DELAY_MS int64 = 5_000
	// EDGE_EVACUATION_BATCH: drains sent per tick (per director).
	EDGE_EVACUATION_BATCH = 100
	// EDGE_EVACUATION_CONCURRENCY: drains in flight at once per director.
	EDGE_EVACUATION_CONCURRENCY = 10
	// EDGE_EVACUATION_PAGE: edge rows read per page; the cursor walks the table
	// across ticks.
	edgeEvacuationPage = 500
	// EDGE_EVACUATION_COOLDOWN_MS: a host this director drained is not drained
	// again for this long.
	edgeEvacuationCooldownMs int64 = 10 * 60_000
)

// evacuationPass starts at a random point of the key space and wraps around to
// it, so directors sweeping at once mostly drain different hosts.
type evacuationPass struct {
	origin  Identity
	cursor  Identity
	wrapped bool
}

// EdgeEvacuation is the director's evacuation sweep.
type EdgeEvacuation struct {
	database   database.RelayDatabase
	config     *EdgeRelayConfig
	admin      EdgeAdmin
	edgeCellID string
	now        func() int64
	random     func() float64

	mutex                       sync.Mutex
	pass                        *evacuationPass
	drainedAt                   map[string]int64
	timer                       *time.Timer
	stopped                     bool
	busy                        bool
	sweeping                    bool
	controlChangedWhileSweeping bool
}

// NewEdgeEvacuation mirrors the EdgeEvacuation constructor.
func NewEdgeEvacuation(db database.RelayDatabase, config *EdgeRelayConfig, admin EdgeAdmin, edgeCellID string, now func() int64, random func() float64) *EdgeEvacuation {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	if random == nil {
		random = rand.Float64
	}
	return &EdgeEvacuation{
		database:   db,
		config:     config,
		admin:      admin,
		edgeCellID: edgeCellID,
		now:        now,
		random:     random,
		drainedAt:  make(map[string]int64),
		stopped:    true,
		busy:       true,
	}
}

// Start mirrors start.
func (e *EdgeEvacuation) Start() {
	e.mutex.Lock()
	e.stopped = false
	e.mutex.Unlock()
	e.schedule(nil)
}

// Stop mirrors stop.
func (e *EdgeEvacuation) Stop() {
	e.mutex.Lock()
	e.stopped = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.mutex.Unlock()
}

// ControlChanged mirrors controlChanged: the next pass runs within
// EDGE_EVACUATION_CONTROL_DELAY_MS instead of waiting out the idle interval.
func (e *EdgeEvacuation) ControlChanged() {
	e.mutex.Lock()
	e.busy = true
	if e.stopped {
		e.mutex.Unlock()
		return
	}
	if e.sweeping {
		e.controlChangedWhileSweeping = true
		e.mutex.Unlock()
		return
	}
	if e.timer != nil {
		e.timer.Stop()
	}
	e.mutex.Unlock()
	delay := int64(float64(EDGE_EVACUATION_CONTROL_DELAY_MS) * e.random())
	e.schedule(&delay)
}

// Sweep mirrors sweep: one tick, returning how many drains the edge answered.
func (e *EdgeEvacuation) Sweep(ctx context.Context) (int64, error) {
	now := e.now()
	e.mutex.Lock()
	for key, sentAt := range e.drainedAt {
		if now-sentAt >= edgeEvacuationCooldownMs {
			delete(e.drainedAt, key)
		}
	}
	e.mutex.Unlock()
	leaving, err := e.leavingHosts(ctx)
	if err != nil {
		return 0, err
	}
	e.mutex.Lock()
	e.busy = len(leaving) >= EDGE_EVACUATION_BATCH || e.pass != nil
	e.mutex.Unlock()
	answered := int64(0)
	err = forEachBounded(leaving, EDGE_EVACUATION_CONCURRENCY, func(identity Identity) error {
		result, err := e.admin.Drain(ctx, identity.RelayHostID)
		if err != nil {
			var unavailable *EdgeAdminUnavailableError
			if !errors.As(err, &unavailable) {
				return err
			}
			warnJSON(map[string]any{
				"event":  "orca_relay_edge_drain_failed",
				"reason": unavailable.Reason,
			})
			return nil
		}
		e.mutex.Lock()
		e.drainedAt[drainKey(identity)] = e.now()
		answered++
		e.mutex.Unlock()
		fields := map[string]any{
			"event":   "orca_relay_edge_drain_sent",
			"outcome": result.Outcome,
		}
		if result.Outcome == "drained" {
			fields["controls"] = result.Controls
		}
		warnJSON(fields)
		return nil
	})
	if err != nil {
		return answered, err
	}
	// Pending fences keep the busy cadence, so their backoff (from 60 s) is
	// honoured.
	left, err := retryPendingFences(ctx, e.database, e.admin, e.edgeCellID, e.now)
	if err != nil {
		return answered, err
	}
	if left {
		e.mutex.Lock()
		e.busy = true
		e.mutex.Unlock()
	}
	return answered, nil
}

// leavingHosts mirrors leavingHosts: edge rows whose host left the cohort,
// skipping recent drains.
func (e *EdgeEvacuation) leavingHosts(ctx context.Context) ([]Identity, error) {
	leaving := make([]Identity, 0)
	e.mutex.Lock()
	if e.pass == nil {
		pass := e.newPassLocked()
		e.pass = &pass
	}
	e.mutex.Unlock()
	for range 2 {
		e.mutex.Lock()
		if e.pass == nil {
			e.mutex.Unlock()
			break
		}
		pass := *e.pass
		e.mutex.Unlock()
		rows, err := e.readPage(ctx, pass)
		if err != nil {
			return nil, err
		}
		filled := false
		for _, row := range rows {
			userID, err := text(row, "user_id")
			if err != nil {
				return nil, err
			}
			relayHostID, err := text(row, "relay_host_id")
			if err != nil {
				return nil, err
			}
			identity := Identity{UserID: userID, RelayHostID: relayHostID}
			e.mutex.Lock()
			e.pass.cursor = identity
			e.mutex.Unlock()
			// Region scope is the assign path's call alone.
			if InEdgeCohort(e.config, identity.RelayHostID, EdgeAnyRegion, &identity.UserID) {
				continue
			}
			if !MayBeOnEdge(e.config, identity.RelayHostID, &identity.UserID) {
				// leaveCeilingPermille is set below a rollout this host was
				// moved under: its asks skip the leave read, so it would be
				// re-placed without its devices. Raise the ceiling.
				errorJSON(map[string]any{"event": "orca_relay_edge_row_above_ceiling"})
			}
			e.mutex.Lock()
			_, drained := e.drainedAt[drainKey(identity)]
			e.mutex.Unlock()
			if drained {
				continue
			}
			leaving = append(leaving, identity)
			// Resume after the last host taken, so the rest of the page is read
			// next tick.
			if len(leaving) == EDGE_EVACUATION_BATCH {
				filled = true
				break
			}
		}
		if filled || len(rows) == edgeEvacuationPage {
			break
		}
		// A short page ends this half: wrap to the start of the keys, or end
		// the pass.
		e.mutex.Lock()
		if e.pass.wrapped {
			e.pass = nil
		} else {
			e.pass.wrapped = true
			e.pass.cursor = Identity{}
		}
		e.mutex.Unlock()
	}
	return leaving, nil
}

// readPage mirrors readPage: keys after the cursor; once wrapped, only up to
// the pass's origin.
func (e *EdgeEvacuation) readPage(ctx context.Context, pass evacuationPass) ([]database.SqlRow, error) {
	wrapped := ""
	params := []any{e.edgeCellID, pass.cursor.UserID, pass.cursor.UserID, pass.cursor.RelayHostID}
	if pass.wrapped {
		wrapped = `
         AND (a.user_id < ? OR (a.user_id = ? AND a.relay_host_id <= ?))`
		params = append(params, pass.origin.UserID, pass.origin.UserID, pass.origin.RelayHostID)
	}
	params = append(params, int64(edgeEvacuationPage))
	return e.database.Query(ctx,
		`SELECT a.user_id, a.relay_host_id
       FROM relay_assignments a
       WHERE a.cell_id = ? AND (a.user_id > ? OR (a.user_id = ? AND a.relay_host_id > ?))
         `+wrapped+`
       ORDER BY a.user_id, a.relay_host_id
       LIMIT ?`,
		params)
}

// newPassLocked mirrors newPass: account ids are UUIDs, so a random hex prefix
// lands anywhere in the key space.
func (e *EdgeEvacuation) newPassLocked() evacuationPass {
	prefix := fmt.Sprintf("%08x", int64(math.Floor(e.random()*0x1_0000_0000)))
	origin := Identity{UserID: prefix}
	return evacuationPass{origin: origin, cursor: origin}
}

// schedule mirrors schedule.
func (e *EdgeEvacuation) schedule(delayMs *int64) {
	e.mutex.Lock()
	if e.stopped {
		e.mutex.Unlock()
		return
	}
	interval := EDGE_EVACUATION_INTERVAL_MS
	if e.busy {
		interval = EDGE_EVACUATION_BUSY_INTERVAL_MS
	}
	delay := int64(float64(interval) * (0.75 + e.random()/2))
	if delayMs != nil {
		delay = *delayMs
	}
	e.timer = time.AfterFunc(time.Duration(delay)*time.Millisecond, func() {
		e.timerFired()
	})
	e.mutex.Unlock()
}

func (e *EdgeEvacuation) timerFired() {
	e.mutex.Lock()
	e.sweeping = true
	e.mutex.Unlock()
	_, err := e.Sweep(context.Background())
	if err != nil {
		warnJSON(map[string]any{
			"event":  "orca_relay_edge_evacuation_deferred",
			"reason": errorMessage(err),
		})
	}
	e.mutex.Lock()
	e.sweeping = false
	changed := e.controlChangedWhileSweeping
	e.controlChangedWhileSweeping = false
	e.mutex.Unlock()
	if changed {
		delay := int64(float64(EDGE_EVACUATION_CONTROL_DELAY_MS) * e.random())
		e.schedule(&delay)
		return
	}
	e.schedule(nil)
}

func drainKey(identity Identity) string {
	return identity.UserID + "\n" + identity.RelayHostID
}
