package database

import (
	"math"
	"sort"
	"sync"
)

// A floor above healthy US round trips (1.7-4.5 ms medians); the 10-26 director
// stalls held one connection at 52-59 ms.
const SlowConnectionMedianMS = 25

// Relative to the pool's other connections, so a far region's round trip, a
// slow database, event-loop lag or a lock convoy (which slow every connection
// alike) never retire anything.
const SlowConnectionPeerRatio = 3

// Enough statements that one lock wait or slow plan cannot retire a healthy
// connection.
const SlowConnectionWindow = 16

// A peer is judged on its latest samples this many; fewer make its median noise.
const SlowConnectionPeerMinSamples = 8

// pg-pool reuses the last-released client, so peers often sit idle through a
// stall: their latest samples may predate the slow window by seconds (10-26
// replay: up to ~30 s).
const SlowConnectionPeerSlackMS = 30_000

// Older samples describe a connection that may have recovered since.
const SlowConnectionSampleMaxAgeMS = 60_000

// Per pool: bounds reconnects if the rule ever misfires.
const SlowConnectionRetireIntervalMS = 10_000

// The tail shape (10-26 14:58 and 15:24): a normal median but statements of
// ~200/400/800 ms, the doubling of TCP retransmit backoff on one connection's
// path. Judged on the Nth-slowest statement of the last minute.
const SlowConnectionTailRank = 3
const SlowConnectionTailMS = 200
const SlowConnectionTailPeerRatio = 5

// Fewer statements than this leave a peer's tail unmeasured.
const SlowConnectionTailPeerMinSamples = 32

// Bounds memory at director rates (~20 statements/s) over the 60 s window.
const maxSamplesPerConnection = 4_096

type connectionSample struct {
	ms float64
	at int64
}

var (
	connectionSamplesMu sync.Mutex
	recentStatements    = make(map[any][]connectionSample)
)

// NoteConnectionStatement records a statement duration for a tracked
// connection. Pools without retirement keep no samples.
func NoteConnectionStatement(connectionKey any, durationMs float64) {
	connectionSamplesMu.Lock()
	defer connectionSamplesMu.Unlock()
	samples, tracked := recentStatements[connectionKey]
	if !tracked {
		return
	}
	sample := connectionSample{ms: durationMs, at: unixMilli()}
	samples = append(samples, sample)
	for len(samples) > maxSamplesPerConnection ||
		(len(samples) > 0 && sample.at-samples[0].at > int64(SlowConnectionSampleMaxAgeMS)) {
		copy(samples, samples[1:])
		samples = samples[:len(samples)-1]
	}
	recentStatements[connectionKey] = samples
}

func connectionSamplesSince(connectionKey any, from int64) []connectionSample {
	samples := recentStatements[connectionKey]
	filtered := make([]connectionSample, 0, len(samples))
	for _, sample := range samples {
		if sample.at >= from {
			filtered = append(filtered, sample)
		}
	}
	return filtered
}

// lower median: with an even window, one long statement still cannot lift it.
func medianMs(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := make([]float64, len(values))
	copy(sorted, values)
	sort.Float64s(sorted)
	return sorted[(len(sorted)-1)>>1]
}

func tailMs(samples []connectionSample) float64 {
	if len(samples) < SlowConnectionTailRank {
		return 0
	}
	sorted := make([]connectionSample, len(samples))
	copy(sorted, samples)
	sort.Slice(sorted, func(left, right int) bool { return sorted[left].ms > sorted[right].ms })
	return sorted[SlowConnectionTailRank-1].ms
}

func roundedMs(ms float64) float64 {
	return math.Round(ms*1_000) / 1_000
}

// SlowConnectionRetirement destroys a connection that is slow relative to its
// peers, so the pool dials a fresh one.
type SlowConnectionRetirement struct {
	now           func() int64
	lastRetiredAt int64
	retired       bool
	clients       map[any]struct{}
}

// NewSlowConnectionRetirement builds the per-pool detector.
func NewSlowConnectionRetirement(now func() int64) *SlowConnectionRetirement {
	if now == nil {
		now = unixMilli
	}
	return &SlowConnectionRetirement{
		now:     now,
		clients: make(map[any]struct{}),
	}
}

// TrackedClients is the number of connections this pool has released.
func (s *SlowConnectionRetirement) TrackedClients() int {
	connectionSamplesMu.Lock()
	defer connectionSamplesMu.Unlock()
	return len(s.clients)
}

// Track begins sampling a connection.
func (s *SlowConnectionRetirement) Track(connectionKey any) {
	connectionSamplesMu.Lock()
	defer connectionSamplesMu.Unlock()
	s.clients[connectionKey] = struct{}{}
	if _, tracked := recentStatements[connectionKey]; !tracked {
		recentStatements[connectionKey] = []connectionSample{}
	}
}

// Forget drops a connection's samples.
func (s *SlowConnectionRetirement) Forget(connectionKey any) {
	connectionSamplesMu.Lock()
	defer connectionSamplesMu.Unlock()
	delete(s.clients, connectionKey)
	delete(recentStatements, connectionKey)
}

// ShouldRetire reports whether the caller should destroy the connection
// instead of returning it to the pool.
func (s *SlowConnectionRetirement) ShouldRetire(connectionKey any, connectionID int) bool {
	s.clients[connectionKey] = struct{}{}
	now := s.now()
	oldest := now - int64(SlowConnectionSampleMaxAgeMS)

	connectionSamplesMu.Lock()
	// Pruned before any early return: the pool closes idle clients without
	// telling this class.
	for tracked := range s.clients {
		if len(connectionSamplesSince(tracked, oldest)) == 0 {
			delete(s.clients, tracked)
			delete(recentStatements, tracked)
		}
	}
	fresh := connectionSamplesSince(connectionKey, oldest)
	ownStart := len(fresh) - SlowConnectionWindow
	if ownStart < 0 {
		ownStart = 0
	}
	own := fresh[ownStart:]
	if len(own) < SlowConnectionWindow {
		connectionSamplesMu.Unlock()
		return false
	}
	peers := make([]any, 0, len(s.clients))
	for peer := range s.clients {
		if peer != connectionKey {
			peers = append(peers, peer)
		}
	}
	peerSamples := func(start int64) [][]connectionSample {
		from := oldest
		if start-int64(SlowConnectionPeerSlackMS) > from {
			from = start - int64(SlowConnectionPeerSlackMS)
		}
		result := make([][]connectionSample, 0, len(peers))
		for _, peer := range peers {
			result = append(result, connectionSamplesSince(peer, from))
		}
		return result
	}
	peerMedians := make([]float64, 0, len(peers))
	for _, samples := range peerSamples(own[0].at) {
		if len(samples) < SlowConnectionPeerMinSamples {
			continue
		}
		latest := samples[len(samples)-SlowConnectionPeerMinSamples:]
		values := make([]float64, len(latest))
		for index, sample := range latest {
			values[index] = sample.ms
		}
		peerMedians = append(peerMedians, medianMs(values))
	}
	peerTails := make([]float64, 0, len(peers))
	for _, samples := range peerSamples(fresh[0].at) {
		if len(samples) < SlowConnectionTailPeerMinSamples {
			continue
		}
		tail := samples[0].ms
		for _, sample := range samples[1:] {
			if sample.ms > tail {
				tail = sample.ms
			}
		}
		peerTails = append(peerTails, tail)
	}
	ownValues := make([]float64, len(own))
	for index, sample := range own {
		ownValues[index] = sample.ms
	}
	median := medianMs(ownValues)
	peerMedian := medianMs(peerMedians)
	tail := tailMs(fresh)
	peerTail := float64(0)
	for _, candidate := range peerTails {
		if candidate > peerTail {
			peerTail = candidate
		}
	}
	slowMedian := len(peerMedians) > 0 &&
		median > SlowConnectionMedianMS &&
		median >= peerMedian*SlowConnectionPeerRatio
	slowTail := len(peerTails) > 0 &&
		tail > SlowConnectionTailMS &&
		tail >= peerTail*SlowConnectionTailPeerRatio
	if !slowMedian && !slowTail {
		connectionSamplesMu.Unlock()
		return false
	}
	if s.retired && now-s.lastRetiredAt < int64(SlowConnectionRetireIntervalMS) {
		connectionSamplesMu.Unlock()
		return false
	}
	s.lastRetiredAt = now
	s.retired = true
	delete(s.clients, connectionKey)
	delete(recentStatements, connectionKey)
	freshCount := len(fresh)
	connectionSamplesMu.Unlock()

	shape := "tail"
	if slowMedian {
		shape = "median"
	}
	warnJSON(map[string]any{
		"event":        "orca_relay_postgres_slow_connection_retired",
		"connectionId": connectionID,
		"shape":        shape,
		"medianMs":     roundedMs(median),
		"peerMedianMs": roundedMs(peerMedian),
		"tailMs":       roundedMs(tail),
		"peerTailMs":   roundedMs(peerTail),
		"statements":   freshCount,
	})
	return true
}
