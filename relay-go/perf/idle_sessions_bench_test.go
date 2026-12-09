package perf

// Idle host-session footprint. The real registry is internal; this harness
// creates real loopback websocket control connections (the read-pump cost is
// the copied GorillaSocket in splice_harness_test.go), a heartbeating goroutine
// per session (host_control.go:695-711) and the per-session maps allocated at
// host_control.go:290-292. Memory and goroutine deltas come from runtime
// metrics.

import (
	"net/http"
	"net/http/httptest"
	"runtime"
	"runtime/metrics"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type idlePendingConn struct {
	connID    string
	connToken string
	reserved  int64
}

// idleHostSession mirrors the per-session memory shape of
// connections.HostSession (host_session_registry.go:101-142).
type idleHostSession struct {
	sub             string
	relayHostID     string
	generation      int64
	assignmentEpoch int64
	controlWiredAt  int64
	leaseExpiresAt  int64
	lastPongAt      int64
	appVersion      string
	state           string
	authorityRev    int64
	controlActivity *string
	activeConnIDs   map[string]struct{}
	activeSplices   map[string]func(int, string)
	pendingConns    map[string]*idlePendingConn
	rttSamples      []int64
	heartbeatStop   chan struct{}
	socket          *spliceGorillaSocket
}

type idleFootprintResult struct {
	skip           bool
	skipReason     string
	sessions       int
	totalBytes     uint64
	totalGoroutine uint64
	socketBytes    uint64
	socketGorout   uint64
	stateBytes     uint64
	stateGoroutine uint64
}

func readRuntimeMetric(name string) uint64 {
	samples := []metrics.Sample{{Name: name}}
	metrics.Read(samples)
	sample := samples[0]
	switch sample.Value.Kind() {
	case metrics.KindUint64:
		return sample.Value.Uint64()
	case metrics.KindFloat64:
		return uint64(sample.Value.Float64())
	default:
		return 0
	}
}

func settleRuntime() {
	runtime.GC()
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	runtime.Gosched()
}

func measureIdleFootprint(sessions int) idleFootprintResult {
	settleRuntime()
	baseBytes := readRuntimeMetric("/memory/classes/heap/objects:bytes")
	baseGoroutines := readRuntimeMetric("/sched/goroutines:goroutines")

	accepted := make(chan *websocket.Conn, sessions)
	upgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     func(*http.Request) bool { return true },
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		connection, err := upgrader.Upgrade(writer, request, nil)
		if err != nil {
			accepted <- nil
			return
		}
		accepted <- connection
	}))
	url := wsURL(server.URL)

	clients := make([]*websocket.Conn, 0, sessions)
	relaySockets := make([]*spliceGorillaSocket, 0, sessions)
	var handlerHits atomic.Int64
	fail := func(reason string) idleFootprintResult {
		for _, client := range clients {
			_ = client.Close()
		}
		for _, socket := range relaySockets {
			socket.Terminate()
		}
		server.Close()
		return idleFootprintResult{skip: true, skipReason: reason, sessions: sessions}
	}

	for range sessions {
		client, response, err := websocket.DefaultDialer.Dial(url, nil)
		if err != nil {
			if response != nil {
				_ = response.Body.Close()
			}
			return fail("dial loopback websocket: " + err.Error())
		}
		client.SetReadLimit(1 << 20)
		relayConn := <-accepted
		if relayConn == nil {
			_ = client.Close()
			return fail("loopback websocket upgrade failed")
		}
		relayConn.SetReadLimit(1 << 20)
		socket := newSpliceGorillaSocket(relayConn)
		socket.SetNoDelay()
		socket.OnMessage(func([]byte, bool) { handlerHits.Add(1) })
		socket.OnClose(func(int, string) {})
		socket.OnError(func(error) {})
		clients = append(clients, client)
		relaySockets = append(relaySockets, socket)
	}
	settleRuntime()
	socketBytes := readRuntimeMetric("/memory/classes/heap/objects:bytes")
	socketGoroutines := readRuntimeMetric("/sched/goroutines:goroutines")

	hostSessions := make([]*idleHostSession, 0, sessions)
	for index := range sessions {
		activityID := "control:" + itoaIdle(index)
		session := &idleHostSession{
			sub:             "user-" + itoaIdle(index),
			relayHostID:     "host-" + itoaIdle(index),
			generation:      int64(index + 1),
			assignmentEpoch: 1,
			controlWiredAt:  time.Now().UnixMilli(),
			leaseExpiresAt:  time.Now().Add(6 * time.Hour).UnixMilli(),
			lastPongAt:      time.Now().UnixMilli(),
			appVersion:      "1.2.3",
			state:           "active",
			controlActivity: &activityID,
			activeConnIDs:   make(map[string]struct{}),
			activeSplices:   make(map[string]func(int, string)),
			pendingConns:    make(map[string]*idlePendingConn),
			rttSamples:      make([]int64, 0, 8),
			heartbeatStop:   make(chan struct{}),
			socket:          relaySockets[index],
		}
		stop := session.heartbeatStop
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					handlerHits.Add(1)
				}
			}
		}()
		hostSessions = append(hostSessions, session)
	}
	settleRuntime()
	totalBytes := readRuntimeMetric("/memory/classes/heap/objects:bytes")
	totalGoroutines := readRuntimeMetric("/sched/goroutines:goroutines")

	result := idleFootprintResult{
		sessions:       sessions,
		totalBytes:     totalBytes - baseBytes,
		totalGoroutine: totalGoroutines - baseGoroutines,
		socketBytes:    socketBytes - baseBytes,
		socketGorout:   socketGoroutines - baseGoroutines,
		stateBytes:     totalBytes - socketBytes,
		stateGoroutine: totalGoroutines - socketGoroutines,
	}

	for _, session := range hostSessions {
		close(session.heartbeatStop)
	}
	for _, client := range clients {
		_ = client.Close()
	}
	for _, socket := range relaySockets {
		socket.Terminate()
	}
	server.Close()
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > int(baseGoroutines)+2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	runtime.KeepAlive(hostSessions)
	return result
}

func itoaIdle(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	index := len(digits)
	for value > 0 {
		index--
		digits[index] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[index:])
}

// TestIdleHostSessionFootprint measures per-session heap and goroutine cost for
// 1k idle host control sessions using runtime metrics.
func TestIdleHostSessionFootprint(t *testing.T) {
	const sessions = 1000
	result := measureIdleFootprint(sessions)
	if result.skip {
		t.Skip(result.skipReason)
	}
	perSession := func(value uint64) float64 { return float64(value) / float64(result.sessions) }
	t.Logf("idle host sessions: %d", result.sessions)
	t.Logf("heap total:         %.0f B/session", perSession(result.totalBytes))
	t.Logf("goroutines total:   %.3f goroutines/session", perSession(result.totalGoroutine))
	t.Logf("loopback ws pair:   %.0f B/session (includes the in-process test client)", perSession(result.socketBytes))
	t.Logf("read-pump goroutines: %.3f goroutines/session", perSession(result.socketGorout))
	t.Logf("session state:      %.0f B/session", perSession(result.stateBytes))
	t.Logf("heartbeat goroutines: %.3f goroutines/session", perSession(result.stateGoroutine))
}
