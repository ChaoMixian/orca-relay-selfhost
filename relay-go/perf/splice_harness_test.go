package perf

// This file contains a faithful, self-contained copy of the relay's websocket
// splice forwarder (apps/relay/internal/connections/splice_forwarder.go and
// socket.go). It lives here because Go's internal-package rule makes
// apps/relay/internal/connections unimportable from relay-go/perf, and the
// performance harness is not allowed to change product code. Keep this copy in
// sync with the product files when their hot path changes; each copied block
// names the source it mirrors.

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// spliceReadyState mirrors connections.ReadyState (socket.go:25-42).
type spliceReadyState int

const (
	spliceStateConnecting spliceReadyState = iota
	spliceStateOpen
	spliceStateClosing
	spliceStateClosed
)

type spliceMessageHandler func(data []byte, isBinary bool)
type spliceCloseHandler func(code int, reason string)
type spliceErrorHandler func(err error)

// spliceSocket mirrors connections.Socket (socket.go:44-70).
type spliceSocket interface {
	ReadyState() spliceReadyState
	Send(data []byte, binary bool) error
	Close(code int, reason string)
	Terminate()
	EnsureForceClose(afterMs int64)
	BufferedAmount() int64
	SetNoDelay()
	Pause()
	Resume()
	OnMessage(handler spliceMessageHandler) func()
	OnClose(handler spliceCloseHandler) func()
	OnError(handler spliceErrorHandler) func()
}

type spliceSocketHandler struct {
	id uint64
	fn any
}

// spliceGorillaSocket mirrors connections.GorillaSocket (socket.go:72-300).
type spliceGorillaSocket struct {
	conn  *websocket.Conn
	state atomic.Int32

	handlersMu sync.RWMutex
	nextID     uint64
	messages   []spliceSocketHandler
	closes     []spliceSocketHandler
	errors     []spliceSocketHandler

	writeMu  sync.Mutex
	inFlight atomic.Int64

	forceOnce  sync.Once
	forceTimer *time.Timer

	pauseMu  sync.Mutex
	paused   bool
	resumeCh chan struct{}

	closeOnce sync.Once

	localCloseMu     sync.Mutex
	localCloseCode   int
	localCloseReason string
	localClosed      bool
}

func newSpliceGorillaSocket(conn *websocket.Conn) *spliceGorillaSocket {
	socket := &spliceGorillaSocket{conn: conn, resumeCh: make(chan struct{})}
	socket.state.Store(int32(spliceStateOpen))
	go socket.readPump()
	return socket
}

func (s *spliceGorillaSocket) ReadyState() spliceReadyState {
	return spliceReadyState(s.state.Load())
}

func (s *spliceGorillaSocket) Send(data []byte, binary bool) error {
	if s.ReadyState() == spliceStateClosed {
		return errors.New("socket closed")
	}
	messageType := websocket.TextMessage
	if binary {
		messageType = websocket.BinaryMessage
	}
	s.inFlight.Add(int64(len(data)))
	defer s.inFlight.Add(-int64(len(data)))
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return s.conn.WriteMessage(messageType, data)
}

func (s *spliceGorillaSocket) Close(code int, reason string) {
	if s.ReadyState() == spliceStateClosed {
		return
	}
	s.state.Store(int32(spliceStateClosing))
	s.localCloseMu.Lock()
	s.localClosed = true
	s.localCloseCode = code
	s.localCloseReason = reason
	s.localCloseMu.Unlock()
	s.writeMu.Lock()
	_ = s.conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(code, reason),
		time.Now().Add(time.Second),
	)
	s.writeMu.Unlock()
	_ = s.conn.Close()
}

func (s *spliceGorillaSocket) Terminate() {
	s.state.Store(int32(spliceStateClosed))
	_ = s.conn.Close()
}

func (s *spliceGorillaSocket) EnsureForceClose(afterMs int64) {
	s.forceOnce.Do(func() {
		s.forceTimer = time.AfterFunc(time.Duration(afterMs)*time.Millisecond, func() {
			if s.ReadyState() != spliceStateClosed {
				s.Terminate()
			}
		})
	})
}

func (s *spliceGorillaSocket) BufferedAmount() int64 {
	return s.inFlight.Load()
}

func (s *spliceGorillaSocket) SetNoDelay() {
	if conn, ok := s.conn.UnderlyingConn().(interface{ SetNoDelay(bool) error }); ok {
		_ = conn.SetNoDelay(true)
	}
}

func (s *spliceGorillaSocket) Pause() {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if s.paused {
		return
	}
	s.paused = true
	s.resumeCh = make(chan struct{})
}

func (s *spliceGorillaSocket) Resume() {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if !s.paused {
		return
	}
	s.paused = false
	close(s.resumeCh)
}

func (s *spliceGorillaSocket) waitResumed() {
	for {
		s.pauseMu.Lock()
		if !s.paused {
			s.pauseMu.Unlock()
			return
		}
		resume := s.resumeCh
		s.pauseMu.Unlock()
		<-resume
	}
}

func (s *spliceGorillaSocket) OnMessage(handler spliceMessageHandler) func() {
	return s.addHandler(&s.messages, handler)
}

func (s *spliceGorillaSocket) OnClose(handler spliceCloseHandler) func() {
	return s.addHandler(&s.closes, handler)
}

func (s *spliceGorillaSocket) OnError(handler spliceErrorHandler) func() {
	return s.addHandler(&s.errors, handler)
}

func (s *spliceGorillaSocket) addHandler(list *[]spliceSocketHandler, handler any) func() {
	s.handlersMu.Lock()
	s.nextID++
	id := s.nextID
	*list = append(*list, spliceSocketHandler{id: id, fn: handler})
	s.handlersMu.Unlock()
	return func() { s.removeHandler(list, id) }
}

func (s *spliceGorillaSocket) removeHandler(list *[]spliceSocketHandler, id uint64) {
	s.handlersMu.Lock()
	defer s.handlersMu.Unlock()
	for index, handler := range *list {
		if handler.id == id {
			*list = append((*list)[:index], (*list)[index+1:]...)
			return
		}
	}
}

func (s *spliceGorillaSocket) handlers(list *[]spliceSocketHandler) []spliceSocketHandler {
	s.handlersMu.RLock()
	defer s.handlersMu.RUnlock()
	return append([]spliceSocketHandler(nil), *list...)
}

func (s *spliceGorillaSocket) readPump() {
	for {
		s.waitResumed()
		messageType, data, err := s.conn.ReadMessage()
		if err != nil {
			code, reason := spliceCloseCodeOf(err)
			localClosed := false
			s.localCloseMu.Lock()
			if s.localClosed {
				code = s.localCloseCode
				reason = s.localCloseReason
				localClosed = true
			}
			s.localCloseMu.Unlock()
			if !localClosed {
				for _, handler := range s.handlers(&s.errors) {
					if handlerFn, ok := handler.fn.(spliceErrorHandler); ok {
						handlerFn(err)
					}
				}
			}
			s.closeOnce.Do(func() {
				s.state.Store(int32(spliceStateClosed))
				for _, handler := range s.handlers(&s.closes) {
					if handlerFn, ok := handler.fn.(spliceCloseHandler); ok {
						handlerFn(code, reason)
					}
				}
			})
			return
		}
		binary := messageType == websocket.BinaryMessage
		// Copy because gorilla reuses its read buffer for binary messages.
		frame := append([]byte(nil), data...)
		for _, handler := range s.handlers(&s.messages) {
			if handlerFn, ok := handler.fn.(spliceMessageHandler); ok {
				handlerFn(frame, binary)
			}
		}
	}
}

func spliceCloseCodeOf(err error) (int, string) {
	closeError, ok := err.(*websocket.CloseError)
	if !ok {
		return 1006, ""
	}
	return closeError.Code, closeError.Text
}

// spliceBudget mirrors connections.ProcessQueuedByteBudget
// (splice_forwarder.go:ae).
type spliceBudget struct {
	mu     sync.Mutex
	queued int64
}

func (b *spliceBudget) Reserve(bytes int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.queued+bytes > relaycontract.RELAY_ADMISSION_BUDGETS.MaxProcessQueuedBytes {
		return false
	}
	b.queued += bytes
	return true
}

func (b *spliceBudget) Release(bytes int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.queued = max(0, b.queued-bytes)
}

func spliceFrameBytes(data []byte) int64 { return int64(len(data)) }

type spliceCloseInfo struct {
	Code    int
	Reason  string
	Trigger string
}

type spliceInput struct {
	Client           spliceSocket
	Host             spliceSocket
	Budget           *spliceBudget
	OnForwardedBytes func(bytes int64)
	OnClosed         func(closeInfo spliceCloseInfo)
}

type spliceQueuedFrame struct {
	data   []byte
	binary bool
	bytes  int64
}

type spliceState struct {
	input spliceInput

	mu      sync.Mutex
	closed  bool
	timers  map[*time.Timer]struct{}
	cleanup []func()
}

// wireSplice mirrors connections.WireSplice (splice_forwarder.go:116-166).
func wireSplice(input spliceInput) func(code int, reason string) {
	splice := &spliceState{input: input, timers: make(map[*time.Timer]struct{})}
	splice.input.Client.SetNoDelay()
	splice.input.Host.SetNoDelay()
	splice.direction(input.Client, input.Host)
	splice.direction(input.Host, input.Client)
	input.Client.OnClose(func(int, string) { splice.close(0, "", "client-closed") })
	input.Host.OnClose(func(int, string) { splice.close(0, "", "host-closed") })
	input.Client.OnError(func(err error) { splice.close(0, "", spliceErrorTrigger("client", err)) })
	input.Host.OnError(func(err error) { splice.close(0, "", spliceErrorTrigger("host", err)) })
	return func(code int, reason string) {
		if code == 0 && reason == "" {
			splice.close(0, "", "external")
			return
		}
		splice.close(code, reason, "external")
	}
}

func spliceErrorTrigger(side string, err error) string {
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "max payload") {
		return side + "-oversize-frame"
	}
	return side + "-error"
}

func (s *spliceState) close(code int, reason string, trigger string) {
	if code == 0 {
		code = int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED)
	}
	if reason == "" {
		reason = "peer connection dropped"
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	timers := s.timers
	s.timers = make(map[*time.Timer]struct{})
	cleanup := s.cleanup
	s.cleanup = nil
	s.mu.Unlock()
	for timer := range timers {
		timer.Stop()
	}
	for _, run := range cleanup {
		run()
	}
	s.input.Client.Close(code, reason)
	s.input.Host.Close(code, reason)
	if s.input.OnClosed != nil {
		s.input.OnClosed(spliceCloseInfo{Code: code, Reason: reason, Trigger: trigger})
	}
}

func (s *spliceState) direction(source spliceSocket, target spliceSocket) {
	queue := make([]spliceQueuedFrame, 0)
	var queuedBytes int64
	var wedgedSince *int64

	cleanup := func() {
		s.budgetRelease(queuedBytes + int64(len(queue))*relaycontract.RELAY_ADMISSION_BUDGETS.QueuedFrameOverheadBytes)
		queuedBytes = 0
		queue = queue[:0]
		source.Resume()
	}
	s.mu.Lock()
	s.cleanup = append(s.cleanup, cleanup)
	s.mu.Unlock()

	var flush func()
	flush = func() {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if target.ReadyState() != spliceStateOpen || source.ReadyState() != spliceStateOpen {
			s.mu.Unlock()
			s.close(0, "", "peer-gone")
			return
		}
		for len(queue) > 0 &&
			target.BufferedAmount() <= relaycontract.RELAY_ADMISSION_BUDGETS.SpliceLowWaterBytes {
			frame := queue[0]
			queue = queue[1:]
			queuedBytes -= frame.bytes
			s.budgetRelease(frame.bytes + relaycontract.RELAY_ADMISSION_BUDGETS.QueuedFrameOverheadBytes)
			_ = target.Send(frame.data, frame.binary)
		}
		if len(queue) == 0 {
			wedgedSince = nil
			source.Resume()
			s.mu.Unlock()
			return
		}
		now := time.Now().UnixMilli()
		if wedgedSince != nil &&
			now-*wedgedSince >= relaycontract.RELAY_ADMISSION_BUDGETS.SpliceWedgedTimeoutMs {
			s.mu.Unlock()
			s.close(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "wedged relay link", "wedged")
			return
		}
		var timer *time.Timer
		timer = time.AfterFunc(25*time.Millisecond, func() {
			s.mu.Lock()
			delete(s.timers, timer)
			s.mu.Unlock()
			flush()
		})
		s.timers[timer] = struct{}{}
		s.mu.Unlock()
	}

	source.OnMessage(func(data []byte, binary bool) {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		bytes := spliceFrameBytes(data)
		if len(queue) == 0 &&
			target.ReadyState() == spliceStateOpen &&
			target.BufferedAmount() <= relaycontract.RELAY_ADMISSION_BUDGETS.SpliceHighWaterBytes {
			_ = target.Send(data, binary)
			if s.input.OnForwardedBytes != nil {
				s.input.OnForwardedBytes(bytes)
			}
			s.mu.Unlock()
			return
		}
		if int64(len(queue)) >= relaycontract.RELAY_ADMISSION_BUDGETS.SpliceHardQueuedFrames {
			s.mu.Unlock()
			s.close(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay queue limit exceeded", "queue-frame-limit")
			return
		}
		if queuedBytes+bytes > relaycontract.RELAY_ADMISSION_BUDGETS.SpliceHardQueuedBytes ||
			!s.budgetReserve(bytes+relaycontract.RELAY_ADMISSION_BUDGETS.QueuedFrameOverheadBytes) {
			s.mu.Unlock()
			s.close(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay queue limit exceeded", "queue-limit")
			return
		}
		queue = append(queue, spliceQueuedFrame{data: data, binary: binary, bytes: bytes})
		queuedBytes += bytes
		if s.input.OnForwardedBytes != nil {
			s.input.OnForwardedBytes(bytes)
		}
		if wedgedSince == nil {
			now := time.Now().UnixMilli()
			wedgedSince = &now
		}
		source.Pause()
		if len(queue) == 1 {
			s.mu.Unlock()
			flush()
			return
		}
		s.mu.Unlock()
	})
}

func (s *spliceState) budgetReserve(bytes int64) bool {
	if s.input.Budget == nil {
		return true
	}
	return s.input.Budget.Reserve(bytes)
}

func (s *spliceState) budgetRelease(bytes int64) {
	if s.input.Budget == nil {
		return
	}
	s.input.Budget.Release(bytes)
}

// --- real-socket benchmark ------------------------------------------------

func startSpliceUpgradeServer(tb testing.TB) (*httptest.Server, <-chan *websocket.Conn) {
	tb.Helper()
	accepted := make(chan *websocket.Conn, 1)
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
	return server, accepted
}

func wsURL(serverURL string) string {
	return "ws" + strings.TrimPrefix(serverURL, "http")
}

func acceptSpliceConnection(tb testing.TB, accepted <-chan *websocket.Conn) *websocket.Conn {
	tb.Helper()
	select {
	case connection := <-accepted:
		if connection == nil {
			tb.Fatal("websocket upgrade failed")
		}
		return connection
	case <-time.After(10 * time.Second):
		tb.Fatal("timed out waiting for websocket upgrade")
		return nil
	}
}

func dialSpliceConnection(tb testing.TB, url string) *websocket.Conn {
	tb.Helper()
	connection, response, err := websocket.DefaultDialer.Dial(url, nil)
	if err != nil {
		if response != nil {
			_ = response.Body.Close()
		}
		tb.Fatalf("dial %s: %v", url, err)
	}
	return connection
}

func spliceFrameLabel(size int) string {
	switch size {
	case 1024:
		return "1KiB"
	case 64 * 1024:
		return "64KiB"
	case 1024 * 1024:
		return "1MiB"
	default:
		return fmt.Sprintf("%dB", size)
	}
}

// BenchmarkSpliceForward measures a full real-socket request/response loop:
// a test phone writes N websocket frames, the copied relay splice forwarder
// reads and forwards each one, and a test host reads it back. All three
// parties run in this process over loopback TCP, so reported allocations
// include the two gorilla endpoints as well as the relay.
func BenchmarkSpliceForward(b *testing.B) {
	for _, frameSize := range []int{1024, 64 * 1024, 1024 * 1024} {
		b.Run(spliceFrameLabel(frameSize), func(b *testing.B) {
			benchmarkSpliceForward(b, frameSize)
		})
	}
}

func benchmarkSpliceForward(b *testing.B, frameSize int) {
	b.Helper()
	b.ReportAllocs()

	sourceServer, sourceAccepted := startSpliceUpgradeServer(b)
	hostServer, hostAccepted := startSpliceUpgradeServer(b)
	defer sourceServer.Close()
	defer hostServer.Close()

	client := dialSpliceConnection(b, wsURL(sourceServer.URL))
	defer client.Close()
	sourceConn := acceptSpliceConnection(b, sourceAccepted)

	targetConn := dialSpliceConnection(b, wsURL(hostServer.URL))
	host := acceptSpliceConnection(b, hostAccepted)
	defer host.Close()

	readLimit := relaycontract.RELAY_PROTOCOL_LIMITS.MaxFrameBytes
	client.SetReadLimit(readLimit)
	sourceConn.SetReadLimit(readLimit)
	targetConn.SetReadLimit(readLimit)
	host.SetReadLimit(readLimit)

	closeWire := wireSplice(spliceInput{
		Client: newSpliceGorillaSocket(sourceConn),
		Host:   newSpliceGorillaSocket(targetConn),
	})

	frame := make([]byte, frameSize)
	for index := range frame {
		frame[index] = byte(index)
	}

	deadline := time.Now().Add(3 * time.Minute)
	_ = client.SetWriteDeadline(deadline)
	_ = host.SetReadDeadline(deadline)

	b.SetBytes(int64(frameSize))
	b.ResetTimer()

	var firstErr error
	var errMu sync.Mutex
	var abortOnce sync.Once
	abort := func(err error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
		abortOnce.Do(func() {
			_ = client.Close()
			_ = host.Close()
			closeWire(0, "")
		})
	}

	var wait sync.WaitGroup
	wait.Add(2)
	go func() {
		defer wait.Done()
		for index := range b.N {
			if err := client.WriteMessage(websocket.BinaryMessage, frame); err != nil {
				abort(fmt.Errorf("phone write %d: %w", index, err))
				return
			}
		}
	}()
	go func() {
		defer wait.Done()
		for index := range b.N {
			if _, _, err := host.ReadMessage(); err != nil {
				abort(fmt.Errorf("host read %d: %w", index, err))
				return
			}
		}
	}()
	wait.Wait()
	b.StopTimer()

	if firstErr != nil {
		b.Fatalf("splice stream failed: %v", firstErr)
	}
	closeWire(0, "")
}
