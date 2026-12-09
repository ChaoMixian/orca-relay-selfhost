package connections

// Port of cloud/apps/relay/src/connections/splice-forwarder.ts.

import (
	"strings"
	"sync"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// ProcessQueuedByteBudget accounts every frame the process has queued across
// splices.
type ProcessQueuedByteBudget struct {
	mu     sync.Mutex
	queued int64
}

// Reserve admits bytes if the process-wide budget allows them.
func (b *ProcessQueuedByteBudget) Reserve(bytes int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.queued+bytes > relaycontract.RELAY_ADMISSION_BUDGETS.MaxProcessQueuedBytes {
		return false
	}
	b.queued += bytes
	return true
}

// Release returns bytes to the budget.
func (b *ProcessQueuedByteBudget) Release(bytes int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.queued = max(0, b.queued-bytes)
}

// Current reports the queued byte count.
func (b *ProcessQueuedByteBudget) Current() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.queued
}

// FrameBytes is the length charged for one raw websocket frame.
func FrameBytes(data []byte) int64 {
	return int64(len(data))
}

// SpliceCloseInfo describes how a splice closed.
type SpliceCloseInfo struct {
	Code    int
	Reason  string
	Trigger string
}

// SpliceCloseFunc closes a splice. A zero code and empty reason mean the
// defaults (peer dropped / "peer connection dropped"), matching the optional
// arguments of the TypeScript close closure.
type SpliceCloseFunc func(code int, reason string)

// SpliceInput is the wireSplice input object.
type SpliceInput struct {
	Client           Socket
	Host             Socket
	Budget           *ProcessQueuedByteBudget
	OnClose          func()
	OnForwardedBytes func(bytes int64)
	OnClosed         func(closeInfo SpliceCloseInfo)
}

type queuedFrame struct {
	data   []byte
	binary bool
	bytes  int64
}

type spliceState struct {
	input SpliceInput

	mu      sync.Mutex
	closed  bool
	timers  map[*time.Timer]struct{}
	cleanup []func()
}

// WireSplice wires the two sockets together and returns the close function.
func WireSplice(input SpliceInput) SpliceCloseFunc {
	splice := &spliceState{input: input, timers: make(map[*time.Timer]struct{})}
	splice.input.Client.SetNoDelay()
	splice.input.Host.SetNoDelay()
	splice.direction(input.Client, input.Host)
	splice.direction(input.Host, input.Client)
	input.Client.OnClose(func(int, string) { splice.close(0, "", "client-closed") })
	input.Host.OnClose(func(int, string) { splice.close(0, "", "host-closed") })
	input.Client.OnError(func(err error) { splice.close(0, "", errorTrigger("client", err)) })
	input.Host.OnError(func(err error) { splice.close(0, "", errorTrigger("host", err)) })
	return func(code int, reason string) {
		if code == 0 && reason == "" {
			splice.close(0, "", "external")
			return
		}
		splice.close(code, reason, "external")
	}
}

// errorTrigger separates ws maxPayload errors so catalog-growth disconnects are
// visible.
func errorTrigger(side string, err error) string {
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
	CloseRelayWebSocket(s.input.Client, code, reason)
	CloseRelayWebSocket(s.input.Host, code, reason)
	if s.input.OnClosed != nil {
		s.input.OnClosed(SpliceCloseInfo{Code: code, Reason: reason, Trigger: trigger})
	}
	if s.input.OnClose != nil {
		s.input.OnClose()
	}
}

func (s *spliceState) direction(source Socket, target Socket) {
	queue := make([]queuedFrame, 0)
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
		if target.ReadyState() != StateOpen || source.ReadyState() != StateOpen {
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
		now := defaultNow()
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
		bytes := FrameBytes(data)
		if len(queue) == 0 &&
			target.ReadyState() == StateOpen &&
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
		queue = append(queue, queuedFrame{data: data, binary: binary, bytes: bytes})
		queuedBytes += bytes
		if s.input.OnForwardedBytes != nil {
			s.input.OnForwardedBytes(bytes)
		}
		if wedgedSince == nil {
			now := defaultNow()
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
