package connections

// Go has no shared websocket event API like the ws package; this package keeps
// the TypeScript adapters (ready state, ordered close listeners, one-shot
// message reads, pause/resume) behind Socket so the ported registry and splice
// forwarder can keep their exact event flow. GorillaSocket implements it over
// github.com/gorilla/websocket.

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// ReadyState mirrors ws.readyState.
type ReadyState int

const (
	// StateConnecting is ws.CONNECTING.
	StateConnecting ReadyState = iota
	// StateOpen is ws.OPEN.
	StateOpen
	// StateClosing is ws.CLOSING.
	StateClosing
	// StateClosed is ws.CLOSED.
	StateClosed
)

// MessageHandler receives one websocket message.
type MessageHandler func(data []byte, isBinary bool)

// CloseHandler receives a websocket close.
type CloseHandler func(code int, reason string)

// ErrorHandler receives a websocket error.
type ErrorHandler func(err error)

// Socket is the websocket behavior the connections package relies on. The
// registry is event driven like the TypeScript class: handlers are registered
// and invoked from the socket's read pump.
type Socket interface {
	ReadyState() ReadyState
	// Send writes one message; binary selects the websocket message type.
	Send(data []byte, binary bool) error
	Close(code int, reason string)
	Terminate()
	// EnsureForceClose terminates a still-open socket after afterMs. It is
	// idempotent per socket, mirroring the single force-close timer in
	// relay-websocket-close.ts.
	EnsureForceClose(afterMs int64)
	// BufferedAmount is ws.bufferedAmount for the splice backpressure check.
	BufferedAmount() int64
	SetNoDelay()
	// Pause stops reading further messages from the peer; Resume restarts it.
	Pause()
	Resume()
	// OnMessage registers a message handler and returns its cancel function.
	OnMessage(handler MessageHandler) func()
	// OnClose registers a close handler and returns its cancel function. All
	// registered handlers run, in registration order, once the socket closes.
	OnClose(handler CloseHandler) func()
	// OnError registers an error handler and returns its cancel function.
	OnError(handler ErrorHandler) func()
}

type socketHandler struct {
	id uint64
	fn any
}

// GorillaSocket adapts a gorilla websocket connection to Socket.
type GorillaSocket struct {
	conn  *websocket.Conn
	state atomic.Int32

	handlersMu sync.RWMutex
	nextID     uint64
	messages   []socketHandler
	closes     []socketHandler
	errors     []socketHandler

	writeMu  sync.Mutex
	inFlight atomic.Int64

	forceOnce  sync.Once
	forceTimer *time.Timer

	pauseMu  sync.Mutex
	paused   bool
	resumeCh chan struct{}

	closeOnce sync.Once
	readOnce  sync.Once

	localCloseMu     sync.Mutex
	localCloseCode   int
	localCloseReason string
	localClosed      bool
}

// NewGorillaSocket returns the adapter. The read pump starts with the first
// message handler so an immediately-sent first frame (host hello, relay auth)
// is buffered by TCP instead of being read before a handler exists.
func NewGorillaSocket(conn *websocket.Conn) *GorillaSocket {
	socket := &GorillaSocket{conn: conn, resumeCh: make(chan struct{})}
	socket.state.Store(int32(StateOpen))
	return socket
}

// ReadyState reports the current ready state.
func (s *GorillaSocket) ReadyState() ReadyState {
	return ReadyState(s.state.Load())
}

// Send writes one message.
func (s *GorillaSocket) Send(data []byte, binary bool) error {
	if s.ReadyState() == StateClosed {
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

// Close writes a close frame and closes the socket.
func (s *GorillaSocket) Close(code int, reason string) {
	if s.ReadyState() == StateClosed {
		return
	}
	s.state.Store(int32(StateClosing))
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

// Terminate drops the socket without a close handshake.
func (s *GorillaSocket) Terminate() {
	s.state.Store(int32(StateClosed))
	_ = s.conn.Close()
}

// EnsureForceClose starts the one-second termination bound once.
func (s *GorillaSocket) EnsureForceClose(afterMs int64) {
	s.forceOnce.Do(func() {
		s.forceTimer = time.AfterFunc(time.Duration(afterMs)*time.Millisecond, func() {
			if s.ReadyState() != StateClosed {
				s.Terminate()
			}
		})
	})
}

// BufferedAmount reports bytes currently being written.
func (s *GorillaSocket) BufferedAmount() int64 {
	return s.inFlight.Load()
}

// SetNoDelay enables TCP_NODELAY on the underlying transport.
func (s *GorillaSocket) SetNoDelay() {
	if conn, ok := s.conn.UnderlyingConn().(interface{ SetNoDelay(bool) error }); ok {
		_ = conn.SetNoDelay(true)
	}
}

// Pause stops the read pump before its next message.
func (s *GorillaSocket) Pause() {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if s.paused {
		return
	}
	s.paused = true
	s.resumeCh = make(chan struct{})
}

// Resume restarts a paused read pump.
func (s *GorillaSocket) Resume() {
	s.pauseMu.Lock()
	defer s.pauseMu.Unlock()
	if !s.paused {
		return
	}
	s.paused = false
	close(s.resumeCh)
}

func (s *GorillaSocket) waitResumed() {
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

// OnMessage registers a message handler.
func (s *GorillaSocket) OnMessage(handler MessageHandler) func() {
	return s.addHandler(&s.messages, true, handler)
}

// OnClose registers a close handler.
func (s *GorillaSocket) OnClose(handler CloseHandler) func() {
	return s.addHandler(&s.closes, false, handler)
}

// OnError registers an error handler.
func (s *GorillaSocket) OnError(handler ErrorHandler) func() {
	return s.addHandler(&s.errors, false, handler)
}

func (s *GorillaSocket) addHandler(list *[]socketHandler, startOnFirstMessage bool, handler any) func() {
	s.handlersMu.Lock()
	s.nextID++
	id := s.nextID
	*list = append(*list, socketHandler{id: id, fn: handler})
	start := startOnFirstMessage && len(*list) == 1
	s.handlersMu.Unlock()
	if start {
		s.readOnce.Do(func() { go s.readPump() })
	}
	return func() { s.removeHandler(list, id) }
}

func (s *GorillaSocket) removeHandler(list *[]socketHandler, id uint64) {
	s.handlersMu.Lock()
	defer s.handlersMu.Unlock()
	for index, handler := range *list {
		if handler.id == id {
			*list = append((*list)[:index], (*list)[index+1:]...)
			return
		}
	}
}

func (s *GorillaSocket) handlers(list *[]socketHandler) []socketHandler {
	s.handlersMu.RLock()
	defer s.handlersMu.RUnlock()
	return append([]socketHandler(nil), *list...)
}

func (s *GorillaSocket) readPump() {
	for {
		s.waitResumed()
		messageType, data, err := s.conn.ReadMessage()
		if err != nil {
			code, reason := closeCodeOf(err)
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
					if handlerFn, ok := handler.fn.(ErrorHandler); ok {
						handlerFn(err)
					}
				}
			}
			s.closeOnce.Do(func() {
				s.state.Store(int32(StateClosed))
				for _, handler := range s.handlers(&s.closes) {
					if handlerFn, ok := handler.fn.(CloseHandler); ok {
						handlerFn(code, reason)
					}
				}
			})
			return
		}
		binary := messageType == websocket.BinaryMessage
		// ReadMessage already returns a freshly allocated slice (io.ReadAll), so
		// handlers may forward it without another copy. Slow-path queueing keeps
		// ownership until the target write completes.
		for _, handler := range s.handlers(&s.messages) {
			if handlerFn, ok := handler.fn.(MessageHandler); ok {
				handlerFn(data, binary)
			}
		}
	}
}

func closeCodeOf(err error) (int, string) {
	var closeError *websocket.CloseError
	if errors.As(err, &closeError) {
		return closeError.Code, closeError.Text
	}
	return 1006, ""
}
