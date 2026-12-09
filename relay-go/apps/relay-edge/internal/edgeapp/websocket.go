package edgeapp

// WebSocket plumbing shared by the host and splice actors. gorilla/websocket
// stands in for the Workers WebSocketPair/Hibernation API.

import (
	"encoding/json"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

const closeWriteTimeout = 2 * time.Second

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(*http.Request) bool { return true },
	Subprotocols:    nil,
}

type wsConn struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
	kind    string
	connID  string
	guard   spliceGuard
	closed  atomic.Bool
}

func newWSConn(conn *websocket.Conn, kind, connID string) *wsConn {
	return &wsConn{conn: conn, kind: kind, connID: connID}
}

func (w *wsConn) writeText(text string) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() {
		return
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_ = w.conn.WriteMessage(websocket.TextMessage, []byte(text))
}

func (w *wsConn) writeBinary(data []byte) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closed.Load() {
		return
	}
	_ = w.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_ = w.conn.WriteMessage(websocket.BinaryMessage, data)
}

func (w *wsConn) writeMessage(text bool, data []byte) {
	if text {
		w.writeText(string(data))
	} else {
		w.writeBinary(data)
	}
}

func (w *wsConn) sendJSON(payload any) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return
	}
	w.writeText(string(encoded))
}

func (w *wsConn) close(code int, reason string) {
	if w.closed.Swap(true) {
		return
	}
	w.writeMu.Lock()
	_ = w.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(closeWriteTimeout))
	_ = w.conn.Close()
	w.writeMu.Unlock()
}

// abort drops the socket without a close frame (an object reset).
func (w *wsConn) abort() {
	if w.closed.Swap(true) {
		return
	}
	_ = w.conn.Close()
}

func readCloseCode(err error) int {
	if err == nil {
		return 1006
	}
	if closeError, ok := err.(*websocket.CloseError); ok {
		return closeError.Code
	}
	return 1006
}

func readCloseReason(err error) string {
	if closeError, ok := err.(*websocket.CloseError); ok {
		return closeError.Text
	}
	return ""
}

// upgradeRequest performs the HTTP upgrade and returns the server socket.
func upgradeRequest(writer http.ResponseWriter, request *http.Request) (*wsConn, bool) {
	conn, err := upgrader.Upgrade(writer, request, nil)
	if err != nil {
		return nil, false
	}
	return newWSConn(conn, "", ""), true
}
