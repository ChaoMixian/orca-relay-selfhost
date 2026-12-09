package main

// Port of cloud/apps/connector-wake/src/connector-host.ts.
//
// One Durable Object per connector host is replaced by one serialized
// in-process actor (ConnectorHost). It holds only the host's wake socket: no
// storage, no alarms, no timers.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
	"github.com/gorilla/websocket"
)

const (
	HOST_ID_HEADER = "x-wake-host"
	PLACE_HEADER   = "x-wake-place"
)

// WakeResult is one per-host wake outcome.
type WakeResult string

const (
	WakeDelivered WakeResult = "delivered"
	WakeNoSocket  WakeResult = "no_socket"
	WakeError     WakeResult = "error"
)

// SpikePlace is the spike-only object placement answer.
type SpikePlace struct {
	Colo    *string  `json:"colo"`
	Sockets []string `json:"sockets"`
}

// Host is one object per connector host.
type Host interface {
	// ServeUpgrade handles the forwarded desktop upgrade.
	ServeUpgrade(w http.ResponseWriter, request *http.Request) error
	// Wake sends the content-free frame for kind.
	Wake(kind connectorcontract.ConnectorWakeKind) WakeResult
	HealthCheck() bool
	SpikePlace(ctx context.Context) SpikePlace
}

// HostRegistry maps an object name to its host object.
type HostRegistry interface {
	Get(objectName string) Host
}

// ActorRegistry is the in-process Durable Object namespace.
type ActorRegistry struct {
	env *Env

	mu     sync.Mutex
	actors map[string]*ConnectorHost
}

// NewActorRegistry builds an empty namespace.
func NewActorRegistry(env *Env) *ActorRegistry {
	return &ActorRegistry{env: env, actors: map[string]*ConnectorHost{}}
}

// Get returns the actor for objectName, creating it on first use.
func (registry *ActorRegistry) Get(objectName string) Host {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	if actor, ok := registry.actors[objectName]; ok {
		return actor
	}
	actor := &ConnectorHost{env: registry.env, sockets: map[*hostSocket]struct{}{}}
	registry.actors[objectName] = actor
	return actor
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(*http.Request) bool { return true },
}

type hostSocket struct {
	conn     *websocket.Conn
	writeMu  sync.Mutex
	hostID   string
	openedAt time.Time
	place    string
}

// ConnectorHost serializes a host's wake sockets. opsMu makes an upgrade and a
// wake atomic with respect to each other, as the Durable Object runtime did;
// mu guards only the in-memory socket map, so no network write holds it.
type ConnectorHost struct {
	env *Env

	opsMu              sync.Mutex
	mu                 sync.Mutex
	sockets            map[*hostSocket]struct{}
	wokenWithoutSocket bool
}

func frameOver(messageType int, message []byte, limit int) bool {
	if messageType == websocket.BinaryMessage {
		return len(message) > limit
	}
	// TS: if (message.length * 3 <= limit) return false; return
	// message.length > limit || TextEncoder().encode(message).byteLength > limit.
	length := len(utf16.Encode([]rune(string(message))))
	if length*3 <= limit {
		return false
	}
	return length > limit || len(message) > limit
}

// ServeUpgrade implements the object's fetch for an authenticated upgrade.
func (host *ConnectorHost) ServeUpgrade(w http.ResponseWriter, request *http.Request) error {
	hostID := request.Header.Get(HOST_ID_HEADER)
	if hostID == "" {
		w.WriteHeader(http.StatusNotFound)
		return nil
	}
	place := request.Header.Get(PLACE_HEADER)
	conn, err := upgrader.Upgrade(w, request, nil)
	if err != nil {
		return err
	}
	// Bounded reads: an authenticated client cannot make ReadMessage buffer an
	// entire oversized frame before the protocol check sees it.
	conn.SetReadLimit(connectorcontract.CONNECTOR_WAKE_MAX_INBOUND_FRAME_BYTES)
	socket := &hostSocket{conn: conn, hostID: hostID, openedAt: host.env.now(), place: place}

	host.opsMu.Lock()
	host.mu.Lock()
	older := make([]*hostSocket, 0, len(host.sockets))
	for existing := range host.sockets {
		older = append(older, existing)
	}
	host.sockets[socket] = struct{}{}
	reason := ""
	if host.wokenWithoutSocket {
		reason = "raced"
	}
	label := "new"
	if len(older) > 0 {
		label = "replaced"
	}
	host.wokenWithoutSocket = false
	host.mu.Unlock()
	// The newer socket wins; older ones close 4409 before the open is counted.
	for _, existing := range older {
		host.drop(existing, connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.REPLACED, "replaced")
	}
	host.opsMu.Unlock()
	Metric(host.env, SocketOpen, 1, label, nil, reason, place, "")

	go host.readLoop(socket)
	return nil
}

// Wake implements the Worker's admin wake RPC. The socket set is snapshotted
// under mu, then each write happens outside it with a bounded deadline, so one
// backpressured desktop cannot block the host's state or the admin fan-out.
func (host *ConnectorHost) Wake(kind connectorcontract.ConnectorWakeKind) WakeResult {
	frame := connectorcontract.ConnectorWakeFrame(kind)
	host.opsMu.Lock()
	defer host.opsMu.Unlock()
	host.mu.Lock()
	if len(host.sockets) == 0 {
		host.wokenWithoutSocket = true
		host.mu.Unlock()
		return WakeNoSocket
	}
	sockets := make([]*hostSocket, 0, len(host.sockets))
	for socket := range host.sockets {
		sockets = append(sockets, socket)
	}
	host.mu.Unlock()
	sent := false
	for _, socket := range sockets {
		if err := host.writeSocket(socket, frame); err != nil {
			host.drop(socket, 1011, "send failed")
			continue
		}
		sent = true
	}
	if sent {
		return WakeDelivered
	}
	return WakeError
}

// HealthCheck answers the canary probe.
func (host *ConnectorHost) HealthCheck() bool { return true }

var coloPattern = regexp.MustCompile(`(?m)^colo=(\w+)$`)

// SpikePlace reports where this object runs and its sockets' connect places.
func (host *ConnectorHost) SpikePlace(ctx context.Context) SpikePlace {
	trace := ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://cloudflare.com/cdn-cgi/trace", nil)
	if err == nil {
		response, fetchErr := host.env.httpClient().Do(request)
		if fetchErr == nil {
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 4096))
			_ = response.Body.Close()
			if readErr == nil {
				trace = string(body)
			}
		}
	}
	var colo *string
	if match := coloPattern.FindStringSubmatch(trace); match != nil {
		value := match[1]
		colo = &value
	}
	host.mu.Lock()
	sockets := make([]string, 0, len(host.sockets))
	for socket := range host.sockets {
		sockets = append(sockets, socket.place)
	}
	host.mu.Unlock()
	return SpikePlace{Colo: colo, Sockets: sockets}
}

func (host *ConnectorHost) writeSocket(socket *hostSocket, frame string) error {
	socket.writeMu.Lock()
	defer socket.writeMu.Unlock()
	_ = socket.conn.SetWriteDeadline(time.Now().Add(host.env.writeTimeout()))
	return socket.conn.WriteMessage(websocket.TextMessage, []byte(frame))
}

func (host *ConnectorHost) closeSocket(socket *hostSocket, code int, reason string) {
	timeout := time.Second
	if configured := host.env.writeTimeout(); configured < timeout {
		timeout = configured
	}
	socket.writeMu.Lock()
	_ = socket.conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(timeout))
	_ = socket.conn.Close()
	socket.writeMu.Unlock()
}

// drop removes the socket (counting its close once) and closes it without
// holding the host's state lock across the network write.
func (host *ConnectorHost) drop(socket *hostSocket, code int, reason string) {
	host.mu.Lock()
	host.goneLocked(socket, code)
	host.mu.Unlock()
	host.closeSocket(socket, code, reason)
}

func (host *ConnectorHost) goneLocked(socket *hostSocket, code int) {
	if _, ok := host.sockets[socket]; !ok {
		return
	}
	delete(host.sockets, socket)
	Metric(host.env, SocketClose, 1, strconv.Itoa(code), nil, "", socket.place, "")
}

func (host *ConnectorHost) readLoop(socket *hostSocket) {
	for {
		messageType, message, err := socket.conn.ReadMessage()
		if err != nil {
			// The read limit rejects before the whole frame is buffered; close
			// with the contract's FRAME_TOO_BIG code, as the explicit check does.
			if errors.Is(err, websocket.ErrReadLimit) {
				host.mu.Lock()
				Metric(host.env, Refuse, 1, strconv.Itoa(connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG), nil, "frame", socket.place, "")
				host.goneLocked(socket, connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG)
				host.mu.Unlock()
				host.closeSocket(socket, connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG, "frame too big")
				return
			}
			code := 1006
			var closeErr *websocket.CloseError
			if errors.As(err, &closeErr) {
				code = closeErr.Code
			}
			host.mu.Lock()
			host.goneLocked(socket, code)
			host.mu.Unlock()
			_ = socket.conn.Close()
			return
		}
		if !frameOver(messageType, message, connectorcontract.CONNECTOR_WAKE_MAX_INBOUND_FRAME_BYTES) {
			if messageType == websocket.TextMessage && string(message) == connectorcontract.CONNECTOR_WAKE_KEEPALIVE_FRAME {
				if err := host.writeSocket(socket, connectorcontract.CONNECTOR_WAKE_KEEPALIVE_ACK_FRAME); err != nil {
					host.mu.Lock()
					host.goneLocked(socket, 1006)
					host.mu.Unlock()
					_ = socket.conn.Close()
					return
				}
			}
			continue
		}
		host.mu.Lock()
		Metric(host.env, Refuse, 1, strconv.Itoa(connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG), nil, "frame", socket.place, "")
		host.goneLocked(socket, connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG)
		host.mu.Unlock()
		host.closeSocket(socket, connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG, "frame too big")
		return
	}
}

// CloseSocket answers an upgrade and closes it at once, without touching an
// object. It mirrors closedSocket in index.ts.
func CloseSocket(w http.ResponseWriter, request *http.Request, code int, reason string) {
	conn, err := upgrader.Upgrade(w, request, nil)
	if err != nil {
		return
	}
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(time.Second))
	_ = conn.Close()
}
