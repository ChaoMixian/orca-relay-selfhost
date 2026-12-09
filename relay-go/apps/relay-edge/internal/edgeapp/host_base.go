package edgeapp

// Port of cloud/apps/relay-edge/src/host-relay-base.ts and the HostRelay
// fetch/alarm surface of host-relay.ts.
//
// One HostRelay actor per relayHostId; its methods are serialized by mu, which
// is the observable equivalent of a Durable Object handling one event at a
// time. Durable storage is the object's SQLite database (EDGE_OBJECTS_DIR), and
// alarms are Go timers.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	ASSIGNMENT_CHECK_DEADLINE_MS int64 = 8_000
	NO_DEADLINE                  int64 = 1<<63 - 1
	KEEPALIVE_PROBE_MS           int64 = 10_000
	SWEEP_AT_KEY                       = "sweepAt"
	LAST_CONTROL_CLOSE_KEY             = "lastControlClose"
	LEASE_BASE_MS                int64 = 6 * 60 * 60 * 1000
	LEASE_JITTER_MS              int64 = 30 * 60 * 1000
	GENERIC_REJECT_REASON              = "relay connection rejected"
)

// ControlAttachment is one control socket's serialized state.
type ControlAttachment struct {
	K               string
	Phase           string
	Claims          EdgeClaims
	Origin          string
	Caps            map[string]struct{}
	Deadline        int64
	ChallengeID     string
	ExpectedProof   string
	HelloPrevious   *int64
	HelloSecret     *string
	Rebind          bool
	Generation      int64
	LastPongAt      *int64
	LastPingAt      *int64
	LeaseExpiresAt  *int64
	LastRefreshAt   *int64
	Place           string
	ClientKeepalive bool
	ProbeAt         *int64
	OpenedAt        *int64
	ActiveAt        *int64
}

// Session is the stored control generation.
type Session struct {
	Generation       int64        `json:"generation"`
	ResumeSecretHash string       `json:"resumeSecretHash"`
	UserID           string       `json:"userId"`
	ProfileID        string       `json:"profileId"`
	OrganizationID   string       `json:"organizationId"`
	OrphanedAt       *int64       `json:"orphanedAt"`
	CloseReason      *CloseReason `json:"closeReason,omitempty"`
}

// CloseReason is the host's own close reason, echoed on later phone 4404s.
type CloseReason struct {
	Reason    string `json:"reason"`
	ExpiresAt int64  `json:"expiresAt"`
}

// Conn is one phone connection's host-side bookkeeping.
type Conn struct {
	Phase       string                `json:"phase"`
	Generation  int64                 `json:"generation"`
	ConnTicket  string                `json:"connTicket,omitempty"`
	Reservation CredentialReservation `json:"reservation"`
}

// LastControlClose is diagnostic state read by the next activation.
type LastControlClose struct {
	GoneAt   int64 `json:"goneAt"`
	ClosedAt int64 `json:"closedAt"`
	Code     int   `json:"code"`
}

// AuthorizeResult is a splice object's authorizePhone answer.
type AuthorizeResult struct {
	OK         bool
	Code       int
	Reason     string
	ConnTicket string
	Generation int64
}

// ConfirmResult is a splice object's confirmSplice answer.
type ConfirmResult struct {
	OK    bool
	Code  int
	Hello relaycontract.RelayHello
}

type slotPick struct {
	Slot int
	At   int64
}

// HostRelay is the host-control object.
type HostRelay struct {
	registry *Registry
	env      *Env
	name     string

	mu           sync.Mutex
	db           *ObjectDB
	store        *ObjectStore
	initErr      error
	bootAt       int64
	recentPicks  []slotPick
	backend      EdgeBackend
	backendSet   bool
	backendErr   error
	sockets      map[*wsConn]*ControlAttachment
	autoResponse map[*wsConn]int64
	timer        *time.Timer
	timerGen     int64
	closed       bool
}

func newHostRelay(registry *Registry, name string) *HostRelay {
	actor := &HostRelay{
		registry:     registry,
		env:          registry.env,
		name:         name,
		bootAt:       nowMs(),
		sockets:      map[*wsConn]*ControlAttachment{},
		autoResponse: map[*wsConn]int64{},
	}
	config, err := registry.env.EdgeConfig()
	if err != nil {
		actor.initErr = err
		return actor
	}
	// Storage is lazy: an object nobody has written to has no SQLite handle
	// (and an /v1/connect for an unpushed id leaves no actor behind). A
	// persisted object still arms the alarms it had.
	if config.Backend == backendObject && persistedObjectExists(registry.env, "host:"+name) {
		if err := actor.ensureDBLocked(); err != nil {
			actor.initErr = err
			return actor
		}
		actor.armPersistedAlarmLocked()
	}
	return actor
}

func persistedObjectExists(env *Env, name string) bool {
	if env.ObjectsDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(env.ObjectsDir, objectFileName(name)+".sqlite"))
	return err == nil
}

func (h *HostRelay) ensureDBLocked() error {
	if h.initErr != nil {
		return h.initErr
	}
	if h.db != nil {
		return nil
	}
	db, err := OpenObjectDB(h.env, "host:"+h.name)
	if err != nil {
		return err
	}
	h.db = db
	return nil
}

// armPersistedAlarmLocked schedules timers that a Durable Object's stored alarm
// would already have. It reads only; an untouched object gets no storage.
func (h *HostRelay) armPersistedAlarmLocked() {
	var sweepAt int64
	found, _ := h.db.KVGet(SWEEP_AT_KEY, &sweepAt)
	if found {
		h.setTimerLocked(sweepAt)
		return
	}
	session, _ := h.sessionLocked()
	if session != nil && session.OrphanedAt != nil {
		h.setTimerLocked(*session.OrphanedAt + h.configLocked().OrphanGraceMs)
	}
}

func (h *HostRelay) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	h.timerGen++
	if h.timer != nil {
		h.timer.Stop()
	}
	for socket := range h.sockets {
		socket.abort()
	}
	if h.db != nil {
		_ = h.db.Close()
	}
}

// emptyForEviction reports an actor with no sockets and no stored tables.
func (h *HostRelay) emptyForEviction() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sockets) > 0 {
		return false
	}
	if h.db == nil {
		return true
	}
	rows, err := h.db.DB.Query(contextBackground(),
		"SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'", nil)
	return err == nil && len(rows) == 0
}

func (h *HostRelay) configLocked() *EdgeConfig {
	config, _ := h.env.EdgeConfig()
	return config
}

func (h *HostRelay) ensureStoreLocked() error {
	if h.initErr != nil {
		return h.initErr
	}
	if h.store != nil {
		return nil
	}
	if err := h.ensureDBLocked(); err != nil {
		return err
	}
	config, err := h.env.EdgeConfig()
	if err != nil {
		return err
	}
	store, err := NewObjectStore(h.db.DB, config.CellID)
	if err != nil {
		return err
	}
	h.store = store
	return nil
}

func (h *HostRelay) ensureBackendLocked() (EdgeBackend, error) {
	if h.backendSet {
		return h.backend, h.backendErr
	}
	h.backendSet = true
	config, err := h.env.EdgeConfig()
	if err != nil {
		h.backendErr = err
		return nil, err
	}
	var store *ObjectStore
	if config.Backend == backendObject {
		if err := h.ensureStoreLocked(); err != nil {
			h.backendErr = err
			return nil, err
		}
		store = h.store
	}
	h.backend, h.backendErr = h.env.EdgeBackend(store)
	return h.backend, h.backendErr
}

func (h *HostRelay) authActive(a *ControlAttachment, now int64) bool {
	return a.Phase == "active" && now <= a.Claims.Exp
}

func (h *HostRelay) keepalive(a *ControlAttachment) bool {
	return a.ClientKeepalive && h.configLocked().ClientKeepalive
}

func (h *HostRelay) lastSeenLocked(ws *wsConn, a *ControlAttachment) int64 {
	seen := int64(0)
	if a.LastPongAt != nil {
		seen = *a.LastPongAt
	}
	if answered := h.autoResponse[ws]; answered > seen {
		seen = answered
	}
	return seen
}

func (h *HostRelay) otherActiveControlsLocked(ws *wsConn) []*wsConn {
	out := []*wsConn{}
	for socket, attachment := range h.sockets {
		if socket != ws && attachment != nil && attachment.Phase == "active" {
			out = append(out, socket)
		}
	}
	return out
}

func (h *HostRelay) activeControlLocked() (*wsConn, *ControlAttachment) {
	for socket, attachment := range h.sockets {
		if attachment != nil && attachment.K == "control" && attachment.Phase == "active" {
			return socket, attachment
		}
	}
	return nil, nil
}

func (h *HostRelay) connsLocked() (map[string]*Conn, error) {
	conns := map[string]*Conn{}
	if err := h.ensureDBLocked(); err != nil {
		return conns, err
	}
	_, err := h.db.KVGet("conns", &conns)
	if err != nil {
		return conns, err
	}
	return conns, nil
}

func (h *HostRelay) saveConnsLocked(conns map[string]*Conn) {
	_ = h.db.KVPut("conns", conns)
}

func (h *HostRelay) sessionLocked() (*Session, error) {
	if err := h.ensureDBLocked(); err != nil {
		return nil, err
	}
	session := &Session{}
	found, err := h.db.KVGet("session", session)
	if err != nil || !found {
		return nil, err
	}
	return session, nil
}

func (h *HostRelay) saveSessionLocked(session *Session) {
	_ = h.db.KVPut("session", session)
}

func (h *HostRelay) spliceFor(connID string) *SpliceRelay {
	object := connID
	if parsed, ok := parseConnID(connID); ok {
		object = parsed.Object
	}
	return h.registry.Splice(object)
}

func (h *HostRelay) releaseConnLocked(connID string, conn *Conn) {
	backend, err := h.ensureBackendLocked()
	if err != nil {
		return
	}
	if conn.Phase == "pending" {
		_ = backend.FailReservation(conn.Reservation)
		return
	}
	_ = backend.DeactivateBasis(connID)
}

// closeSplicesLocked closes every matching connection and releases it.
func (h *HostRelay) closeSplicesLocked(filter func(*Conn) bool, code int, reason string) {
	conns, err := h.connsLocked()
	if err != nil || h.db == nil {
		return
	}
	ids := []string{}
	for id, conn := range conns {
		if filter(conn) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	closed := make([]*Conn, 0, len(ids))
	for _, id := range ids {
		closed = append(closed, conns[id])
		h.spliceFor(id).CloseSplice(id, code, reason)
		delete(conns, id)
	}
	h.saveConnsLocked(conns)
	for index, id := range ids {
		h.releaseConnLocked(id, closed[index])
	}
}

// HandleControl upgrades a verified host control request.
func (h *HostRelay) HandleControl(writer http.ResponseWriter, request *http.Request, claims EdgeClaims, origin, place string) {
	h.mu.Lock()
	if h.closed || h.initErr != nil {
		h.mu.Unlock()
		http.Error(writer, "", http.StatusInternalServerError)
		return
	}
	if err := h.ensureDBLocked(); err != nil {
		h.initErr = err
		h.mu.Unlock()
		http.Error(writer, "", http.StatusInternalServerError)
		return
	}
	h.closeSilentControlsLocked(nowMs())
	capsHeader := request.Header.Get(relaycontract.RELAY_HOST_CAPABILITIES_HEADER)
	caps := relaycontract.ParseRelayHostCapabilities(capsHeader)
	socket, ok := upgradeRequest(writer, request)
	if !ok {
		h.mu.Unlock()
		return
	}
	now := nowMs()
	opened := now
	socket.kind = "control"
	h.sockets[socket] = &ControlAttachment{
		K:        "control",
		Phase:    "hello",
		Claims:   claims,
		Origin:   origin,
		Caps:     caps,
		Place:    place,
		Deadline: now + relaycontract.RELAY_PROTOCOL_LIMITS.FirstFrameDeadlineMs,
		OpenedAt: &opened,
	}
	h.rescheduleLocked()
	h.mu.Unlock()

	socket.conn.SetReadLimit(CONTROL_MAX_FRAME_BYTES)
	go h.readLoop(socket)
}

func (h *HostRelay) readLoop(socket *wsConn) {
	for {
		messageType, data, err := socket.conn.ReadMessage()
		if err != nil {
			h.onSocketGone(socket, readCloseCode(err), readCloseReason(err), nowMs())
			return
		}
		if messageType == 1 && string(data) == relaycontract.RELAY_CLIENT_KEEPALIVE_FRAME {
			h.mu.Lock()
			h.autoResponse[socket] = nowMs()
			h.mu.Unlock()
			socket.writeText(relaycontract.RELAY_CLIENT_KEEPALIVE_ACK_FRAME)
			continue
		}
		h.onControl(socket, messageType, data)
	}
}

func (h *HostRelay) onSocketGone(ws *wsConn, code int, reason string, goneAt int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onSocketGoneLocked(ws, code, reason, goneAt)
}

func (h *HostRelay) onSocketGoneLocked(ws *wsConn, code int, reason string, goneAt int64) {
	a, ok := h.sockets[ws]
	if !ok || a == nil {
		return
	}
	delete(h.sockets, ws)
	delete(h.autoResponse, ws)
	if a.K == "control" && a.Phase == "active" {
		metric(h.env, metricControlClose, 1, intLabel(code), nil, "", a.Place)
	}
	if a.K == "control" && a.Phase == "active" {
		if active, _ := h.activeControlLocked(); active == nil {
			_ = h.db.KVPut(LAST_CONTROL_CLOSE_KEY, LastControlClose{GoneAt: goneAt, ClosedAt: nowMs(), Code: code})
			session, _ := h.sessionLocked()
			if session != nil && session.Generation == a.Generation {
				orphaned := goneAt
				session.OrphanedAt = &orphaned
				if hostReason := relaycontract.RelayHostCloseReasonFrom(reason); hostReason != nil {
					session.CloseReason = &CloseReason{Reason: string(*hostReason), ExpiresAt: nowMs() + relaycontract.ASSIGNMENT_LIMITS.DormantTTLMs}
				}
				h.saveSessionLocked(session)
			}
			h.closeSplicesLocked(func(c *Conn) bool { return c.Phase == "pending" }, int(relaycontract.RelayCloseCodeHostOffline), "")
		}
	}
	h.rescheduleLocked()
}

func intLabel(code int) string {
	if code == 0 {
		return "0"
	}
	return jsonNumber(code)
}

func jsonNumber(value int) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func (h *HostRelay) rescheduleLocked() {
	if h.closed {
		return
	}
	if err := h.ensureDBLocked(); err != nil {
		return
	}
	now := nowMs()
	next := int64(NO_DEADLINE)
	for socket, a := range h.sockets {
		if a == nil {
			continue
		}
		if a.K != "control" || a.Phase != "active" {
			if a.Deadline < next {
				next = a.Deadline
			}
			continue
		}
		if candidate := a.Claims.Exp + relaycontract.CONTROL_CONTINUITY_LIMITS.ExpiredAuthExistingSpliceGraceMs + 1; candidate < next {
			next = candidate
		}
		if a.LeaseExpiresAt != nil {
			if candidate := *a.LeaseExpiresAt + 1; candidate < next {
				next = candidate
			}
		}
		if !h.keepalive(a) {
			candidate := int64(0)
			if a.LastPingAt != nil {
				candidate = *a.LastPingAt
			}
			if candidate += h.configLocked().PingIntervalMs; candidate < next {
				next = candidate
			}
			continue
		}
		seen := h.lastSeenLocked(socket, a)
		if a.ProbeAt != nil && *a.ProbeAt >= seen {
			if candidate := *a.ProbeAt + KEEPALIVE_PROBE_MS; candidate < next {
				next = candidate
			}
			continue
		}
		conns, _ := h.connsLocked()
		if len(conns) > 0 {
			if candidate := seen + h.configLocked().SilenceTimeout + 1; candidate < next {
				next = candidate
			}
		}
	}
	session, _ := h.sessionLocked()
	if session != nil && session.OrphanedAt != nil {
		if candidate := *session.OrphanedAt + h.configLocked().OrphanGraceMs; candidate < next {
			next = candidate
		}
	}
	config := h.configLocked()
	if config != nil && config.Backend == backendObject {
		var sweepAt int64
		found, err := h.db.KVGet(SWEEP_AT_KEY, &sweepAt)
		if err != nil || !found {
			sweepAt = now + config.SweepInterval
			_ = h.db.KVPut(SWEEP_AT_KEY, sweepAt)
		}
		if sweepAt < next {
			next = sweepAt
		}
	}
	if directorConfig(h.env) != nil {
		pending := &UserIndexPending{}
		if found, _ := h.db.KVGet(USER_INDEX_PENDING_KEY, pending); found {
			if pending.RetryAt < next {
				next = pending.RetryAt
			}
		}
	}
	if next == NO_DEADLINE {
		h.stopTimerLocked()
		return
	}
	if next < now+1 {
		next = now + 1
	}
	h.setTimerLocked(next)
}

func (h *HostRelay) stopTimerLocked() {
	h.timerGen++
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
}

func (h *HostRelay) setTimerLocked(at int64) {
	h.timerGen++
	generation := h.timerGen
	if h.timer != nil {
		h.timer.Stop()
	}
	delay := time.Duration(at-nowMs()) * time.Millisecond
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	h.timer = time.AfterFunc(delay, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if generation != h.timerGen || h.closed {
			return
		}
		h.alarmLocked()
	})
}
