package edgeapp

// Port of cloud/apps/relay-edge/src/splice-relay.ts and splice-state.ts.

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// SplicePhase is one connection's phase.
type SplicePhase string

const (
	SpliceAuth    SplicePhase = "auth"
	SplicePending SplicePhase = "pending"
	SpliceSpliced SplicePhase = "spliced"
)

// SpliceState is one connection's stored state.
type SpliceState struct {
	ConnID      string
	RelayHostID string
	Phase       SplicePhase
	Deadline    int64
	ConnTicket  string
	Generation  int64
}

type spliceGuard struct {
	silentBytes int64
	windowStart int64
	place       string
	sentBytes   int64
	sentFrames  int64
}

// SpliceRelay is one pooled slot object.
type SpliceRelay struct {
	registry *Registry
	env      *Env
	name     string

	mu       sync.Mutex
	states   map[string]*SpliceState
	sockets  map[*wsConn]struct{}
	timer    *time.Timer
	timerGen int64
	closed   bool
}

func newSpliceRelay(registry *Registry, name string) *SpliceRelay {
	return &SpliceRelay{registry: registry, env: registry.env, name: name, states: map[string]*SpliceState{}, sockets: map[*wsConn]struct{}{}}
}

// HandleUpgrade upgrades one phone or host-data socket.
func (s *SpliceRelay) HandleUpgrade(writer http.ResponseWriter, request *http.Request, kind, connID, place string) {
	parsed, ok := parseConnID(connID)
	if !ok {
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	s.mu.Lock()
	if kind == "abort" {
		s.resetLocked()
		s.mu.Unlock()
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	now := nowMs()
	if kind == "phone" {
		if _, exists := s.states[connID]; exists {
			s.mu.Unlock()
			writer.WriteHeader(http.StatusConflict)
			return
		}
		s.sweepOrphansLocked()
		socket, upgraded := upgradeRequest(writer, request)
		if !upgraded {
			s.mu.Unlock()
			return
		}
		socket.kind = "phone"
		socket.connID = connID
		socket.guard = spliceGuard{windowStart: now, place: place}
		s.sockets[socket] = struct{}{}
		s.states[connID] = &SpliceState{ConnID: connID, RelayHostID: parsed.RelayHostID, Phase: SpliceAuth, Deadline: now + relaycontract.RELAY_PROTOCOL_LIMITS.FirstFrameDeadlineMs}
		metric(s.env, metricPhoneOpen, 1, "", nil, "", place)
		s.rescheduleLocked()
		s.mu.Unlock()
		socket.conn.SetReadLimit(relaycontract.RELAY_PROTOCOL_LIMITS.MaxFrameBytes)
		go s.readLoop(socket)
		return
	}
	if kind != "data" {
		s.mu.Unlock()
		writer.WriteHeader(http.StatusNotFound)
		return
	}
	state := s.states[connID]
	if state == nil || state.Phase != SplicePending || s.socketLocked(connID, "data") != nil {
		socket, upgraded := upgradeRequest(writer, request)
		if upgraded {
			socket.kind = "reject"
			socket.connID = connID
			socket.close(int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid host data ticket")
		}
		s.mu.Unlock()
		return
	}
	socket, upgraded := upgradeRequest(writer, request)
	if !upgraded {
		s.mu.Unlock()
		return
	}
	socket.kind = "data"
	socket.connID = connID
	socket.guard = spliceGuard{windowStart: now, place: place}
	s.sockets[socket] = struct{}{}
	s.rescheduleLocked()
	s.mu.Unlock()
	socket.conn.SetReadLimit(relaycontract.RELAY_PROTOCOL_LIMITS.MaxFrameBytes)
	go s.readLoop(socket)
}

func (s *SpliceRelay) readLoop(socket *wsConn) {
	for {
		messageType, data, err := socket.conn.ReadMessage()
		if err != nil {
			s.teardown(socket, readCloseCode(err))
			return
		}
		s.onMessage(socket, messageType, data)
	}
}

func (s *SpliceRelay) onMessage(socket *wsConn, messageType int, data []byte) {
	s.mu.Lock()
	state := s.states[socket.connID]
	if state == nil {
		s.mu.Unlock()
		return
	}
	if state.Phase == SpliceSpliced {
		s.forwardLocked(socket, state.ConnID, socket.kind, messageType, data)
		s.mu.Unlock()
		return
	}
	kind := socket.kind
	s.mu.Unlock()
	if kind == "phone" {
		if state.Phase == SpliceAuth {
			s.onRelayAuth(socket, messageType, data)
		}
		return
	}
	if kind == "data" {
		s.onHostDataAuth(socket, messageType, data)
	}
}

func (s *SpliceRelay) onRelayAuth(socket *wsConn, messageType int, data []byte) {
	if messageType != 1 {
		s.phoneFail(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "binary relay-auth")
		return
	}
	var object map[string]jsonRaw
	if err := jsonUnmarshalObject(data, &object); err != nil {
		s.phoneFail(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "")
		return
	}
	rawType, ok := object["type"]
	if !ok {
		s.phoneFail(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "")
		return
	}
	var frameType string
	if err := jsonUnmarshal(rawType, &frameType); err != nil || frameType != "relay-auth" {
		s.phoneFail(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "")
		return
	}
	delete(object, "type")
	body, _ := jsonMarshal(object)
	auth, err := relaycontract.ParseRelayAuth(body)
	if err != nil {
		s.phoneFail(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "")
		return
	}
	state := s.stateSnapshot(socket.connID)
	if state == nil {
		return
	}
	host := s.registry.Host(state.RelayHostID)
	result := host.AuthorizePhone(state.ConnID, auth.Credential)
	if !result.OK {
		s.phoneFail(socket, result.Code, result.Reason)
		return
	}
	s.mu.Lock()
	if current := s.states[socket.connID]; current != nil {
		current.Phase = SplicePending
		current.ConnTicket = result.ConnTicket
		current.Generation = result.Generation
		current.Deadline = nowMs() + relaycontract.RELAY_PROTOCOL_LIMITS.HostAttachDeadlineMs
	}
	s.rescheduleLocked()
	s.mu.Unlock()
}

func (s *SpliceRelay) onHostDataAuth(socket *wsConn, messageType int, data []byte) {
	ok := false
	state := s.stateSnapshot(socket.connID)
	if state == nil {
		return
	}
	if messageType == 1 && state.Phase == SplicePending {
		var object map[string]jsonRaw
		if err := jsonUnmarshalObject(data, &object); err == nil {
			rawType, exists := object["type"]
			var frameType string
			if exists && jsonUnmarshal(rawType, &frameType) == nil && frameType == "host-data-auth" {
				delete(object, "type")
				body, _ := jsonMarshal(object)
				if auth, err := relaycontract.ParseHostDataAuth(body); err == nil {
					ok = timingSafeEqualStr(auth.ConnTicket, state.ConnTicket) && auth.Generation == state.Generation
				}
			}
		}
	}
	phone := s.socket(state.ConnID, "phone")
	if !ok || phone == nil {
		s.closeSocket(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid host data ticket")
		return
	}
	host := s.registry.Host(state.RelayHostID)
	confirmed := host.ConfirmSplice(state.ConnID, state.Generation)
	if !confirmed.OK {
		if confirmed.Code == int(relaycontract.RelayCloseCodeLimitExceeded) {
			s.phoneFail(phone, int(relaycontract.RelayCloseCodeLimitExceeded), "")
			s.closeSocket(socket, int(relaycontract.RelayCloseCodeLimitExceeded), "basis persistence failed")
			s.forget(state.ConnID)
			s.reschedule()
			return
		}
		s.closeSocket(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid host data ticket")
		return
	}
	s.mu.Lock()
	if current := s.states[state.ConnID]; current != nil {
		current.Phase = SpliceSpliced
		current.ConnTicket = ""
		current.Deadline = NO_DEADLINE
	}
	s.rescheduleLocked()
	s.mu.Unlock()
	phone.sendJSON(relayHelloPayload(confirmed.Hello))
}

func relayHelloPayload(hello relaycontract.RelayHello) map[string]any {
	payload := map[string]any{"type": "relay-hello", "ok": hello.Ok}
	if !hello.Ok {
		payload["code"] = int(hello.Code)
		return payload
	}
	payload["credentialKind"] = hello.CredentialKind
	payload["leaseExpiresAt"] = hello.LeaseExpiresAt
	if hello.CredentialKind == "resume" {
		payload["acceptedCredentialVersion"] = hello.AcceptedCredentialVersion
		payload["acceptedAs"] = hello.AcceptedAs
		payload["resumeExpiresAt"] = hello.ResumeExpiresAt
		if hello.GraceExpiresAt != nil {
			payload["graceExpiresAt"] = *hello.GraceExpiresAt
		}
	}
	return payload
}

func (s *SpliceRelay) forwardLocked(from *wsConn, connID, kind string, messageType int, data []byte) {
	text := messageType == 1
	if frameOver(string(data), data, text, int(relaycontract.RELAY_PROTOCOL_LIMITS.MaxFrameBytes)) {
		for _, socket := range s.connSocketsLocked(connID) {
			s.closeSocket(socket, MESSAGE_TOO_BIG, "frame too large")
		}
		return
	}
	peerKind := "data"
	if kind == "data" {
		peerKind = "phone"
	}
	peer := s.socketLocked(connID, peerKind)
	if peer == nil {
		return
	}
	size := int64(len(data))
	if text {
		size = int64(utf16Length(string(data)))
	}
	if from.guard.silentBytes != 0 {
		from.guard.silentBytes = 0
		from.guard.windowStart = nowMs()
	}
	from.guard.sentBytes += size
	from.guard.sentFrames++
	budget := s.env.SpliceSilentBytesMax
	if budget > 0 {
		window := s.env.SpliceSilentWindowMS
		if window == 0 {
			window = 10_000
		}
		now := nowMs()
		if now-peer.guard.windowStart > window {
			peer.guard.silentBytes = size
			peer.guard.windowStart = now
		} else {
			peer.guard.silentBytes += size
		}
		if peer.guard.silentBytes > budget {
			for _, socket := range s.connSocketsLocked(connID) {
				s.closeSocket(socket, int(relaycontract.RelayCloseCodeLimitExceeded), "splice flood")
			}
			return
		}
	}
	peer.writeMessage(text, data)
}

func (s *SpliceRelay) teardown(socket *wsConn, code int) {
	s.mu.Lock()
	if _, ok := s.sockets[socket]; !ok {
		s.mu.Unlock()
		return
	}
	delete(s.sockets, socket)
	state := s.states[socket.connID]
	if state == nil {
		s.mu.Unlock()
		return
	}
	phoneCounters := s.guardCountersLocked(socket, "phone", socket)
	dataCounters := s.guardCountersLocked(socket, "data", socket)
	place := socket.guard.place
	metric(s.env, metricPhoneClose, 1, socket.kind+":"+strconv.Itoa(code), nil, "", place)
	metric(s.env, metricSpliceBytes, float64(phoneCounters[0]+dataCounters[0]), "", []float64{float64(phoneCounters[0]), float64(phoneCounters[1]), float64(dataCounters[0]), float64(dataCounters[1])}, "", place)
	reason := "peer dropped"
	if code == 1000 {
		reason = ""
	}
	for _, other := range s.connSocketsLocked(socket.connID) {
		if other != socket {
			s.closeSocket(other, int(relaycontract.RelayCloseCodePeerDropped), reason)
		}
	}
	delete(s.states, socket.connID)
	s.rescheduleLocked()
	s.mu.Unlock()
	s.registry.Host(state.RelayHostID).SpliceClosed(state.ConnID)
}

func (s *SpliceRelay) guardCountersLocked(from *wsConn, kind string, self *wsConn) [2]int64 {
	peer := self
	if kind != self.kind {
		peer = s.socketLocked(self.connID, kind)
	}
	if peer == nil {
		return [2]int64{}
	}
	return [2]int64{peer.guard.sentBytes, peer.guard.sentFrames}
}

// CloseSplice closes every socket of one connection.
func (s *SpliceRelay) CloseSplice(connID string, code int, reason string) {
	s.mu.Lock()
	for _, socket := range s.connSocketsLocked(connID) {
		s.closeSocket(socket, code, reason)
	}
	delete(s.states, connID)
	s.rescheduleLocked()
	s.mu.Unlock()
}

// IsAlive reports a live phone socket, dropping leftover state.
func (s *SpliceRelay) IsAlive(connID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.states[connID] == nil {
		return false
	}
	if s.socketLocked(connID, "phone") != nil {
		return true
	}
	delete(s.states, connID)
	s.rescheduleLocked()
	return false
}

func (s *SpliceRelay) stateSnapshot(connID string) *SpliceState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state, ok := s.states[connID]; ok {
		copy := *state
		return &copy
	}
	return nil
}

func (s *SpliceRelay) socket(connID, kind string) *wsConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.socketLocked(connID, kind)
}

func (s *SpliceRelay) socketLocked(connID, kind string) *wsConn {
	for socket := range s.sockets {
		if socket.connID == connID && socket.kind == kind {
			return socket
		}
	}
	return nil
}

func (s *SpliceRelay) connSocketsLocked(connID string) []*wsConn {
	out := []*wsConn{}
	for socket := range s.sockets {
		if socket.connID == connID {
			out = append(out, socket)
		}
	}
	return out
}

func (s *SpliceRelay) phoneFail(socket *wsConn, code int, reason string) {
	socket.sendJSON(map[string]any{"type": "relay-hello", "ok": false, "code": code})
	if reason == "" {
		reason = GENERIC_REJECT_REASON
	}
	s.closeSocket(socket, code, reason)
}

func (s *SpliceRelay) closeSocket(socket *wsConn, code int, reason string) {
	metric(s.env, metricRefuse, 1, socket.kind+":"+strconv.Itoa(code), nil, reason, socket.guard.place)
	socket.close(code, reason)
}

func (s *SpliceRelay) forget(connID string) {
	s.mu.Lock()
	delete(s.states, connID)
	s.rescheduleLocked()
	s.mu.Unlock()
}

func (s *SpliceRelay) sweepOrphansLocked() {
	for connID := range s.states {
		if s.socketLocked(connID, "phone") == nil {
			delete(s.states, connID)
		}
	}
}

func (s *SpliceRelay) reschedule() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rescheduleLocked()
}

func (s *SpliceRelay) rescheduleLocked() {
	next := int64(NO_DEADLINE)
	for _, state := range s.states {
		if state.Deadline < next {
			next = state.Deadline
		}
	}
	if next == NO_DEADLINE {
		s.timerGen++
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
		return
	}
	s.timerGen++
	generation := s.timerGen
	if s.timer != nil {
		s.timer.Stop()
	}
	delay := time.Duration(next-nowMs()) * time.Millisecond
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	s.timer = time.AfterFunc(delay, func() {
		s.mu.Lock()
		if generation != s.timerGen || s.closed {
			s.mu.Unlock()
			return
		}
		closed := s.alarmLocked()
		s.mu.Unlock()
		for _, item := range closed {
			s.registry.Host(item.relayHostID).SpliceClosed(item.connID)
		}
	})
}

type spliceClosedConn struct {
	connID      string
	relayHostID string
}

func (s *SpliceRelay) alarmLocked() []spliceClosedConn {
	now := nowMs()
	closed := []spliceClosedConn{}
	for connID, state := range s.states {
		if now < state.Deadline {
			continue
		}
		phone := s.socketLocked(connID, "phone")
		if state.Phase == SplicePending {
			if phone != nil {
				s.phoneFail(phone, int(relaycontract.RelayCloseCodeHostOffline), string(relaycontract.RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT))
			}
		} else if phone != nil {
			s.closeSocket(phone, int(relaycontract.RelayCloseCodeBadOuterCredential), "first frame timeout")
		}
		if data := s.socketLocked(connID, "data"); data != nil {
			s.closeSocket(data, int(relaycontract.RelayCloseCodeBadOuterCredential), "first frame timeout")
		}
		delete(s.states, connID)
		closed = append(closed, spliceClosedConn{connID: connID, relayHostID: state.RelayHostID})
	}
	s.rescheduleLocked()
	return closed
}

func (s *SpliceRelay) resetLocked() {
	for socket := range s.sockets {
		socket.abort()
	}
	s.sockets = map[*wsConn]struct{}{}
	s.states = map[string]*SpliceState{}
	s.timerGen++
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}
