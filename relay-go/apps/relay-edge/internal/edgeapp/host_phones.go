package edgeapp

// Port of cloud/apps/relay-edge/src/host-relay-phones.ts and
// splice-slot.ts.

import (
	"crypto/rand"
	"sort"
	"strconv"
	"strings"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// SPLICE_SLOTS is the per-host pool size.
var SPLICE_SLOTS = relaycontract.RELAY_PROTOCOL_LIMITS.MaxConnectionsPerHost

// makeConnID returns `<relayHostId>.<slot>.<uuid>`.
func makeConnID(relayHostID string, slot int) string {
	return relayHostID + "." + strconv.Itoa(slot) + "." + randomUUID()
}

// ParsedConnID is one connId's parts.
type ParsedConnID struct {
	RelayHostID string
	Slot        int
	Object      string
}

// parseConnID parses a connId, or returns false.
func parseConnID(connID string) (ParsedConnID, bool) {
	if len(connID) > 128 {
		return ParsedConnID{}, false
	}
	parts := strings.SplitN(connID, ".", 4)
	if len(parts) < 3 {
		return ParsedConnID{}, false
	}
	relayHostID, slotText := parts[0], parts[1]
	rest := strings.Join(parts[2:], ".")
	if !hostIDPattern.MatchString(relayHostID) || slotText == "" || rest == "" {
		return ParsedConnID{}, false
	}
	for _, r := range slotText {
		if r < '0' || r > '9' {
			return ParsedConnID{}, false
		}
	}
	slot, err := strconv.Atoi(slotText)
	if err != nil || slot >= int(SPLICE_SLOTS) {
		return ParsedConnID{}, false
	}
	return ParsedConnID{RelayHostID: relayHostID, Slot: slot, Object: relayHostID + "." + strconv.Itoa(slot)}, true
}

// AllocateConnID picks the least-busy slot of this host's splice pool.
func (h *HostRelay) AllocateConnID(relayHostID string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	config := h.configLocked()
	if config.Backend == backendObject && !h.pushedLocked() {
		return "", false
	}
	now := nowMs()
	filtered := h.recentPicks[:0]
	for _, pick := range h.recentPicks {
		if now-pick.At < 15_000 {
			filtered = append(filtered, pick)
		}
	}
	h.recentPicks = filtered
	load := make([]int, int(SPLICE_SLOTS))
	conns, _ := h.connsLocked()
	for connID := range conns {
		if parsed, ok := parseConnID(connID); ok && parsed.Slot < len(load) {
			load[parsed.Slot]++
		}
	}
	for _, pick := range h.recentPicks {
		if pick.Slot >= 0 && pick.Slot < len(load) {
			load[pick.Slot]++
		}
	}
	minimum := load[0]
	for _, count := range load {
		if count < minimum {
			minimum = count
		}
	}
	candidates := []int{}
	for slot, count := range load {
		if count == minimum {
			candidates = append(candidates, slot)
		}
	}
	slot := candidates[int(randomFloat64()*float64(len(candidates)))]
	h.recentPicks = append(h.recentPicks, slotPick{Slot: slot, At: now})
	return makeConnID(relayHostID, slot), true
}

func (h *HostRelay) pushSilentProbeLocked(now int64) {
	for socket, a := range h.sockets {
		if a == nil || a.K != "control" || a.Phase != "active" || a.LastPongAt == nil {
			continue
		}
		seen := h.lastSeenLocked(socket, a)
		if now-seen <= h.configLocked().SilenceTimeout {
			continue
		}
		if !h.keepalive(a) || (a.ProbeAt != nil && *a.ProbeAt >= seen) {
			continue
		}
		h.sendLocked(socket, map[string]any{"type": "ping", "t": now})
		a.ProbeAt = &now
	}
	h.rescheduleLocked()
}

// AuthorizePhone is a splice object's phone credential check.
func (h *HostRelay) AuthorizePhone(connID, credentialToken string) AuthorizeResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	parsed, ok := parseConnID(connID)
	if !ok {
		return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeBadOuterCredential)}
	}
	backend, err := h.ensureBackendLocked()
	if err != nil {
		return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeDraining)}
	}
	hostID := parsed.RelayHostID
	var reservation *CredentialReservation
	found, err := backend.LookupResume(hostID, credentialToken)
	if err != nil {
		return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeDraining)}
	}
	switch found.Outcome {
	case ResumeLookupRefused:
		return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeBadOuterCredential)}
	case ResumeLookupResume:
		reservation = found.Reservation
	default:
		reservation, err = backend.ReserveCredential(hostID, credentialToken)
		if err != nil {
			return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeDraining)}
		}
	}
	if reservation == nil {
		return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeBadOuterCredential)}
	}
	h.pushSilentProbeLocked(nowMs())
	controlWS, control := h.activeControlLocked()
	seated := control != nil && control.Generation != 0 && h.authActive(control, nowMs()) &&
		(reservation.UserID == "" || reservation.UserID == control.Claims.UserID)
	if !seated || controlWS == nil {
		_ = backend.FailReservation(*reservation)
		return h.missedSeatLocked(*reservation, backend)
	}
	conns, _ := h.connsLocked()
	if int64(len(conns)) >= relaycontract.RELAY_PROTOCOL_LIMITS.MaxConnectionsPerHost {
		h.pruneDeadConnsLocked(conns)
		if int64(len(conns)) >= relaycontract.RELAY_PROTOCOL_LIMITS.MaxConnectionsPerHost {
			_ = backend.FailReservation(*reservation)
			return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeLimitExceeded)}
		}
	}
	picked, _ := parseConnID(connID)
	for index, pick := range h.recentPicks {
		if pick.Slot == picked.Slot {
			h.recentPicks = append(h.recentPicks[:index], h.recentPicks[index+1:]...)
			break
		}
	}
	ticketBytes := make([]byte, 32)
	_, _ = rand.Read(ticketBytes)
	connTicket := b64url(ticketBytes)
	generation := control.Generation
	conns[connID] = &Conn{Phase: "pending", Generation: generation, ConnTicket: connTicket, Reservation: *reservation}
	h.saveConnsLocked(conns)
	h.sendLocked(controlWS, map[string]any{
		"type":             "conn-open",
		"connId":           connID,
		"connTicket":       connTicket,
		"kind":             reservation.CredentialKind,
		"relayDeviceId":    reservation.RelayDeviceID,
		"attachDeadlineMs": relaycontract.RELAY_PROTOCOL_LIMITS.HostAttachDeadlineMs,
	})
	if h.keepalive(control) {
		h.rescheduleLocked()
	}
	return AuthorizeResult{OK: true, ConnTicket: connTicket, Generation: generation}
}

func (h *HostRelay) missedSeatLocked(reservation CredentialReservation, backend EdgeBackend) AuthorizeResult {
	elsewhere, err := backend.AssignedElsewhere(reservation.UserID, reservation.RelayHostID)
	if err != nil {
		elsewhere = true
	}
	if elsewhere {
		return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeWrongCell)}
	}
	session, _ := h.sessionLocked()
	reason := GENERIC_REJECT_REASON
	if session != nil && session.CloseReason != nil && session.CloseReason.ExpiresAt > nowMs() {
		reason = session.CloseReason.Reason
	}
	return AuthorizeResult{Code: int(relaycontract.RelayCloseCodeHostOffline), Reason: reason}
}

// ConfirmSplice persists the connection basis and returns the phone hello.
func (h *HostRelay) ConfirmSplice(connID string, generation int64) ConfirmResult {
	h.mu.Lock()
	defer h.mu.Unlock()
	conns, _ := h.connsLocked()
	conn := conns[connID]
	if conn == nil || conn.Phase != "pending" || conn.Generation != generation {
		return ConfirmResult{Code: int(relaycontract.RelayCloseCodeBadOuterCredential)}
	}
	_, active := h.activeControlLocked()
	if active == nil || active.Generation != generation {
		return ConfirmResult{Code: int(relaycontract.RelayCloseCodeBadOuterCredential)}
	}
	backend, err := h.ensureBackendLocked()
	if err != nil {
		return ConfirmResult{Code: int(relaycontract.RelayCloseCodeLimitExceeded)}
	}
	r := conn.Reservation
	deadline := r.LeaseExpiresAt
	if r.CredentialKind == CredentialKindResume {
		deadline = nowMs() + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeConfirmationDeadlineMs
	}
	if err := backend.RecordConnectionBasis(r, connID, generation, deadline); err != nil {
		delete(conns, connID)
		h.saveConnsLocked(conns)
		_ = backend.FailReservation(r)
		return ConfirmResult{Code: int(relaycontract.RelayCloseCodeLimitExceeded)}
	}
	conn.Phase = "active"
	conn.ConnTicket = ""
	h.saveConnsLocked(conns)
	hello := relaycontract.RelayHello{Ok: true, CredentialKind: r.CredentialKind, LeaseExpiresAt: r.LeaseExpiresAt}
	if r.CredentialKind == CredentialKindResume {
		hello.AcceptedCredentialVersion = *r.AcceptedCredentialVersion
		hello.AcceptedAs = *r.AcceptedAs
		hello.ResumeExpiresAt = *r.ResumeExpiresAt
		hello.GraceExpiresAt = r.GraceExpiresAt
	}
	return ConfirmResult{OK: true, Hello: hello}
}

// SpliceClosed drops a closed connection's bookkeeping.
func (h *HostRelay) SpliceClosed(connID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	conns, _ := h.connsLocked()
	conn := conns[connID]
	if conn == nil {
		return
	}
	delete(conns, connID)
	h.saveConnsLocked(conns)
	h.releaseConnLocked(connID, conn)
}

func (h *HostRelay) pruneDeadConnsLocked(conns map[string]*Conn) {
	type deadConn struct {
		id   string
		conn *Conn
	}
	ids := make([]string, 0, len(conns))
	for id := range conns {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	dead := []deadConn{}
	for _, id := range ids {
		if !h.spliceFor(id).IsAlive(id) {
			dead = append(dead, deadConn{id: id, conn: conns[id]})
			delete(conns, id)
		}
	}
	h.saveConnsLocked(conns)
	for _, item := range dead {
		h.releaseConnLocked(item.id, item.conn)
	}
}
