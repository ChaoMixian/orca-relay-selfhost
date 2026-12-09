package edgeapp

// Port of the director-admin and alarm surfaces in host-relay.ts, plus the
// silent-control helpers of host-relay-control.ts.

import (
	"strconv"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func (h *HostRelay) claimAdminJtiLocked(replay *AdminReplayGuard) *ReplayRefusal {
	if replay == nil {
		return nil
	}
	var seen SeenJtis
	found, _ := h.db.KVGet(ADMIN_JTI_KEY, &seen)
	if !found {
		seen = nil
	}
	admission := admitJti(seen, replay, nowMs())
	if admission.Outcome != "fresh" {
		return &ReplayRefusal{Outcome: admission.Outcome}
	}
	_ = h.db.KVPut(ADMIN_JTI_KEY, admission.Seen)
	return nil
}

// AdminAssign applies a signed director push.
func (h *HostRelay) AdminAssign(body AssignBody, replay *AdminReplayGuard) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.ensureStoreLocked(); err != nil {
		return nil, err
	}
	if refused := h.claimAdminJtiLocked(replay); refused != nil {
		return *refused, nil
	}
	result, err := h.store.ApplyAssignment(body, nowMs())
	if err != nil {
		return nil, err
	}
	if result.Outcome == "applied" && body.CellID != h.configLocked().CellID {
		for socket := range h.sockets {
			h.closeControlLocked(socket, int(relaycontract.RelayCloseCodeWrongCell), "host moved")
		}
		h.closeSplicesLocked(func(*Conn) bool { return true }, int(relaycontract.RelayCloseCodeWrongCell), "host moved")
	}
	h.rescheduleLocked()
	return result, nil
}

// ExportedAssignment is the assignment snapshot in an export answer.
type ExportedAssignment struct {
	UserID          string `json:"userId"`
	RelayHostID     string `json:"relayHostId"`
	CellID          string `json:"cellId"`
	AssignmentEpoch int64  `json:"assignmentEpoch"`
}

// ExportResult is an export answer.
type ExportResult struct {
	Outcome    string              `json:"outcome"`
	Assignment *ExportedAssignment `json:"assignment"`
	Devices    []DeviceRow         `json:"devices"`
}

// AdminExport freezes the host for a move and snapshots its devices.
func (h *HostRelay) AdminExport(replay *AdminReplayGuard) any {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.ensureStoreLocked(); err != nil {
		return ReplayRefusal{Outcome: "jti_full"}
	}
	if refused := h.claimAdminJtiLocked(replay); refused != nil {
		return *refused
	}
	h.closeSilentControlsLocked(nowMs())
	if len(h.sockets) > 0 {
		return map[string]any{"outcome": "busy"}
	}
	devices := h.store.FreezeForExport(nowMs())
	h.closeSplicesLocked(func(*Conn) bool { return true }, int(relaycontract.RelayCloseCodeWrongCell), "host moving")
	h.rescheduleLocked()
	if devices == nil {
		devices = []DeviceRow{}
	}
	result := ExportResult{Outcome: "exported", Devices: devices}
	if assignment := h.store.Assignment(); assignment != nil {
		result.Assignment = &ExportedAssignment{
			UserID: assignment.UserID, RelayHostID: assignment.RelayHostID,
			CellID: assignment.CellID, AssignmentEpoch: assignment.AssignmentEpoch,
		}
	}
	return result
}

// AdminErase wipes every byte of the object.
func (h *HostRelay) AdminErase(userID string, replay *AdminReplayGuard) any {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.ensureStoreLocked(); err != nil {
		return ReplayRefusal{Outcome: "jti_full"}
	}
	if refused := h.claimAdminJtiLocked(replay); refused != nil {
		return *refused
	}
	assignment := h.store.Assignment()
	if assignment != nil && assignment.UserID != userID {
		return map[string]any{"outcome": "mismatch"}
	}
	h.closeSilentControlsLocked(nowMs())
	if len(h.sockets) > 0 || h.store.ActiveBases(nowMs()) > 0 {
		return map[string]any{"outcome": "busy"}
	}
	h.stopTimerLocked()
	_ = h.db.DeleteAll()
	h.store = nil
	h.backend = nil
	h.backendSet = false
	h.backendErr = nil
	return map[string]any{"outcome": "erased"}
}

// AdminDrain sends every live control back to the director.
func (h *HostRelay) AdminDrain(replay *AdminReplayGuard) any {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closeSilentControlsLocked(nowMs())
	controls := make([]*wsConn, 0, len(h.sockets))
	for socket := range h.sockets {
		controls = append(controls, socket)
	}
	var refused *ReplayRefusal
	if len(controls) > 0 || h.pushedLocked() {
		refused = h.claimAdminJtiLocked(replay)
	}
	if refused != nil {
		return *refused
	}
	if len(controls) == 0 {
		return map[string]any{"outcome": "idle"}
	}
	for _, socket := range controls {
		h.sendLocked(socket, map[string]any{"type": "drain", "graceMs": 0, "recovery": "resolve-director"})
		h.closeControlLocked(socket, int(relaycontract.RelayCloseCodeDraining), "host leaving edge")
		h.onSocketGoneLocked(socket, int(relaycontract.RelayCloseCodeDraining), "", nowMs())
	}
	return map[string]any{"outcome": "drained", "controls": len(controls)}
}

// AdminVerify answers the director's phone credential check.
func (h *HostRelay) AdminVerify(body VerifyBody, replay *AdminReplayGuard) (any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	pushed, err := h.pushedLockedErr()
	if err != nil {
		return nil, err
	}
	if !pushed {
		return VerifyResult{Outcome: "not_here"}, nil
	}
	if err := h.ensureStoreLocked(); err != nil {
		return nil, err
	}
	here, err := verifiesHere(h.store, h.configLocked().CellID, body.RelayHostID)
	if err != nil {
		return nil, err
	}
	if !here {
		return VerifyResult{Outcome: "not_here"}, nil
	}
	if refused := h.claimAdminJtiLocked(replay); refused != nil {
		return *refused, nil
	}
	return verifyCredential(h.store, h.configLocked().CellID, body)
}

// HealthCheck reads the object's SQLite once.
func (h *HostRelay) HealthCheck() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.ensureDBLocked(); err != nil {
		return err
	}
	_, err := h.db.DB.Query(contextBackground(), "SELECT 1", nil)
	return err
}

// Info is the spike-only object diagnostic.
func (h *HostRelay) Info() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	generation := any(nil)
	if session, _ := h.sessionLocked(); session != nil {
		generation = session.Generation
	}
	conns, _ := h.connsLocked()
	version := h.env.EdgeVersion
	if version == "" {
		version = "dev"
	}
	return map[string]any{"version": version, "generation": generation, "controls": len(h.sockets), "conns": len(conns)}
}

// Reset aborts the object: every socket is dropped without close events, as a
// runtime restart, while storage remains.
func (h *HostRelay) Reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for socket := range h.sockets {
		socket.abort()
	}
	h.sockets = map[*wsConn]*ControlAttachment{}
	h.autoResponse = map[*wsConn]int64{}
	h.recentPicks = nil
	h.stopTimerLocked()
}

func (h *HostRelay) closeSilentControlsLocked(now int64) {
	for socket, a := range h.sockets {
		if a == nil || a.K != "control" || a.Phase != "active" || a.LastPongAt == nil {
			continue
		}
		seen := h.lastSeenLocked(socket, a)
		if now-seen <= h.configLocked().SilenceTimeout {
			continue
		}
		h.deadControlMetricLocked(a, now, seen, "on_demand")
		h.closeControlLocked(socket, int(relaycontract.RelayCloseCodePeerDropped), "control silence timeout")
		goneAt := now
		if candidate := seen + h.configLocked().SilenceTimeout + h.configLocked().PingIntervalMs; candidate < goneAt {
			goneAt = candidate
		}
		h.onSocketGoneLocked(socket, int(relaycontract.RelayCloseCodePeerDropped), "", goneAt)
	}
}

func (h *HostRelay) deadControlMetricLocked(a *ControlAttachment, now, seen int64, found string) {
	age := int64(-1)
	if a.ActiveAt != nil {
		age = (now - *a.ActiveAt) / 1000
	}
	reason := "legacy"
	if h.keepalive(a) {
		reason = "keepalive"
	}
	metric(h.env, metricSilenceClose, float64((now-seen)/1000), found, []float64{float64(age)}, reason, a.Place)
}

func (h *HostRelay) alarmLocked() {
	now := nowMs()
	for socket, a := range h.sockets {
		if a == nil {
			continue
		}
		if a.K == "control" && a.Phase == "active" {
			seen := now
			if a.LastPongAt != nil {
				seen = h.lastSeenLocked(socket, a)
			}
			if h.keepalive(a) && now-seen > h.configLocked().SilenceTimeout && (a.ProbeAt == nil || *a.ProbeAt < seen) {
				h.sendLocked(socket, map[string]any{"type": "ping", "t": now})
				a.ProbeAt = &now
				continue
			}
			if now-seen > h.configLocked().SilenceTimeout && (!h.keepalive(a) || now-derefInt64(a.ProbeAt) >= KEEPALIVE_PROBE_MS-50) {
				h.deadControlMetricLocked(a, now, seen, "alarm")
				h.closeControlLocked(socket, int(relaycontract.RelayCloseCodePeerDropped), "control silence timeout")
				h.onSocketGoneLocked(socket, int(relaycontract.RelayCloseCodePeerDropped), "", nowMs())
				continue
			}
			if now > a.Claims.Exp+relaycontract.CONTROL_CONTINUITY_LIMITS.ExpiredAuthExistingSpliceGraceMs {
				if now-seen > h.configLocked().SilenceTimeout {
					h.deadControlMetricLocked(a, now, seen, "expired")
					h.closeControlLocked(socket, int(relaycontract.RelayCloseCodePeerDropped), "control silence timeout")
					goneAt := now
					if candidate := seen + h.configLocked().SilenceTimeout + h.configLocked().PingIntervalMs; candidate < goneAt {
						goneAt = candidate
					}
					h.onSocketGoneLocked(socket, int(relaycontract.RelayCloseCodePeerDropped), "", goneAt)
					continue
				}
				sinceRefresh := int64(-1)
				if a.LastRefreshAt != nil {
					sinceRefresh = (now - *a.LastRefreshAt) / 1000
				}
				seenAgo := (now - seen) / 1000
				activeAge := int64(-1)
				if a.ActiveAt != nil {
					activeAge = (now - *a.ActiveAt) / 1000
				}
				reason := "legacy"
				if h.keepalive(a) {
					reason = "keepalive"
				}
				label := "never"
				if a.LastRefreshAt != nil {
					label = "refreshed"
				}
				metric(h.env, metricAuthExpiredClose, float64(sinceRefresh), label, []float64{float64(seenAgo), float64(activeAge)}, reason, a.Place)
				h.closeControlLocked(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "relay authorization expired")
				h.onSocketGoneLocked(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), "", nowMs())
				continue
			}
			if a.LeaseExpiresAt != nil && now > *a.LeaseExpiresAt {
				h.sendLocked(socket, map[string]any{"type": "drain", "graceMs": 0, "recovery": "resolve-director"})
				h.closeControlLocked(socket, int(relaycontract.RelayCloseCodeDraining), "control lease expired")
				h.onSocketGoneLocked(socket, int(relaycontract.RelayCloseCodeDraining), "", nowMs())
				continue
			}
			if !h.keepalive(a) && now-derefInt64(a.LastPingAt) >= h.configLocked().PingIntervalMs-50 {
				if a.LastPingAt != nil {
					lag := now - (*a.LastPingAt + h.configLocked().PingIntervalMs)
					if lag < 0 {
						lag = 0
					}
					metric(h.env, metricAlarmLag, float64(lag), "", nil, "", a.Place)
				}
				h.sendLocked(socket, map[string]any{"type": "ping", "t": now})
				a.LastPingAt = &now
			}
			continue
		}
		if now >= a.Deadline {
			if a.Phase == "checking" {
				h.closeControlLocked(socket, int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
			} else {
				reason := "first frame timeout"
				if a.Phase == "proof" {
					reason = "invalid host proof"
				}
				h.closeControlLocked(socket, int(relaycontract.RelayCloseCodeBadOuterCredential), reason)
			}
			h.onSocketGoneLocked(socket, 1006, "", nowMs())
		}
	}
	session, _ := h.sessionLocked()
	if session != nil && session.OrphanedAt != nil {
		if active, _ := h.activeControlLocked(); active == nil && now-*session.OrphanedAt >= h.configLocked().OrphanGraceMs {
			h.closeSplicesLocked(func(*Conn) bool { return true }, int(relaycontract.RelayCloseCodePeerDropped), "host control lost")
			session.OrphanedAt = nil
			h.saveSessionLocked(session)
		}
	}
	if h.configLocked().Backend == backendObject {
		var sweepAt int64
		if found, _ := h.db.KVGet(SWEEP_AT_KEY, &sweepAt); found && sweepAt <= now {
			if h.sweepLocked(now) == "wiped" {
				return
			}
		}
	}
	h.flushUserIndexLocked(now)
	h.rescheduleLocked()
}

func derefInt64(value *int64) int64 {
	if value == nil {
		return 0
	}
	return *value
}

func (h *HostRelay) sweepLocked(now int64) string {
	if err := h.ensureStoreLocked(); err != nil {
		return "swept"
	}
	assignment := h.store.Assignment()
	left := assignment == nil
	if assignment != nil && assignment.CellID != h.configLocked().CellID {
		updatedAt, ok := h.store.AssignmentUpdatedAt()
		if !ok {
			updatedAt = now
		}
		if now-updatedAt >= h.configLocked().LeftRetention {
			left = true
		}
	}
	if left && len(h.sockets) == 0 {
		h.stopTimerLocked()
		_ = h.db.DeleteAll()
		h.store = nil
		h.backend = nil
		h.backendSet = false
		metric(h.env, metricSweep, 1, "wiped", nil, "", "")
		return "wiped"
	}
	store := NewRelayCredentialStore(h.store.database, func() int64 { return now })
	_ = store.Cleanup(contextBackground())
	_ = h.db.KVPut(SWEEP_AT_KEY, now+h.configLocked().SweepInterval)
	metric(h.env, metricSweep, 1, "swept", nil, "", "")
	return "swept"
}

func strconvFloat(value int64) string { return strconv.FormatInt(value, 10) }
