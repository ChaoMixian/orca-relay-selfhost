package connections

// Host control activation, heartbeat, commands, seat feed and teardown for
// host-session-registry.ts.

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type refusedControl struct {
	relayHostID string
	generation  int64
	appVersion  string
}

func (r *HostSessionRegistry) activate(
	socket Socket,
	identity authn.RelayTokenClaims,
	existing *HostSession,
	generation int64,
	rebind bool,
	assignmentEpoch int64,
	appVersion string,
	connectionInclusionWatermark *int64,
	reserved *reservedAdmission,
) error {
	refused := refusedControl{relayHostID: identity.RelayHostID, generation: generation, appVersion: appVersion}
	release := r.beginIdleWork(identity.RelayHostID)
	if release == nil {
		r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "idle cutover in progress", nil, "host closed while queued")
		return nil
	}
	defer release()
	key := r.key(identity.Sub, identity.RelayHostID)
	entry := r.enqueueActivation(key)
	defer r.finishActivation(key, entry)
	var queueWaitExpired atomic.Bool
	queueWaitTimer := time.AfterFunc(ActivationQueueWaitMs*time.Millisecond, func() {
		queueWaitExpired.Store(true)
		r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "control activation queue stalled", nil, "host closed while queued")
	})
	entry.sem <- struct{}{}
	queueWaitTimer.Stop()
	if queueWaitExpired.Load() {
		return nil
	}
	if socket.ReadyState() != StateOpen {
		r.postProofCloses.Record(observability.PostProofClose{
			RelayHostID: refused.relayHostID,
			Generation:  refused.generation,
			AppVersion:  refused.appVersion,
			Code:        nil,
			Reason:      "host closed while queued",
		})
		return nil
	}
	r.mu.Lock()
	current := r.sessions[key]
	r.mu.Unlock()
	if current != existing {
		r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED), "control activation superseded", nil, "host closed while queued")
		return nil
	}
	return r.activateCurrent(socket, identity, existing, generation, rebind, assignmentEpoch, appVersion, connectionInclusionWatermark, reserved)
}

func (r *HostSessionRegistry) enqueueActivation(key string) *activationQueueEntry {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r.activationQueues[key]
	if entry == nil {
		entry = &activationQueueEntry{sem: make(chan struct{}, 1)}
		r.activationQueues[key] = entry
	}
	entry.refs++
	return entry
}

func (r *HostSessionRegistry) finishActivation(key string, entry *activationQueueEntry) {
	<-entry.sem
	r.mu.Lock()
	defer r.mu.Unlock()
	entry.refs--
	if entry.refs == 0 && r.activationQueues[key] == entry {
		delete(r.activationQueues, key)
	}
}

func (r *HostSessionRegistry) activateCurrent(
	socket Socket,
	identity authn.RelayTokenClaims,
	existing *HostSession,
	generation int64,
	rebind bool,
	assignmentEpoch int64,
	appVersion string,
	connectionInclusionWatermark *int64,
	reserved *reservedAdmission,
) error {
	refused := refusedControl{relayHostID: identity.RelayHostID, generation: generation, appVersion: appVersion}
	identityKey := assignment.AssignmentIdentity{UserID: identity.Sub, RelayHostID: identity.RelayHostID}
	var controlActivityID *string
	// Admitted from memory, but the cell left reserve mode before the proof
	// landed: lease now.
	if r.cfg.Role == "cell" && !(reserved != nil && r.reserveMode()) {
		if r.assignments == nil {
			r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "assignment changed during host proof", ptrPostProofCause(observability.PostProofCloseCauseError), "host closed during activation")
			return nil
		}
		activityID, err := r.assignments.ActivateControl(context.Background(), identityKey, assignment.ControlActivationInput{
			CellID:                       r.cfg.CellID,
			AssignmentEpoch:              assignmentEpoch,
			Generation:                   generation,
			ConnectionInclusionWatermark: connectionInclusionWatermark,
			IdleRegionalRehome:           r.socketHasCapability(socket, relaycontract.RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME),
			CellIncarnation:              optionalStringPtr(r.cellIncarnation),
		})
		if err == nil {
			_, markErr := r.assignments.MarkMigrationTargetRegistered(context.Background(), identityKey,
				r.cfg.CellID, assignmentEpoch)
			if markErr != nil {
				r.releaseActivityBestEffort(identityKey, activityID)
				err = markErr
			} else {
				controlActivityID = &activityID
			}
		}
		if err != nil {
			cause := observability.ClassifyPostProofCloseCause(err, database.IsRelayDatabaseTransientError)
			r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "assignment changed during host proof", &cause, "host closed during activation")
			return nil
		}
	}
	r.mu.Lock()
	draining := r.draining
	r.mu.Unlock()
	if draining || socket.ReadyState() != StateOpen {
		if controlActivityID != nil {
			r.releaseActivityBestEffort(identityKey, *controlActivityID)
		}
		if socket.ReadyState() == StateOpen {
			r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "relay draining", nil, "host closed during activation")
		} else {
			r.postProofCloses.Record(observability.PostProofClose{
				RelayHostID: refused.relayHostID, Generation: refused.generation,
				AppVersion: refused.appVersion, Code: nil, Reason: "host closed during activation",
			})
		}
		return nil
	}
	key := r.key(identity.Sub, identity.RelayHostID)
	r.mu.Lock()
	current := r.sessions[key]
	floor := r.generationFloors[key]
	r.mu.Unlock()
	if current != existing || (!rebind && generation <= floor) {
		if controlActivityID != nil {
			r.releaseActivityBestEffort(identityKey, *controlActivityID)
		}
		r.refuseProvenControl(socket, refused, int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED), "control activation superseded", nil, "host closed during activation")
		return nil
	}
	if existing != nil {
		r.recordReconnect()
	}
	if rebind && existing != nil {
		r.mu.Lock()
		previousSocket := existing.Socket
		if existing.OrphanTimer != nil {
			existing.OrphanTimer.Stop()
		}
		existing.OrphanTimer = nil
		existing.AuthorityRevision++
		existing.AssignmentEpoch = assignmentEpoch
		if controlActivityID != nil {
			existing.ControlActivityID = controlActivityID
		}
		existing.Socket = socket
		if identity.Exp > existing.Identity.Exp {
			existing.Identity = identity
		}
		if existing.RegionalDrainAttemptID != nil {
			existing.State = HostStateDrainOnly
		} else {
			existing.State = HostStateActive
		}
		existing.AppVersion = appVersion
		existing.LeaseExpiresAt = r.ControlLeaseExpiresAt()
		existing.LastPongAt = r.now()
		existing.PendingPingAt = nil
		existing.ActivityRenewalDueAt = r.now() + relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs
		regionalDrain := existing.RegionalDrainAttemptID != nil
		delete(r.demotedSeats, key)
		r.mu.Unlock()
		r.wireActiveControl(existing)
		r.sendHelloAck(existing)
		var reservedBy *string
		if reserved != nil {
			reservedBy = reserved.reservedBy
		}
		r.appendSeatChange(existing, "join", nil, reservedBy)
		if regionalDrain {
			r.reassertRegionalDrain(existing)
		}
		if previousSocket != nil {
			previousSocket.Close(int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED), "control rebound")
		}
		return nil
	}
	if existing != nil {
		r.mu.Lock()
		existing.State = HostStateClosed
		r.stopHeartbeatLocked(existing)
		if existing.OrphanTimer != nil {
			existing.OrphanTimer.Stop()
		}
		if existing.RegionalDrainTimer != nil {
			existing.RegionalDrainTimer.Stop()
		}
		existing.OrphanTimer = nil
		existing.RegionalDrainTimer = nil
		if existing.ClosingCounts == nil {
			existing.ClosingCounts = &closingCounts{
				splices: int64(len(existing.ActiveSplices)),
				pending: int64(len(existing.PendingConns)),
			}
		}
		splices := make([]SpliceCloseFunc, 0, len(existing.ActiveSplices))
		for _, closeFn := range existing.ActiveSplices {
			splices = append(splices, closeFn)
		}
		pendings := make([]*PendingConnection, 0, len(existing.PendingConns))
		for _, pending := range existing.PendingConns {
			r.forgetPendingConnOwnerLocked(existing, pending.ConnID)
			pendings = append(pendings, pending)
		}
		existingSocket := existing.Socket
		r.mu.Unlock()
		for _, closeFn := range splices {
			closeFn(0, "")
		}
		for _, pending := range pendings {
			pending.AttachTimer.Stop()
			if pending.CapacityReservation != nil {
				pending.CapacityReservation.Release()
			}
			r.failReservationBestEffort(pending.Reservation)
			if pending.CredentialActivityID != nil {
				r.releaseActivityBestEffort(assignment.AssignmentIdentity{
					UserID: pending.Reservation.UserID, RelayHostID: pending.Reservation.RelayHostID,
				}, *pending.CredentialActivityID)
			}
			r.rejectClient(pending.Client, int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED), nil)
		}
		if existingSocket != nil {
			existingSocket.Close(int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED), "replaced by a newer generation")
		}
		go r.releaseControlActivity(existing)
	}
	now := r.now()
	session := &HostSession{
		Identity:             identity,
		RelayHostID:          identity.RelayHostID,
		Generation:           generation,
		AssignmentEpoch:      assignmentEpoch,
		ControlActivityID:    controlActivityID,
		ControlResumeSecret:  randomBase64URL(32),
		AppVersion:           appVersion,
		State:                HostStateActive,
		Socket:               socket,
		ControlWiredAt:       now,
		LeaseExpiresAt:       r.ControlLeaseExpiresAt(),
		LastPongAt:           now,
		ActivityRenewalDueAt: now + relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs,
		ActiveConnIDs:        make(map[string]struct{}),
		ActiveSplices:        make(map[string]SpliceCloseFunc),
		PendingConns:         make(map[string]*PendingConnection),
	}
	r.mu.Lock()
	r.hostCloseReasons.Forget(key)
	r.sessions[key] = session
	r.recordGenerationFloorLocked(key, generation)
	delete(r.demotedSeats, key)
	r.mu.Unlock()
	r.wireActiveControl(session)
	r.sendHelloAck(session)
	var reservedBy *string
	if reserved != nil {
		reservedBy = reserved.reservedBy
	}
	r.appendSeatChange(session, "join", nil, reservedBy)
	return nil
}

func ptrPostProofCause(value observability.PostProofCloseCause) *observability.PostProofCloseCause {
	return &value
}

func optionalStringPtr(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func (r *HostSessionRegistry) socketHasCapability(socket Socket, capability string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return socket != nil && hasCapability(r.hostCapabilities[socket], capability)
}

func (r *HostSessionRegistry) refuseProvenControl(
	socket Socket,
	refused refusedControl,
	code int,
	reason string,
	cause *observability.PostProofCloseCause,
	hungUpReason string,
) {
	open := socket.ReadyState() == StateOpen
	socket.Close(code, reason)
	if open {
		r.postProofCloses.Record(observability.PostProofClose{
			RelayHostID: refused.relayHostID,
			Generation:  refused.generation,
			AppVersion:  refused.appVersion,
			Code:        &code,
			Reason:      reason,
			Cause:       postProofCauseValue(cause),
		})
		return
	}
	r.postProofCloses.Record(observability.PostProofClose{
		RelayHostID: refused.relayHostID,
		Generation:  refused.generation,
		AppVersion:  refused.appVersion,
		Code:        nil,
		Reason:      hungUpReason,
	})
}

// SeatFeed returns the seat log page, sweeping drift first.
func (r *HostSessionRegistry) SeatFeed(sinceSeq *int64) seats.CellSeatFeedPage {
	r.sweepSeatDrift()
	page := r.seatLog.Read(sinceSeq)
	return seats.CellSeatFeedPage{CellSeatPage: page, Seats: int64(r.seatLog.SeatCount())}
}

func (r *HostSessionRegistry) sweepSeatDrift() {
	if !r.seatDrift.Due(r.now()) {
		return
	}
	found := make(map[string]func())
	for _, seat := range r.seatLog.SeatList() {
		session := r.Get(RelayIdentityKey{UserID: seat.UserID, RelayHostID: seat.RelayHostID})
		reason := seats.UnbackedSeatReasonFor(seat, seatSession(session))
		if reason == "" {
			continue
		}
		seatCopy := seat
		reasonCopy := reason
		id := "seat:" + seat.UserID + "\x00" + seat.RelayHostID + "\x00" + itoa64(seat.Epoch) + "\x00" +
			itoa64(seat.Generation) + "\x00" + itoa64(seat.JoinedAt)
		found[id] = func() { r.repairSeatDrift(seatCopy, session, reasonCopy, "sweep") }
	}
	for _, session := range r.liveSessionsSnapshot() {
		if !liveSeatSession(session) {
			continue
		}
		if r.seatLog.SeatOf(session.Identity.Sub, session.RelayHostID) != nil {
			continue
		}
		sessionCopy := session
		id := "session:" + session.Identity.Sub + "\x00" + session.RelayHostID + "\x00" + itoa64(session.Generation)
		found[id] = func() {
			r.appendSeatChange(sessionCopy, "join", nil, nil)
			r.logSeatDrift(sessionCopy.RelayHostID, map[string]any{
				"kind": "unlisted-session", "via": "sweep",
				"sessionEpoch": sessionCopy.AssignmentEpoch,
			})
		}
	}
	ids := make([]string, 0, len(found))
	for id := range found {
		ids = append(ids, id)
	}
	for id := range r.seatDrift.Confirm(ids) {
		if run := found[id]; run != nil {
			run()
		}
	}
}

func (r *HostSessionRegistry) liveSessionsSnapshot() []*HostSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	sessions := make([]*HostSession, 0, len(r.sessions))
	for _, session := range r.sessions {
		sessions = append(sessions, session)
	}
	return sessions
}

func liveSeatSession(session *HostSession) bool {
	return session != nil && session.Socket != nil &&
		(session.State == HostStateActive || session.State == HostStateDrainOnly)
}

func (r *HostSessionRegistry) repairSeatDrift(
	seat seats.CellSeat,
	session *HostSession,
	reason seats.UnbackedSeatReason,
	via string,
) {
	closeCode := int64(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL)
	r.seatLog.Append(seats.CellSeatChange{
		Kind:        "leave",
		UserID:      seat.UserID,
		RelayHostID: seat.RelayHostID,
		Epoch:       seat.Epoch,
		Generation:  seat.Generation,
		CloseCode:   &closeCode,
		At:          r.now(),
	})
	relisted := session != nil && liveSeatSession(session)
	if relisted {
		r.appendSeatChange(session, "join", nil, nil)
	}
	detail := map[string]any{
		"kind":           "unbacked-seat",
		"via":            via,
		"reason":         string(reason),
		"seatEpoch":      seat.Epoch,
		"seatGeneration": seat.Generation,
		"seatAgeMs":      r.now() - seat.JoinedAt,
		"relisted":       relisted,
	}
	if session != nil {
		r.mu.Lock()
		detail["sessionEpoch"] = session.AssignmentEpoch
		detail["sessionGeneration"] = session.Generation
		detail["sessionState"] = string(session.State)
		r.mu.Unlock()
	}
	r.logSeatDrift(seat.RelayHostID, detail)
}

func (r *HostSessionRegistry) recordGenerationFloorLocked(key string, generation int64) {
	if _, ok := r.generationFloors[key]; ok {
		delete(r.generationFloors, key)
		for index, existing := range r.generationFloorOrder {
			if existing == key {
				r.generationFloorOrder = append(r.generationFloorOrder[:index], r.generationFloorOrder[index+1:]...)
				break
			}
		}
	}
	r.generationFloors[key] = generation
	r.generationFloorOrder = append(r.generationFloorOrder, key)
	if len(r.generationFloorOrder) > GenerationFloorMaxHosts {
		oldest := r.generationFloorOrder[0]
		r.generationFloorOrder = r.generationFloorOrder[1:]
		delete(r.generationFloors, oldest)
	}
}

func (r *HostSessionRegistry) logSeatDrift(relayHostID string, detail map[string]any) {
	fields := map[string]any{
		"event":             "orca_relay_cell_seat_log_drift",
		"relayHostIdDigest": observability.RelayHostLogDigest(relayHostID),
	}
	for key, value := range detail {
		fields[key] = value
	}
	warnJSON(r.mergeFields(fields))
}

func (r *HostSessionRegistry) appendSeatChange(
	session *HostSession,
	kind string,
	closeCode *int64,
	reservedBy *string,
) {
	r.mu.Lock()
	change := seats.CellSeatChange{
		Kind:        kind,
		UserID:      session.Identity.Sub,
		RelayHostID: session.RelayHostID,
		Epoch:       session.AssignmentEpoch,
		Generation:  session.Generation,
		CloseCode:   closeCode,
		ReservedBy:  reservedBy,
		At:          r.now(),
	}
	if kind == "join" && (session.State == HostStateActive || session.State == HostStateDrainOnly) {
		state := string(session.State)
		change.State = &state
	}
	r.mu.Unlock()
	r.seatLog.Append(change)
}

func (r *HostSessionRegistry) markSeatDrainOnly(session *HostSession) {
	r.mu.Lock()
	changed := session.State != HostStateDrainOnly
	session.State = HostStateDrainOnly
	hasSocket := session.Socket != nil
	r.mu.Unlock()
	if changed && hasSocket {
		r.appendSeatChange(session, "drain-only", nil, nil)
	}
}

func (r *HostSessionRegistry) markSeatActive(session *HostSession) {
	r.mu.Lock()
	changed := session.State != HostStateActive
	session.State = HostStateActive
	hasSocket := session.Socket != nil
	r.mu.Unlock()
	if changed && hasSocket {
		r.appendSeatChange(session, "active", nil, nil)
	}
}

func (r *HostSessionRegistry) stopHeartbeatLocked(session *HostSession) {
	if session.heartbeatStop != nil {
		close(session.heartbeatStop)
		session.heartbeatStop = nil
	}
}

func (r *HostSessionRegistry) wireActiveControl(session *HostSession) {
	r.mu.Lock()
	socket := session.Socket
	r.mu.Unlock()
	if socket == nil {
		return
	}
	wiredAt := r.now()
	r.mu.Lock()
	session.ControlWiredAt = wiredAt
	appVersion := session.AppVersion
	r.mu.Unlock()
	var socketError atomic.Value
	socket.OnError(func(err error) {
		socketError.CompareAndSwap(nil, errorMessage(err))
	})
	socket.OnClose(func(code int, reason string) {
		if r.observer != nil {
			r.observer.RecordControlClose(code)
		}
		r.mu.Lock()
		sameSocket := session.Socket == socket
		seatKey := r.key(session.Identity.Sub, session.RelayHostID)
		var demoted bool
		if sameSocket {
			r.hostCloseReasons.Record(seatKey, reason)
			demoted = r.demotedSeats[seatKey] == socket
			if demoted {
				delete(r.demotedSeats, seatKey)
			}
		}
		r.mu.Unlock()
		if sameSocket {
			leaveCode := int64(code)
			if demoted {
				leaveCode = int64(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL)
			}
			r.appendSeatChange(session, "leave", &leaveCode, nil)
		}
		encodedApp, _ := json.Marshal(PrintableCloseReasonString(appVersion))
		encodedReason, _ := json.Marshal(PrintableCloseReasonString(reason))
		r.mu.Lock()
		splices := int64(len(session.ActiveSplices))
		pending := int64(len(session.PendingConns))
		if session.ClosingCounts != nil {
			splices = session.ClosingCounts.splices
			pending = session.ClosingCounts.pending
		}
		state := session.State
		generation := session.Generation
		ageMs := r.now() - wiredAt
		r.mu.Unlock()
		line := "[orca-relay] control closed host=" + observability.RelayHostLogDigest(session.RelayHostID) +
			" gen=" + itoa64(generation) + " state=" + string(state) + " ageMs=" + itoa64(ageMs) +
			" app=" + string(encodedApp) +
			" splices=" + itoa64(splices) + " pending=" + itoa64(pending) +
			" code=" + itoa(code) + " reason=" + string(encodedReason)
		if value := socketError.Load(); value != nil {
			encodedError, _ := json.Marshal(PrintableCloseReasonString(value.(string)))
			line += " error=" + string(encodedError)
		}
		log.Print(line)
	})
	socket.OnMessage(func(raw []byte, isBinary bool) {
		r.mu.Lock()
		state := session.State
		r.mu.Unlock()
		if isBinary || (state != HostStateActive && state != HostStateDrainOnly) {
			return
		}
		var parsed map[string]json.RawMessage
		if err := json.Unmarshal(raw, &parsed); err != nil {
			socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid control JSON")
			return
		}
		var messageType string
		if rawType, ok := parsed["type"]; ok {
			_ = json.Unmarshal(rawType, &messageType)
		}
		if messageType == "pong" {
			now := r.now()
			r.mu.Lock()
			session.LastPongAt = now
			r.mu.Unlock()
			var pingAt *int64
			if rawT, ok := parsed["t"]; ok {
				var value int64
				if json.Unmarshal(rawT, &value) == nil {
					pingAt = &value
				}
			}
			r.recordControlRTT(session, pingAt)
			return
		}
		if messageType == "auth-refresh" {
			// Close the socket the message arrived on: after a rebind,
			// session.Socket already points at the successor.
			r.guardSessionTask(func() error {
				return r.acceptRefresh(session, socket, raw)
			}, socket, "auth refresh", nil)
			return
		}
		r.guardSessionTask(func() error {
			return r.acceptControlCommand(session, messageType, raw)
		}, socket, "control command", nil)
	})
	socket.OnClose(func(int, string) {
		r.mu.Lock()
		if session.Socket != socket || session.State == HostStateClosed {
			r.mu.Unlock()
			return
		}
		session.Socket = nil
		if session.RegionalDrainAttemptID != nil {
			session.State = HostStateDrainOnly
		} else {
			session.State = HostStateOrphaned
		}
		r.stopHeartbeatLocked(session)
		session.OrphanTimer = time.AfterFunc(
			time.Duration(relaycontract.CONTROL_CONTINUITY_LIMITS.OrphanGraceMs)*time.Millisecond,
			func() {
				r.mu.Lock()
				session.State = HostStateClosed
				splices := make([]SpliceCloseFunc, 0, len(session.ActiveSplices))
				for _, closeFn := range session.ActiveSplices {
					splices = append(splices, closeFn)
				}
				for connID := range session.PendingConns {
					r.forgetPendingConnOwnerLocked(session, connID)
				}
				key := r.key(session.Identity.Sub, session.RelayHostID)
				if r.sessions[key] == session {
					delete(r.sessions, key)
				}
				r.mu.Unlock()
				for _, closeFn := range splices {
					closeFn(0, "")
				}
				r.releaseActivityBestEffort(assignment.AssignmentIdentity{
					UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
				}, sessionActivityID(session))
			},
		)
		r.mu.Unlock()
	})
	r.mu.Lock()
	r.stopHeartbeatLocked(session)
	stop := make(chan struct{})
	session.heartbeatStop = stop
	r.mu.Unlock()
	go func() {
		ticker := time.NewTicker(
			time.Duration(relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs) * time.Millisecond,
		)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				r.heartbeat(session)
			}
		}
	}()
}

func sessionActivityID(session *HostSession) string {
	if session.ControlActivityID == nil {
		return ""
	}
	return *session.ControlActivityID
}

func (r *HostSessionRegistry) forgetPendingConnOwnerLocked(session *HostSession, connID string) {
	if r.pendingConnOwners[connID] == session {
		delete(r.pendingConnOwners, connID)
	}
}

func (r *HostSessionRegistry) acceptRefresh(session *HostSession, socket Socket, raw []byte) error {
	release := r.beginIdleWork(session.RelayHostID)
	if release == nil {
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "resolve-director")
		return nil
	}
	defer release()
	stripped, ok := payload(raw, false, "auth-refresh")
	if !ok {
		return nil
	}
	parsed, err := relaycontract.ParseAuthRefresh(stripped)
	if err != nil {
		return nil
	}
	refreshed, ok := r.verifyRelayToken(parsed.RelayJWT)
	if !ok {
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "refresh identity changed")
		return nil
	}
	r.mu.Lock()
	currentIdentity := session.Identity
	r.mu.Unlock()
	if !SameHostIdentity(currentIdentity, refreshed) {
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "refresh identity changed")
		return nil
	}
	r.mu.Lock()
	if refreshed.Exp > session.Identity.Exp {
		session.Identity = refreshed
	}
	regionalDrain := session.RegionalDrainAttemptID != nil
	r.mu.Unlock()
	if !regionalDrain {
		r.markSeatActive(session)
	}
	return nil
}

func (r *HostSessionRegistry) heartbeat(session *HostSession) {
	key := r.key(session.Identity.Sub, session.RelayHostID)
	r.mu.Lock()
	if r.sessions[key] != session || session.State == HostStateClosed {
		r.stopHeartbeatLocked(session)
		r.mu.Unlock()
		return
	}
	now := r.now()
	if session.Socket == nil {
		r.mu.Unlock()
		return
	}
	controlActivityID := session.ControlActivityID
	renewalDue := controlActivityID != nil && now >= session.ActivityRenewalDueAt
	socket := session.Socket
	authorityRevision := session.AuthorityRevision
	attempt := session.ActivityRenewalAttempt
	lastPongAt := session.LastPongAt
	identityExp := session.Identity.Exp
	leaseExpiresAt := session.LeaseExpiresAt
	if renewalDue {
		attempt++
		session.ActivityRenewalAttempt = attempt
	}
	r.mu.Unlock()
	if renewalDue {
		startedAt := now
		activityID := *controlActivityID
		go r.monitorActivityRenewal(session, key, socket, activityID, authorityRevision, attempt, startedAt)
	}
	if now-lastPongAt > 75_000 {
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.PEER_DROPPED), "control silence timeout")
		return
	}
	expiresAt := identityExp * 1000
	if now > expiresAt+relaycontract.CONTROL_CONTINUITY_LIMITS.ExpiredAuthExistingSpliceGraceMs {
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "relay authorization expired")
		return
	}
	if now > expiresAt {
		r.markSeatDrainOnly(session)
	}
	if now > leaseExpiresAt {
		sendJSON(socket, "drain", map[string]any{"graceMs": 0, "recovery": "resolve-director"})
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "control lease expired")
		return
	}
	r.mu.Lock()
	session.PendingPingAt = &now
	r.mu.Unlock()
	sendJSON(socket, "ping", map[string]any{"t": now})
}

func (r *HostSessionRegistry) monitorActivityRenewal(
	session *HostSession,
	key string,
	socket Socket,
	activityID string,
	authorityRevision int64,
	attempt int64,
	startedAt int64,
) {
	result := <-r.controlRenewals.Enqueue(assignment.ControlRenewalRequest{
		Identity:   assignment.AssignmentIdentity{UserID: session.Identity.Sub, RelayHostID: session.RelayHostID},
		ActivityID: activityID,
		CellID:     r.cfg.CellID,
		ExpiresAt:  startedAt + controlActivityLeaseMs,
	})
	current := func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.sessions[key] == session &&
			session.State != HostStateClosed &&
			session.Socket == socket &&
			socket.ReadyState() == StateOpen &&
			session.ControlActivityID != nil && *session.ControlActivityID == activityID &&
			session.AuthorityRevision == authorityRevision &&
			attempt > session.ActivityRenewalCompletedAttempt
	}
	if result == nil {
		if !current() {
			return
		}
		r.mu.Lock()
		session.ActivityRenewalCompletedAttempt = attempt
		session.ActivityRenewalDueAt = startedAt + controlActivityRenewalIntervalMs
		r.mu.Unlock()
		return
	}
	if !current() {
		return
	}
	switch result.Error() {
	case string(assignment.ControlRenewalAssignmentNotFound):
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "control assignment missing")
		return
	case string(assignment.ControlRenewalActivityCellNotAuthoritative):
		r.mu.Lock()
		sock := session.Socket
		r.mu.Unlock()
		if sock != nil {
			sock.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "control migration completed")
		}
		return
	case string(assignment.ControlRenewalControlActivityNotFound):
		r.mu.Lock()
		alive := r.sessions[key] == session && session.State != HostStateClosed && session.Socket != nil
		r.mu.Unlock()
		if !alive {
			return
		}
		acquireErr := r.assignments.AcquireActivity(context.Background(),
			assignment.AssignmentIdentity{UserID: session.Identity.Sub, RelayHostID: session.RelayHostID},
			assignment.AcquireActivityInput{ActivityID: activityID, Kind: assignment.ActivityControl, CellID: r.cfg.CellID})
		if acquireErr != nil {
			if !current() {
				return
			}
			if r.observer != nil {
				r.observer.RecordControlActivityRecovery(false)
			}
			if acquireErr.Error() == string(assignment.ControlRenewalActivityCellNotAuthoritative) {
				r.mu.Lock()
				sock := session.Socket
				r.mu.Unlock()
				if sock != nil {
					sock.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "control migration completed")
				}
				return
			}
			log.Print("[orca-relay] control activity recovery failed")
			return
		}
		if !current() {
			r.mu.Lock()
			owner := r.sessions[key]
			stillOwner := owner != nil && owner.ControlActivityID != nil && *owner.ControlActivityID == activityID
			r.mu.Unlock()
			if !stillOwner {
				r.releaseActivityBestEffort(
					assignment.AssignmentIdentity{UserID: session.Identity.Sub, RelayHostID: session.RelayHostID},
					activityID,
				)
			}
			return
		}
		if r.observer != nil {
			r.observer.RecordControlActivityRecovery(true)
		}
		return
	case string(assignment.ControlRenewalControlActivityMoved):
		r.mu.Lock()
		sock := session.Socket
		r.mu.Unlock()
		if sock != nil {
			sock.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "control activity moved")
		}
		return
	case string(assignment.ControlRenewalAssignmentLockUnavailable):
		// SKIP LOCKED defers this host, not the batch.
		return
	default:
		log.Print("[orca-relay] control activity renewal failed")
	}
}

func (r *HostSessionRegistry) sendHelloAck(session *HostSession) {
	r.mu.Lock()
	socket := session.Socket
	if socket == nil {
		r.mu.Unlock()
		return
	}
	details := hasCapability(r.hostCapabilities[socket], relaycontract.RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS)
	activeIDs := make([]string, 0, len(session.ActiveConnIDs))
	for connID := range session.ActiveConnIDs {
		activeIDs = append(activeIDs, connID)
	}
	pendingConns := make([]map[string]any, 0, len(session.PendingConns))
	for _, pending := range session.PendingConns {
		entry := map[string]any{"connId": pending.ConnID, "connTicket": pending.ConnTicket}
		if details {
			entry["kind"] = pending.Reservation.CredentialKind
			entry["relayDeviceId"] = pending.Reservation.RelayDeviceID
		}
		pendingConns = append(pendingConns, entry)
	}
	message := map[string]any{
		"v":                   1,
		"generation":          session.Generation,
		"controlResumeSecret": session.ControlResumeSecret,
		"leaseExpiresAt":      session.LeaseExpiresAt,
		"activeConnIds":       activeIDs,
		"pendingConns":        pendingConns,
	}
	r.mu.Unlock()
	sendJSON(socket, "host-hello-ack", message)
}

func (r *HostSessionRegistry) closeDrainedSession(session *HostSession, sendDrainFirst bool) {
	r.mu.Lock()
	if session.State == HostStateClosed {
		r.mu.Unlock()
		return
	}
	session.State = HostStateClosed
	forcedConnections := int64(len(session.ActiveConnIDs) + len(session.PendingConns))
	draining := r.draining
	spliceCount := len(session.ActiveSplices)
	pendingCount := len(session.PendingConns)
	r.mu.Unlock()
	if forcedConnections > 0 {
		warnJSON(r.mergeFields(map[string]any{
			"event":             "orca_relay_host_drain_forced_close",
			"reason":            ternary(draining, "emergency", "regional-deadline"),
			"forcedConnections": forcedConnections,
			"splices":           spliceCount,
			"pending":           pendingCount,
			"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
		}))
	}
	r.mu.Lock()
	r.stopHeartbeatLocked(session)
	if session.OrphanTimer != nil {
		session.OrphanTimer.Stop()
	}
	if session.RegionalDrainTimer != nil {
		session.RegionalDrainTimer.Stop()
	}
	session.OrphanTimer = nil
	session.RegionalDrainTimer = nil
	session.RegionalDrainExpiresAt = nil
	if session.ClosingCounts == nil {
		session.ClosingCounts = &closingCounts{
			splices: int64(len(session.ActiveSplices)),
			pending: int64(len(session.PendingConns)),
		}
	}
	splices := make([]SpliceCloseFunc, 0, len(session.ActiveSplices))
	for _, closeFn := range session.ActiveSplices {
		splices = append(splices, closeFn)
	}
	pendings := make([]*PendingConnection, 0, len(session.PendingConns))
	for _, pending := range session.PendingConns {
		r.forgetPendingConnOwnerLocked(session, pending.ConnID)
		pendings = append(pendings, pending)
	}
	session.PendingConns = make(map[string]*PendingConnection)
	key := r.key(session.Identity.Sub, session.RelayHostID)
	if r.sessions[key] == session {
		delete(r.sessions, key)
	}
	socket := session.Socket
	activityID := ""
	if session.ControlActivityID != nil {
		activityID = *session.ControlActivityID
	}
	controlRelease := activityID != ""
	r.mu.Unlock()
	for _, closeFn := range splices {
		closeFn(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "relay draining")
	}
	releases := make([]func() error, 0)
	for _, pending := range pendings {
		pending.AttachTimer.Stop()
		if pending.CapacityReservation != nil {
			pending.CapacityReservation.Release()
		}
		r.failReservationBestEffort(pending.Reservation)
		if pending.CredentialActivityID != nil {
			identity := assignment.AssignmentIdentity{
				UserID: pending.Reservation.UserID, RelayHostID: pending.Reservation.RelayHostID,
			}
			credentialActivityID := *pending.CredentialActivityID
			releases = append(releases, func() error {
				return r.releaseActivity(identity, credentialActivityID)
			})
		}
		r.rejectClient(pending.Client, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), nil)
	}
	if controlRelease {
		identity := assignment.AssignmentIdentity{UserID: session.Identity.Sub, RelayHostID: session.RelayHostID}
		releases = append(releases, func() error { return r.releaseActivity(identity, activityID) })
	}
	closeNow := func() {
		if sendDrainFirst && socket != nil && socket.ReadyState() == StateOpen {
			sendJSON(socket, "drain", map[string]any{"graceMs": 0, "recovery": "resolve-director"})
		}
		if socket != nil {
			CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "resolve configured director")
		}
	}
	if len(releases) == 0 {
		closeNow()
		return
	}
	startedAt := r.now()
	go func() {
		settled := runReleasesWithin(releases, DrainReleaseBeforeCloseMs*time.Millisecond)
		if !settled {
			warnJSON(r.mergeFields(map[string]any{
				"event":             "orca_relay_host_drain_release_slow",
				"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
				"waitedMs":          r.now() - startedAt,
			}))
		}
		closeNow()
	}()
}

func ternary(condition bool, whenTrue, whenFalse string) string {
	if condition {
		return whenTrue
	}
	return whenFalse
}

func runReleasesWithin(releases []func() error, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		var wait sync.WaitGroup
		for _, release := range releases {
			wait.Add(1)
			go func(release func() error) {
				defer wait.Done()
				_ = release()
			}(release)
		}
		wait.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (r *HostSessionRegistry) reassertRegionalDrain(session *HostSession) {
	r.markSeatDrainOnly(session)
	r.mu.Lock()
	socket := session.Socket
	expiresAt := session.RegionalDrainExpiresAt
	now := r.now()
	r.mu.Unlock()
	if socket == nil {
		return
	}
	graceMs := int64(0)
	if expiresAt != nil {
		graceMs = max(0, *expiresAt-now)
	}
	sendJSON(socket, "drain", map[string]any{"graceMs": graceMs, "recovery": "resolve-director"})
}

func (r *HostSessionRegistry) acceptControlCommand(session *HostSession, messageType string, raw []byte) error {
	release := r.beginIdleWork(session.RelayHostID)
	if release == nil {
		r.mu.Lock()
		socket := session.Socket
		r.mu.Unlock()
		if socket != nil {
			socket.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "resolve-director")
		}
		return nil
	}
	defer release()
	return r.acceptControlCommandUnfenced(session, messageType, raw)
}

func (r *HostSessionRegistry) acceptControlCommandUnfenced(session *HostSession, messageType string, raw []byte) error {
	r.mu.Lock()
	socket := session.Socket
	state := session.State
	generation := session.Generation
	r.mu.Unlock()
	if messageType == "" || socket == nil {
		return nil
	}
	identity := assignment.AssignmentIdentity{UserID: session.Identity.Sub, RelayHostID: session.RelayHostID}
	handle := func() error {
		switch messageType {
		case "invite-create":
			if state != HostStateActive {
				return errors.New("authorization_expired")
			}
			stripped, ok := payload(raw, false, messageType)
			if !ok {
				return errors.New("invalid invite-create")
			}
			request, err := relaycontract.ParseInviteCreate(stripped)
			if err != nil {
				return err
			}
			activityID := "invite-offer:" + request.ReqID
			if r.cfg.Role == "cell" {
				if err := r.assignments.AcquireActivity(context.Background(), identity, assignment.AcquireActivityInput{
					ActivityID: activityID, Kind: assignment.ActivityInvite, CellID: r.cfg.CellID,
				}); err != nil {
					return err
				}
			}
			var invite credentials.CreatedInvite
			invite, err = r.store.CreateInvite(context.Background(), credentials.RelayIdentity{
				UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
			}, request.RelayDeviceID)
			if err == nil && r.cfg.Role == "cell" {
				expiresAt := invite.ExpiresAt
				err = r.assignments.AcquireActivity(context.Background(), identity, assignment.AcquireActivityInput{
					ActivityID: activityID, Kind: assignment.ActivityInvite, CellID: r.cfg.CellID, ExpiresAt: &expiresAt,
				})
			}
			if err != nil {
				if r.cfg.Role == "cell" {
					_, _ = r.assignments.ReleaseActivity(context.Background(), identity, activityID)
				}
				return err
			}
			sendJSON(socket, "invite-created", map[string]any{
				"reqId": request.ReqID, "inviteToken": invite.InviteToken,
				"expiresAt": invite.ExpiresAt, "maxAttempts": invite.MaxAttempts,
			})
			return nil
		case "device-credential-install":
			stripped, ok := payload(raw, false, messageType)
			if !ok {
				return errors.New("invalid device-credential-install")
			}
			request, err := relaycontract.ParseDeviceCredentialInstall(stripped)
			if err != nil {
				return err
			}
			if state != HostStateActive && request.Authorization.Mode == credentials.AuthorizationModeAuthenticatedDirect {
				return errors.New("authorization_expired")
			}
			installActivityID := "install:" + request.ReqID
			if r.cfg.Role == "cell" {
				if err := r.assignments.AcquireActivity(context.Background(), identity, assignment.AcquireActivityInput{
					ActivityID: installActivityID, Kind: assignment.ActivityInstall, CellID: r.cfg.CellID,
				}); err != nil {
					return err
				}
			}
			var result *relaycontract.DeviceCredentialInstalled
			func() {
				defer func() {
					if r.cfg.Role == "cell" {
						_, _ = r.assignments.ReleaseActivity(context.Background(), identity, installActivityID)
					}
				}()
				if request.Authorization.Mode == credentials.AuthorizationModeAuthenticatedDirect {
					_ = r.store.RecordDirectAuthorization(context.Background(), credentials.DirectAuthorizationInput{
						RelayIdentity: credentials.RelayIdentity{
							UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
						},
						RelayDeviceID:           request.RelayDeviceID,
						DirectAuthID:            request.Authorization.DirectAuthID,
						OwningControlGeneration: generation,
						Deadline:                r.now() + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeConfirmationDeadlineMs,
					})
				}
				result, err = r.store.InstallCredential(context.Background(), credentials.InstallInput{
					RelayIdentity: credentials.RelayIdentity{
						UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
					},
					RelayDeviceID:           request.RelayDeviceID,
					ReqID:                   request.ReqID,
					NewResumeTokenHash:      request.NewResumeTokenHash,
					ExpectedCurrentHash:     request.ExpectedCurrentHash,
					OwningControlGeneration: generation,
					Authorization: credentials.InstallAuthorization{
						Mode:         request.Authorization.Mode,
						BasisConnID:  request.Authorization.BasisConnID,
						DirectAuthID: request.Authorization.DirectAuthID,
					},
				})
			}()
			if err != nil {
				return err
			}
			if request.Authorization.Mode == credentials.AuthorizationModeRelayBasis {
				_, _ = r.assignments.ReleaseActivity(context.Background(), identity,
					"invite:"+request.Authorization.BasisConnID)
			}
			sendValue(socket, "device-credential-installed", result)
			return nil
		case "device-credential-install-status":
			stripped, ok := payload(raw, false, messageType)
			if !ok {
				return errors.New("invalid device-credential-install-status")
			}
			request, err := relaycontract.ParseDeviceCredentialInstallStatus(stripped)
			if err != nil {
				return err
			}
			result, err := r.store.InstallStatus(context.Background(), credentials.InstallStatusInput{
				RelayIdentity: credentials.RelayIdentity{
					UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
				},
				RelayDeviceID: request.RelayDeviceID,
				ReqID:         request.ReqID,
			})
			if err != nil {
				return err
			}
			message := map[string]any{"v": 1, "reqId": request.ReqID}
			if result != nil {
				message["state"] = "committed"
				message["result"] = result
			} else {
				message["state"] = "not-found"
			}
			sendJSON(socket, "device-credential-install-status-result", message)
			return nil
		case "device-resume-confirm":
			stripped, ok := payload(raw, false, messageType)
			if !ok {
				return errors.New("invalid device-resume-confirm")
			}
			request, err := relaycontract.ParseDeviceResumeConfirm(stripped)
			if err != nil {
				return err
			}
			confirm := credentials.ResumeConfirmRequest{
				RelayIdentity: credentials.RelayIdentity{
					UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
				},
				ReqID:                   request.ReqID,
				BasisConnID:             request.BasisConnID,
				OwningControlGeneration: generation,
			}
			phonePath := "db"
			if r.memoryConfirmations.Owns(confirm) {
				phonePath = "memory"
			}
			var result relaycontract.DeviceResumeConfirmed
			if phonePath == "memory" {
				result, err = r.memoryConfirmations.Confirm(context.Background(), confirm)
			} else {
				var pointer *relaycontract.DeviceResumeConfirmed
				pointer, err = r.store.ConfirmResume(context.Background(), credentials.ConfirmResumeInput{
					RelayIdentity:           confirm.RelayIdentity,
					ReqID:                   confirm.ReqID,
					BasisConnID:             confirm.BasisConnID,
					OwningControlGeneration: confirm.OwningControlGeneration,
				})
				if pointer != nil {
					result = *pointer
				}
			}
			if err != nil {
				r.recordConfirmFailure(err, phonePath)
				return err
			}
			if phonePath == "db" {
				_, _ = r.assignments.ReleaseActivity(context.Background(), identity,
					"confirmation:"+request.BasisConnID)
			}
			sendValue(socket, "device-resume-confirmed", result)
			return nil
		case "device-revoke":
			stripped, ok := payload(raw, false, messageType)
			if !ok {
				return errors.New("invalid device-revoke")
			}
			request, err := relaycontract.ParseDeviceRevoke(stripped)
			if err != nil {
				return err
			}
			if err := r.store.Revoke(context.Background(), credentials.RelayIdentity{
				UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
			}, request.RelayDeviceID); err != nil {
				return err
			}
			sendJSON(socket, "device-revoked", map[string]any{"reqId": request.ReqID})
			return nil
		default:
			r.sendControlError(session, nil, "unknown_control_message")
			return nil
		}
	}
	if err := handle(); err != nil {
		reqID := controlRequestID(raw, messageType)
		r.sendControlError(session, reqID, controlErrorCode(messageType, err))
	}
	return nil
}

func controlRequestID(raw []byte, messageType string) *string {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil
	}
	value, ok := object["reqId"]
	if !ok {
		return nil
	}
	var text string
	if json.Unmarshal(value, &text) == nil {
		return &text
	}
	// String(value) in TypeScript stringifies numbers/booleans too.
	var generic any
	if json.Unmarshal(value, &generic) == nil {
		stringified := strings.TrimSpace(string(value))
		if stringified != "" {
			return &stringified
		}
	}
	return nil
}

func sendValue(socket Socket, messageType string, value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return
	}
	var object map[string]any
	if err := json.Unmarshal(encoded, &object); err != nil {
		return
	}
	sendJSON(socket, messageType, object)
}

func (r *HostSessionRegistry) recordAttachDeadline(session *HostSession, reservation credentials.CredentialReservation) {
	now := r.now()
	r.mu.Lock()
	msSinceLastPong := now - session.LastPongAt
	pingOutstanding := session.PendingPingAt != nil
	controlAgeMs := now - session.ControlWiredAt
	var controlRTT *int64
	if length := len(session.ControlRTTSamplesMs); length > 0 {
		last := session.ControlRTTSamplesMs[length-1]
		controlRTT = &last
	}
	r.mu.Unlock()
	if r.observer != nil {
		r.observer.RecordPhoneAttachDeadline()
	}
	pong := "fresh"
	if msSinceLastPong > relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs {
		pong = "stale"
	}
	r.phoneConnections.AttachDeadline(session.RelayHostID, observability.AttachDeadlineEvidence{
		CredentialKind:  reservation.CredentialKind,
		MsSinceLastPong: msSinceLastPong,
		PingOutstanding: pingOutstanding,
		ControlAgeMs:    controlAgeMs,
		ControlRTTMs:    controlRTT,
		Pong:            pong,
	})
}

func (r *HostSessionRegistry) sendControlError(session *HostSession, reqID *string, code string) {
	r.mu.Lock()
	socket := session.Socket
	r.mu.Unlock()
	if socket == nil {
		return
	}
	message := map[string]any{"code": code}
	if reqID != nil && *reqID != "" {
		message["reqId"] = *reqID
	}
	sendJSON(socket, "control-error", message)
}

// rejectClient sends the typed refusal before closing.
func (r *HostSessionRegistry) rejectClient(socket Socket, code int, closeReason *relaycontract.RelayHostCloseReason) {
	if r.observer != nil {
		r.observer.RecordPhoneRejection(code)
	}
	sendJSON(socket, "relay-hello", map[string]any{"ok": false, "code": code})
	reason := "relay connection rejected"
	if closeReason != nil {
		reason = string(*closeReason)
	}
	CloseRelayWebSocket(socket, code, reason)
}

func (r *HostSessionRegistry) releaseControlActivity(session *HostSession) {
	if session.ControlActivityID == nil {
		return
	}
	_ = r.releaseActivity(assignment.AssignmentIdentity{
		UserID: session.Identity.Sub, RelayHostID: session.RelayHostID,
	}, *session.ControlActivityID)
}

func (r *HostSessionRegistry) releaseActivityBestEffort(identity assignment.AssignmentIdentity, activityID string) {
	if activityID == "" {
		return
	}
	go func() { _ = r.releaseActivity(identity, activityID) }()
}

func (r *HostSessionRegistry) releaseActivity(identity assignment.AssignmentIdentity, activityID string) error {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Print("[orca-relay] activity release deferred to lease cleanup")
		}
	}()
	if r.assignments == nil {
		return nil
	}
	if _, err := r.assignments.ReleaseActivity(context.Background(), identity, activityID); err != nil {
		log.Print("[orca-relay] activity release deferred to lease cleanup")
		return err
	}
	return nil
}

func (r *HostSessionRegistry) failReservationBestEffort(reservation credentials.CredentialReservation) {
	go func() {
		if r.store == nil {
			return
		}
		if err := r.store.FailReservation(context.Background(), reservation); err != nil {
			log.Print("[orca-relay] reservation release deferred to credential cleanup")
		}
	}()
}

func (r *HostSessionRegistry) openMemoryBasis(
	pending *PendingConnection,
	connID string,
	owningControlGeneration int64,
	deadline int64,
) error {
	reservation := pending.Reservation
	if reservation.AcceptedCredentialVersion == nil || reservation.AcceptedAs == nil {
		return errors.New("memory basis needs an accepted resume credential")
	}
	r.memoryConfirmations.Open(credentials.MemoryConnectionBasis{
		RelayIdentity:             credentials.RelayIdentity{UserID: reservation.UserID, RelayHostID: reservation.RelayHostID},
		BasisConnID:               connID,
		RelayDeviceID:             reservation.RelayDeviceID,
		AcceptedCredentialVersion: *reservation.AcceptedCredentialVersion,
		AcceptedAs:                *reservation.AcceptedAs,
		OwningControlGeneration:   owningControlGeneration,
		Deadline:                  deadline,
	})
	return nil
}

func (r *HostSessionRegistry) closeBasis(pending *PendingConnection, connID string) {
	if pending.PhonePath == "memory" {
		r.memoryConfirmations.Close(connID)
		return
	}
	go func() {
		if r.store == nil {
			return
		}
		if err := r.store.DeactivateBasis(context.Background(), connID); err != nil {
			log.Print("[orca-relay] basis deactivation deferred to credential cleanup")
		}
	}()
}
