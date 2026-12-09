package connections

// Phone admission, host data attachment and the host control handshake for
// host-session-registry.ts.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/nacl/box"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// AcceptClient admits one phone connection for hostID.
func (r *HostSessionRegistry) AcceptClient(
	socket Socket,
	hostID string,
	credential string,
	capacityReservation PendingHostDataReservation,
) {
	release := r.beginIdleWork(hostID)
	if release == nil {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), nil)
		return
	}
	defer release()
	r.acceptClientUnfenced(socket, hostID, credential, capacityReservation)
}

func (r *HostSessionRegistry) acceptClientUnfenced(
	socket Socket,
	hostID string,
	credential string,
	capacityReservation PendingHostDataReservation,
) {
	r.mu.Lock()
	_, drainSent := r.drainSentHosts[hostID]
	r.mu.Unlock()
	// Paced drains tell hosts minutes apart; reject phones only after their host
	// is told or the entire window becomes an outage.
	if drainSent {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), nil)
		return
	}
	acceptStartedAt := r.now()
	abandonedByClient := func(stage string, cleanup func()) bool {
		if socket.ReadyState() == StateOpen {
			return false
		}
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		if cleanup != nil {
			cleanup()
		}
		elapsedMs := r.now() - acceptStartedAt
		if r.observer != nil {
			r.observer.RecordClientAcceptAbandoned(observability.RelayClientAcceptStage(stage), float64(elapsedMs))
		}
		warnJSON(map[string]any{
			"event":     "orca_relay_client_accept_abandoned",
			"stage":     stage,
			"elapsedMs": elapsedMs,
		})
		return true
	}
	stageMs := map[string]int64{"assignment": 0, "credential": 0, "activity": 0}
	stageCursor := acceptStartedAt
	markStage := func(stage string) {
		at := r.now()
		stageMs[stage] = at - stageCursor
		stageCursor = at
	}

	var memoryReservation *credentials.CredentialReservation
	memoryMissedDevice := false
	if r.cfg.Role == "cell" && r.PhonePathEffective() == "memory" {
		markStage("assignment")
		found, err := r.store.LookupResume(context.Background(), hostID, credential)
		if err != nil {
			// Never the invite path: an unread device is not a missing one.
			if capacityReservation != nil {
				capacityReservation.Release()
			}
			if r.observer != nil {
				r.observer.RecordPhoneAcceptDatabaseError()
			}
			r.phoneConnections.DatabaseError(databaseCause(err))
			r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), nil)
			return
		}
		if abandonedByClient("credential", nil) {
			return
		}
		// The switch turned off during the read: today's whole path, never a
		// lease-less memory phone.
		if r.PhonePathEffective() == "memory" {
			if found.Outcome == credentials.ResumeLookupRefused {
				if capacityReservation != nil {
					capacityReservation.Release()
				}
				r.recordAuth(false)
				r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), nil)
				return
			}
			if found.Outcome == credentials.ResumeLookupResume {
				memoryReservation = found.Reservation
			} else {
				memoryMissedDevice = true
			}
		}
	}
	var reservation *credentials.CredentialReservation
	if memoryReservation != nil {
		reservation = memoryReservation
	} else {
		var err error
		reservation, err = r.reserveCredentialFromDatabase(
			socket, hostID, credential, memoryMissedDevice, capacityReservation,
			abandonedByClient, markStage,
		)
		if err != nil {
			// A dependency failure costs this accept, never a wrong-cell verdict:
			// contract close 4429 retries the endpoint.
			if capacityReservation != nil {
				capacityReservation.Release()
			}
			log.Printf("[orca-relay] client accept failed: %s", observability.DescribeRelayFailure(err))
			// No relay-hello: the phone never learned a verdict, and the close
			// frame alone is the retry signal.
			CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
			return
		}
	}
	if reservation == nil {
		return
	}
	r.recordAuth(true)
	if abandonedByClient("credential", func() { r.failReservationBestEffort(*reservation) }) {
		return
	}
	markStage("credential")
	sessionKey := r.key(reservation.UserID, hostID)
	r.mu.Lock()
	session := r.sessions[sessionKey]
	demoted := session != nil && session.Socket != nil && r.demotedSeats[sessionKey] == session.Socket
	r.mu.Unlock()
	if demoted {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		_ = r.store.FailReservation(context.Background(), *reservation)
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), nil)
		return
	}
	r.mu.Lock()
	admissible := session != nil && session.State == HostStateActive && session.Socket != nil &&
		session.Socket.ReadyState() == StateOpen
	var activeCount int
	if session != nil {
		activeCount = len(session.ActiveConnIDs) + len(session.PendingConns)
	}
	r.mu.Unlock()
	if !admissible {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		if memoryReservation != nil {
			r.rejectMissedSeat(socket, *reservation, sessionKey)
			return
		}
		_ = r.store.FailReservation(context.Background(), *reservation)
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.HOST_OFFLINE), r.hostCloseReasons.Read(sessionKey))
		return
	}
	if activeCount >= int(relaycontract.RELAY_PROTOCOL_LIMITS.MaxConnectionsPerHost) {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		_ = r.store.FailReservation(context.Background(), *reservation)
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), nil)
		return
	}
	admittingSocket := session.Socket
	connID := newUUID()
	connTicket := randomBase64URL(32)
	identity := assignment.AssignmentIdentity{UserID: reservation.UserID, RelayHostID: hostID}
	var credentialActivityID *string
	if r.cfg.Role == "cell" && memoryReservation == nil {
		prefix := "confirmation"
		if reservation.CredentialKind == "invite" {
			prefix = "invite"
		}
		value := prefix + ":" + connID
		credentialActivityID = &value
	}
	if credentialActivityID != nil {
		kind := assignment.ActivityConfirmation
		if reservation.CredentialKind == "invite" {
			kind = assignment.ActivityInvite
		}
		err := r.assignments.AcquireActivity(context.Background(), identity, assignment.AcquireActivityInput{
			ActivityID: *credentialActivityID,
			Kind:       kind,
			CellID:     r.cfg.CellID,
		})
		if err != nil {
			if capacityReservation != nil {
				capacityReservation.Release()
			}
			_ = r.store.FailReservation(context.Background(), *reservation)
			r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), nil)
			return
		}
	}
	if abandonedByClient("activity", func() {
		r.failReservationBestEffort(*reservation)
		if credentialActivityID != nil {
			r.releaseActivityBestEffort(identity, *credentialActivityID)
		}
	}) {
		return
	}
	// Admission may have crossed a drain or control replacement while persisting
	// activity.
	r.mu.Lock()
	_, drainSent = r.drainSentHosts[hostID]
	current := r.sessions[sessionKey]
	valid := !drainSent && current == session && session.State == HostStateActive &&
		session.Socket == admittingSocket && admittingSocket != nil &&
		admittingSocket.ReadyState() == StateOpen
	r.mu.Unlock()
	if !valid {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		r.failReservationBestEffort(*reservation)
		if credentialActivityID != nil {
			r.releaseActivityBestEffort(identity, *credentialActivityID)
		}
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), nil)
		return
	}
	markStage("activity")
	pending := &PendingConnection{
		ConnID:               connID,
		ConnTicket:           connTicket,
		Reservation:          *reservation,
		Client:               socket,
		CredentialActivityID: credentialActivityID,
		PhonePath:            "db",
		CapacityReservation:  capacityReservation,
		Timing: ClientAcceptTiming{
			StartedAt:  acceptStartedAt,
			ConnOpenAt: stageCursor,
			StageMs:    stageMs,
		},
	}
	if memoryReservation != nil {
		pending.PhonePath = "memory"
	}
	pending.AttachTimer = time.AfterFunc(
		time.Duration(relaycontract.RELAY_PROTOCOL_LIMITS.HostAttachDeadlineMs)*time.Millisecond,
		func() {
			r.deletePendingConn(session, connID)
			if capacityReservation != nil {
				capacityReservation.Release()
			}
			r.failReservationBestEffort(*reservation)
			if credentialActivityID != nil {
				r.releaseActivityBestEffort(identity, *credentialActivityID)
			}
			r.recordAttachDeadline(session, *reservation)
			// OTA phones redial this cell once, quickly: the control is still
			// seated here.
			r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.HOST_OFFLINE),
				ptrReason(string(relaycontract.RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT)))
		},
	)
	if capacityReservation != nil {
		if err := capacityReservation.Bind(connID); err != nil {
			pending.AttachTimer.Stop()
			pending.CapacityReservation.Release()
			r.failReservationBestEffort(*reservation)
			r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), nil)
			return
		}
	}
	r.mu.Lock()
	session.PendingConns[connID] = pending
	r.pendingConnOwners[connID] = session
	socketSnapshot := session.Socket
	r.mu.Unlock()
	sendJSON(socketSnapshot, "conn-open", map[string]any{
		"connId":           connID,
		"connTicket":       connTicket,
		"kind":             reservation.CredentialKind,
		"relayDeviceId":    reservation.RelayDeviceID,
		"attachDeadlineMs": relaycontract.RELAY_PROTOCOL_LIMITS.HostAttachDeadlineMs,
	})
	socket.OnClose(func(int, string) {
		r.mu.Lock()
		currentPending := session.PendingConns[connID]
		r.mu.Unlock()
		if currentPending == pending && currentPending.Client == socket {
			currentPending.AttachTimer.Stop()
			r.deletePendingConn(session, connID)
			if currentPending.CapacityReservation != nil {
				currentPending.CapacityReservation.Release()
			}
			r.failReservationBestEffort(currentPending.Reservation)
			if currentPending.CredentialActivityID != nil {
				r.releaseActivityBestEffort(identity, *currentPending.CredentialActivityID)
			}
		}
	})
}

func ptrReason(value string) *relaycontract.RelayHostCloseReason {
	reason := relaycontract.RelayHostCloseReason(value)
	return &reason
}

func (r *HostSessionRegistry) reserveCredentialFromDatabase(
	socket Socket,
	hostID string,
	credential string,
	deviceMissed bool,
	capacityReservation PendingHostDataReservation,
	abandonedByClient func(stage string, cleanup func()) bool,
	markStage func(stage string),
) (*credentials.CredentialReservation, error) {
	if r.cfg.Role == "cell" {
		// Check abandonment between pooled round trips so departed phones cannot
		// drive the rest of the lookup chain.
		var outerIdentity *credentials.DeviceIdentity
		if !deviceMissed {
			found, err := r.store.ResolveResume(context.Background(), hostID, credential)
			if err != nil {
				return nil, err
			}
			outerIdentity = found
		}
		if abandonedByClient("assignment", nil) {
			return nil, nil
		}
		if outerIdentity == nil {
			found, err := r.store.ResolveInviteForMove(context.Background(), hostID, credential)
			if err != nil {
				return nil, err
			}
			outerIdentity = found
			if abandonedByClient("assignment", nil) {
				return nil, nil
			}
		}
		var row *assignment.ResolvedRelayAssignment
		if outerIdentity != nil {
			resolved, err := r.assignments.Resolve(context.Background(), assignment.AssignmentIdentity{
				UserID: outerIdentity.UserID, RelayHostID: hostID,
			}, false)
			if err != nil {
				return nil, err
			}
			row = resolved
		}
		if row == nil || row.CellID != r.cfg.CellID {
			if capacityReservation != nil {
				capacityReservation.Release()
			}
			r.recordAuth(false)
			r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), nil)
			return nil, nil
		}
		if abandonedByClient("assignment", nil) {
			return nil, nil
		}
	}
	markStage("assignment")
	reservation, err := r.store.ReserveCredential(context.Background(), hostID, credential)
	if err != nil {
		return nil, err
	}
	if reservation == nil {
		if capacityReservation != nil {
			capacityReservation.Release()
		}
		r.recordAuth(false)
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), nil)
		return nil, nil
	}
	return reservation, nil
}

func (r *HostSessionRegistry) rejectMissedSeat(socket Socket, reservation credentials.CredentialReservation, sessionKey string) {
	var elsewhere bool
	row, err := r.assignments.Resolve(context.Background(), assignment.AssignmentIdentity{
		UserID: reservation.UserID, RelayHostID: reservation.RelayHostID,
	}, false)
	if err != nil {
		r.phoneConnections.MissReadError(databaseCause(err))
		elsewhere = true
	} else {
		elsewhere = row != nil && row.CellID != r.cfg.CellID
		if row != nil && row.CellID == r.cfg.CellID {
			r.phoneConnections.MissRowNamesHere(reservation.RelayHostID)
		}
	}
	if elsewhere {
		r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), nil)
		return
	}
	r.rejectClient(socket, int(relaycontract.RELAY_CLOSE_CODE.HOST_OFFLINE), r.hostCloseReasons.Read(sessionKey))
}

func (r *HostSessionRegistry) forgetPendingConnOwner(session *HostSession, connID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pendingConnOwners[connID] == session {
		delete(r.pendingConnOwners, connID)
	}
}

func (r *HostSessionRegistry) deletePendingConn(session *HostSession, connID string) {
	r.mu.Lock()
	delete(session.PendingConns, connID)
	if r.pendingConnOwners[connID] == session {
		delete(r.pendingConnOwners, connID)
	}
	r.mu.Unlock()
}

// AcceptHostData attaches the desktop's data socket to a pending phone.
func (r *HostSessionRegistry) AcceptHostData(
	socket Socket,
	connID string,
	connTicket string,
	generation int64,
) bool {
	r.mu.Lock()
	owner := r.pendingConnOwners[connID]
	r.mu.Unlock()
	var release func()
	if owner != nil {
		release = r.beginIdleWork(owner.RelayHostID)
	}
	if release == nil && owner != nil {
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "idle cutover in progress")
		return false
	}
	if release != nil {
		defer release()
	}
	return r.acceptHostDataUnfenced(socket, connID, connTicket, generation, owner)
}

func (r *HostSessionRegistry) acceptHostDataUnfenced(
	socket Socket,
	connID string,
	connTicket string,
	generation int64,
	session *HostSession,
) bool {
	r.mu.Lock()
	pending := sessionPendingConn(session, connID)
	valid := session != nil && pending != nil && pending.ConnTicket == connTicket &&
		session.Generation == generation &&
		(session.State == HostStateActive || session.State == HostStateDrainOnly)
	if valid {
		// Claim the pending connection in the same critical section as the
		// validity check so two data sockets cannot both attach it.
		delete(session.PendingConns, connID)
		r.forgetPendingConnOwnerLocked(session, connID)
	}
	r.mu.Unlock()
	if !valid {
		r.recordAuth(false)
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host data ticket")
		return false
	}
	r.recordAuth(true)
	attachedAt := r.now()
	pending.AttachTimer.Stop()
	r.mu.Lock()
	session.ActiveConnIDs[connID] = struct{}{}
	r.mu.Unlock()
	var basisDeadline int64
	if pending.Reservation.CredentialKind == "resume" {
		basisDeadline = r.now() + relaycontract.RELAY_PROTOCOL_LIMITS.ResumeConfirmationDeadlineMs
	} else {
		basisDeadline = pending.Reservation.LeaseExpiresAt
	}
	identity := assignment.AssignmentIdentity{
		UserID:      pending.Reservation.UserID,
		RelayHostID: pending.Reservation.RelayHostID,
	}
	var spliceActivityID *string
	if r.cfg.Role == "cell" && pending.PhonePath == "db" {
		value := "splice:" + connID
		spliceActivityID = &value
	}
	failAttachment := func() {
		r.mu.Lock()
		delete(session.ActiveConnIDs, connID)
		r.mu.Unlock()
		_ = r.store.FailReservation(context.Background(), pending.Reservation)
		if spliceActivityID != nil {
			r.releaseActivityBestEffort(identity, *spliceActivityID)
		}
		if pending.CredentialActivityID != nil {
			r.releaseActivityBestEffort(identity, *pending.CredentialActivityID)
		}
		r.rejectClient(pending.Client, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), nil)
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "basis persistence failed")
	}
	if spliceActivityID != nil {
		if err := r.assignments.AcquireActivity(context.Background(), identity, assignment.AcquireActivityInput{
			ActivityID: *spliceActivityID,
			Kind:       assignment.ActivitySplice,
			CellID:     r.cfg.CellID,
		}); err != nil {
			failAttachment()
			return false
		}
	}
	if pending.PhonePath == "memory" {
		if err := r.openMemoryBasis(pending, connID, session.Generation, basisDeadline); err != nil {
			failAttachment()
			return false
		}
	} else {
		input := credentials.ConnectionBasisInput{
			CredentialReservation:   pending.Reservation,
			BasisConnID:             connID,
			OwningControlGeneration: session.Generation,
			Deadline:                basisDeadline,
		}
		if err := r.store.RecordConnectionBasis(context.Background(), input); err != nil {
			failAttachment()
			return false
		}
	}
	// Already admitted attachments may finish a regional drain, but never a
	// retired generation.
	r.mu.Lock()
	_, drainSent := r.drainSentHosts[identity.RelayHostID]
	current := r.sessions[r.key(identity.UserID, identity.RelayHostID)]
	_, stillActive := session.ActiveConnIDs[connID]
	closed := current == nil || current.State == HostStateClosed
	r.mu.Unlock()
	if drainSent || current != session || closed || !stillActive ||
		socket.ReadyState() != StateOpen || pending.Client.ReadyState() != StateOpen {
		r.mu.Lock()
		delete(session.ActiveConnIDs, connID)
		r.mu.Unlock()
		if pending.CapacityReservation != nil {
			pending.CapacityReservation.Release()
		}
		r.closeBasis(pending, connID)
		r.failReservationBestEffort(pending.Reservation)
		if spliceActivityID != nil {
			r.releaseActivityBestEffort(identity, *spliceActivityID)
		}
		if pending.CredentialActivityID != nil {
			r.releaseActivityBestEffort(identity, *pending.CredentialActivityID)
		}
		r.rejectClient(pending.Client, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), nil)
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "host retired during attachment")
		return false
	}
	closeSplice := WireSplice(SpliceInput{
		Client: pending.Client,
		Host:   socket,
		Budget: r.queuedByteBudget,
		OnClose: func() {
			r.mu.Lock()
			delete(session.ActiveConnIDs, connID)
			delete(session.ActiveSplices, connID)
			r.mu.Unlock()
			r.closeBasis(pending, connID)
			if spliceActivityID != nil {
				r.releaseActivityBestEffort(identity, *spliceActivityID)
			}
			if pending.CredentialActivityID != nil {
				r.releaseActivityBestEffort(identity, *pending.CredentialActivityID)
			}
		},
		OnForwardedBytes: r.recordForwardedBytes,
		OnClosed: func(closeInfo SpliceCloseInfo) {
			if r.observer != nil {
				r.observer.RecordSpliceClose(closeInfo.Trigger)
			}
			// Only abnormal closes are logged; routine peer disconnects would be
			// one line per phone backgrounding.
			if closeInfo.Code == int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED) ||
				stringsContains(closeInfo.Trigger, "error") ||
				stringsContains(closeInfo.Trigger, "oversize") {
				encoded, _ := json.Marshal(closeInfo.Reason)
				log.Printf("[orca-relay] splice closed host=%s trigger=%s code=%d reason=%s",
					observability.RelayHostLogDigest(session.RelayHostID), closeInfo.Trigger, closeInfo.Code, encoded)
			}
		},
	})
	r.mu.Lock()
	session.ActiveSplices[connID] = closeSplice
	r.mu.Unlock()
	if pending.Client.ReadyState() != StateOpen || socket.ReadyState() != StateOpen {
		closeSplice(0, "")
		return false
	}
	helloAt := r.now()
	hello := map[string]any{
		"ok":             true,
		"credentialKind": pending.Reservation.CredentialKind,
		"leaseExpiresAt": pending.Reservation.LeaseExpiresAt,
	}
	if pending.Reservation.CredentialKind == "resume" {
		acceptedVersion := int64(0)
		if pending.Reservation.AcceptedCredentialVersion != nil {
			acceptedVersion = *pending.Reservation.AcceptedCredentialVersion
		}
		acceptedAs := ""
		if pending.Reservation.AcceptedAs != nil {
			acceptedAs = *pending.Reservation.AcceptedAs
		}
		resumeExpiresAt := int64(0)
		if pending.Reservation.ResumeExpiresAt != nil {
			resumeExpiresAt = *pending.Reservation.ResumeExpiresAt
		}
		hello["acceptedCredentialVersion"] = acceptedVersion
		hello["acceptedAs"] = acceptedAs
		hello["resumeExpiresAt"] = resumeExpiresAt
		if pending.Reservation.GraceExpiresAt != nil {
			hello["graceExpiresAt"] = *pending.Reservation.GraceExpiresAt
		}
	}
	sendJSON(pending.Client, "relay-hello", hello)
	r.recordClientAcceptCompleted(session, pending, attachedAt, helloAt)
	return true
}

func sessionPendingConn(session *HostSession, connID string) *PendingConnection {
	if session == nil {
		return nil
	}
	return session.PendingConns[connID]
}

func stringsContains(value, substring string) bool {
	return len(substring) == 0 || len(value) >= len(substring) &&
		(func() bool {
			for i := 0; i+len(substring) <= len(value); i++ {
				if value[i:i+len(substring)] == substring {
					return true
				}
			}
			return false
		})()
}

func (r *HostSessionRegistry) recordClientAcceptCompleted(
	session *HostSession,
	pending *PendingConnection,
	attachedAt int64,
	helloAt int64,
) {
	r.mu.Lock()
	assignmentEpoch := session.AssignmentEpoch
	controlGeneration := session.Generation
	drainMode := "none"
	if session.RegionalDrainAttemptID != nil {
		drainMode = "deadline"
	}
	r.mu.Unlock()
	stageMs := map[string]int64{
		"assignment": nonNegativeMs(pending.Timing.StageMs["assignment"]),
		"credential": nonNegativeMs(pending.Timing.StageMs["credential"]),
		"activity":   nonNegativeMs(pending.Timing.StageMs["activity"]),
		"attach":     nonNegativeMs(attachedAt - pending.Timing.ConnOpenAt),
		"basis":      nonNegativeMs(helloAt - attachedAt),
	}
	totalMs := nonNegativeMs(helloAt - pending.Timing.StartedAt)
	if r.observer != nil {
		r.observer.RecordClientAcceptCompleted(observability.RelayClientAcceptSample{
			TotalMs: float64(totalMs),
			StageMs: map[observability.RelayClientAcceptTimedStage]float64{
				observability.RelayClientAcceptTimedAssignment: float64(stageMs["assignment"]),
				observability.RelayClientAcceptTimedCredential: float64(stageMs["credential"]),
				observability.RelayClientAcceptTimedActivity:   float64(stageMs["activity"]),
				observability.RelayClientAcceptTimedAttach:     float64(stageMs["attach"]),
				observability.RelayClientAcceptTimedBasis:      float64(stageMs["basis"]),
			},
			PhonePath: pending.PhonePath,
		})
	}
	warnJSON(r.mergeFields(map[string]any{
		"event":             "orca_relay_client_accept_completed",
		"assignmentEpoch":   assignmentEpoch,
		"controlGeneration": controlGeneration,
		"drainMode":         drainMode,
		"credentialKind":    pending.Reservation.CredentialKind,
		"phonePath":         pending.PhonePath,
		"stageMs":           stageMs,
		"totalMs":           totalMs,
		"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
	}))
}

func (r *HostSessionRegistry) sessionPlacementLogFields(session *HostSession) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	drainMode := "none"
	if session.RegionalDrainAttemptID != nil {
		drainMode = "deadline"
	}
	return map[string]any{
		"assignmentEpoch":   session.AssignmentEpoch,
		"controlGeneration": session.Generation,
		"drainMode":         drainMode,
	}
}

func (r *HostSessionRegistry) recordControlRTT(session *HostSession, echoedPingAt *int64) {
	if echoedPingAt == nil {
		return
	}
	r.mu.Lock()
	if session.PendingPingAt == nil || *echoedPingAt != *session.PendingPingAt {
		r.mu.Unlock()
		return
	}
	session.PendingPingAt = nil
	now := r.now()
	rttMs := now - *echoedPingAt
	if rttMs < 0 || rttMs > controlRTTMaxPlausibleMs {
		r.mu.Unlock()
		return
	}
	session.ControlRTTSamplesMs = append(session.ControlRTTSamplesMs, rttMs)
	if len(session.ControlRTTSamplesMs) > controlRTTWindow {
		session.ControlRTTSamplesMs = session.ControlRTTSamplesMs[1:]
	}
	samples := append([]int64(nil), session.ControlRTTSamplesMs...)
	shouldLog := len(samples) >= controlRTTLogSampleThreshold &&
		(session.ControlRTTLoggedAt == nil || now-*session.ControlRTTLoggedAt >= controlRTTLogIntervalMs)
	if shouldLog {
		session.ControlRTTLoggedAt = &now
	}
	fields := r.mergeFields(map[string]any{
		"event":             "orca_relay_host_control_rtt",
		"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
		"rttMsMedian":       Percentile(samples, 0.5),
		"sampleCount":       len(samples),
	})
	placement := map[string]any{}
	if session.RegionalDrainAttemptID != nil {
		placement["drainMode"] = "deadline"
	} else {
		placement["drainMode"] = "none"
	}
	placement["assignmentEpoch"] = session.AssignmentEpoch
	placement["controlGeneration"] = session.Generation
	r.mu.Unlock()
	if r.observer != nil {
		r.observer.RecordControlRTT(float64(rttMs))
	}
	if shouldLog {
		for key, value := range placement {
			fields[key] = value
		}
		warnJSON(fields)
	}
}

// Percentile is the nearest-rank percentile.
func Percentile(values []int64, rank float64) int64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]int64(nil), values...)
	sortInt64s(sorted)
	index := int(ceilFloat(rank*float64(len(sorted)))) - 1
	if index < 0 || index >= len(sorted) {
		return 0
	}
	return sorted[index]
}

func sortInt64s(values []int64) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}

func ceilFloat(value float64) float64 {
	truncated := float64(int64(value))
	if value > truncated {
		return truncated + 1
	}
	return truncated
}

// ControlAcceptOptions carries the host control upgrade's optional inputs.
type ControlAcceptOptions struct {
	ConnectionInclusionWatermark *int64
	HostCapabilities             map[string]struct{}
	AssignmentLease              *string
}

// AcceptControl admits one host control socket.
func (r *HostSessionRegistry) AcceptControl(socket Socket, identity authn.RelayTokenClaims, options *ControlAcceptOptions) {
	opts := ControlAcceptOptions{}
	if options != nil {
		opts = *options
	}
	settlePreAuth := r.startPreAuth(socket)
	refuse := func(code int, reason string) {
		settlePreAuth(observability.HostPreAuthOutcomeRefused, observability.HostPreAuthPathBeforeCheck)
		socket.Close(code, reason)
	}
	r.mu.Lock()
	_, idle := r.idleAttempts[identity.RelayHostID]
	r.mu.Unlock()
	if idle {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "idle cutover in progress")
		return
	}
	if len(opts.HostCapabilities) > 0 {
		r.mu.Lock()
		r.hostCapabilities[socket] = opts.HostCapabilities
		r.mu.Unlock()
		socket.OnClose(func(int, string) {
			r.mu.Lock()
			delete(r.hostCapabilities, socket)
			r.mu.Unlock()
		})
	}
	r.mu.Lock()
	draining := r.draining
	r.mu.Unlock()
	if draining {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "relay draining")
		return
	}
	readControlFrame(socket, 2_000, "host hello timeout",
		func(raw []byte, isBinary bool) {
			if isBinary {
				refuse(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "host hello must be text")
				return
			}
			stripped, ok := payload(raw, false, "host-hello")
			if !ok {
				r.recordAuth(false)
				settlePreAuth(observability.HostPreAuthOutcomeRefused, observability.HostPreAuthPathBeforeCheck)
				socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host hello")
				return
			}
			r.guardSessionTask(func() error {
				return r.beginProof(socket, identity, stripped, settlePreAuth, opts)
			}, socket, "host hello proof", func() {
				settlePreAuth(observability.HostPreAuthOutcomeRefused, observability.HostPreAuthPathBeforeCheck)
			})
		},
		func(how string) {
			settlePreAuth(hostPreAuthEnded(how), observability.HostPreAuthPathBeforeCheck)
		},
	)
}

func hostPreAuthEnded(how string) observability.HostPreAuthOutcome {
	if how == "timeout" {
		return observability.HostPreAuthOutcomeRefused
	}
	return observability.HostPreAuthOutcomeAbandoned
}

type settlePreAuth func(outcome observability.HostPreAuthOutcome, path observability.HostPreAuthPath)

func (r *HostSessionRegistry) startPreAuth(socket Socket) settlePreAuth {
	startedAt := r.now()
	var settled atomic.Bool
	return func(outcome observability.HostPreAuthOutcome, path observability.HostPreAuthPath) {
		if !settled.CompareAndSwap(false, true) {
			return
		}
		recorded := outcome
		// A decision made after the host hung up never reached it.
		if socket.ReadyState() != StateOpen {
			recorded = observability.HostPreAuthOutcomeAbandoned
		}
		if r.observer != nil {
			r.observer.RecordHostPreAuth(
				observability.HostPreAuthPath(path),
				observability.HostPreAuthOutcome(recorded),
				float64(nonNegativeMs(r.now()-startedAt)),
			)
		}
	}
}

// guardSessionTask turns a dependency failure into one close instead of a
// process-wide failure.
func (r *HostSessionRegistry) guardSessionTask(
	task func() error,
	socket Socket,
	context string,
	onFailure func(),
) {
	go func() {
		runErr := func() (err error) {
			defer func() {
				if recovered := recover(); recovered != nil {
					err = errors.New("panic")
				}
			}()
			return task()
		}()
		if runErr == nil {
			return
		}
		if onFailure != nil {
			onFailure()
		}
		message := PrintableCloseReasonString(errorMessage(runErr))
		log.Printf("[orca-relay] %s failed: %s", context, message)
		socket.Close(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
	}()
}

func (r *HostSessionRegistry) beginProof(
	socket Socket,
	identity authn.RelayTokenClaims,
	raw []byte,
	settlePreAuth settlePreAuth,
	options ControlAcceptOptions,
) error {
	path := observability.HostPreAuthPathBeforeCheck
	refuse := func(code int, reason string) {
		settlePreAuth(observability.HostPreAuthOutcomeRefused, path)
		r.recordAuth(false)
		socket.Close(code, reason)
	}
	hello, err := relaycontract.ParseHostHello(raw)
	if err != nil {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host hello")
		return nil
	}
	hostPublicKey, ok := decodeCanonicalBase64(hello.HostPublicKeyB64, 32)
	if !ok {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host public key")
		return nil
	}
	if hello.RelayHostID != identity.RelayHostID || relayHostID(hostPublicKey) != identity.RelayHostID {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "host key binding mismatch")
		return nil
	}
	var leaseCheck *assignment.AssignmentLeaseClass
	leaseShadow := r.assignmentLeaseShadow
	if r.cfg.Role == "cell" && leaseShadow != nil {
		leaseCheck = leaseShadow.Check(assignment.AssignmentLeaseShadowCheckInput{
			Lease:       options.AssignmentLease,
			UserID:      identity.Sub,
			RelayHostID: identity.RelayHostID,
			HelloEpoch:  hello.AssignmentEpoch,
		})
	}
	reserveMode := r.reserveMode()
	var reservedBy *string
	admittedFromMemory := false
	if reserveMode {
		booking := r.reserveAdmission.Book().Take(identity.Sub, identity.RelayHostID, hello.AssignmentEpoch)
		if booking != nil {
			reservedBy = &booking.DirectorID
		}
		admittedFromMemory = booking != nil ||
			r.seatedHereAt(identity.Sub, identity.RelayHostID, hello.AssignmentEpoch) ||
			(r.reserveAdmission.TicketEnforce() && func() bool {
				cls, verifyErr := r.reserveAdmission.VerifyLease(LeaseVerifyInput{
					Lease:       options.AssignmentLease,
					UserID:      identity.Sub,
					RelayHostID: identity.RelayHostID,
					HelloEpoch:  hello.AssignmentEpoch,
				})
				return verifyErr == nil && cls == assignment.AssignmentLeaseValid
			}())
		if admittedFromMemory {
			path = observability.HostPreAuthPathReserve
		}
	}
	if reserveMode && !admittedFromMemory && r.reserveAdmission.DatabaseShedding() {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
		return nil
	}
	assignmentReadStartedAt := time.Now()
	assignmentValid := admittedFromMemory
	if !assignmentValid {
		if r.assignments == nil {
			refuse(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
			return nil
		}
		assignmentValid, err = r.assignments.VerifyCellAssignment(context.Background(), assignment.VerifyCellAssignmentInput{
			AssignmentIdentity:       assignment.AssignmentIdentity{UserID: identity.Sub, RelayHostID: identity.RelayHostID},
			CellID:                   r.cfg.CellID,
			AssignmentEpoch:          hello.AssignmentEpoch,
			AllowUnassignedBootstrap: r.cfg.Role == "combined",
		})
		if err != nil {
			refuse(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
			return nil
		}
	}
	// The database answer decides; the lease is only compared with it.
	if leaseShadow != nil && leaseCheck != nil && !admittedFromMemory {
		leaseShadow.Record(*leaseCheck, assignmentValid, elapsedMs(assignmentReadStartedAt))
	}
	if !admittedFromMemory {
		path = observability.HostPreAuthPathDatabase
	}
	if !assignmentValid {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "wrong assignment epoch")
		return nil
	}
	if socket.ReadyState() != StateOpen {
		settlePreAuth(observability.HostPreAuthOutcomeAbandoned, path)
		return nil
	}

	key := r.key(identity.Sub, identity.RelayHostID)
	r.mu.Lock()
	existing := r.sessions[key]
	rebind := isRebindHello(existing, hello.ControlResumeSecret, identity)
	floor := r.generationFloors[key]
	generation := decideGeneration(existing, floor, rebind)
	r.mu.Unlock()

	ephemeralPublicKey, ephemeralSecretKey, boxErr := box.GenerateKey(randReader{})
	if boxErr != nil {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
		return nil
	}
	challengeNonce := randomBytes(24)
	challengeSecret := randomBytes(32)
	challengeID := newUUID()
	issuedAt := r.now()
	expiresAt := issuedAt + 10_000
	var previousGeneration *uint64
	if hello.PreviousGeneration != nil {
		value := uint64(*hello.PreviousGeneration)
		previousGeneration = &value
	}
	transcript, transcriptErr := relaycontract.BuildHostProofTranscript(relaycontract.HostProofTranscriptInput{
		RelayOrigin:             r.cfg.PublicURL,
		RelayEphemeralPublicKey: ephemeralPublicKey[:],
		ChallengeNonce:          challengeNonce,
		ChallengeID:             challengeID,
		IssuedAt:                uint64(issuedAt),
		ExpiresAt:               uint64(expiresAt),
		UserID:                  identity.Sub,
		ProfileID:               identity.Prof,
		OrganizationID:          optionalStringValue(identity.Org),
		RelayHostID:             identity.RelayHostID,
		HostPublicKey:           hostPublicKey,
		AssignmentEpoch:         uint64(hello.AssignmentEpoch),
		PreviousGeneration:      previousGeneration,
		ResumeRequested:         rebind,
	})
	if transcriptErr != nil {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
		return nil
	}
	plaintext, plaintextErr := relaycontract.BuildHostChallengePlaintext(transcript, challengeSecret)
	if plaintextErr != nil {
		refuse(int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
		return nil
	}
	var hostPublicKeyArray [32]byte
	copy(hostPublicKeyArray[:], hostPublicKey)
	var nonceArray [24]byte
	copy(nonceArray[:], challengeNonce)
	ciphertext := box.Seal(nil, plaintext, &nonceArray, &hostPublicKeyArray, ephemeralSecretKey)
	mac := hmac.New(sha256.New, challengeSecret)
	mac.Write(relaycontract.BuildHostProofMacInput(transcript))
	expectedProof := mac.Sum(nil)
	sendJSON(socket, "host-challenge", map[string]any{
		"challengeId":                challengeID,
		"relayEphemeralPublicKeyB64": base64.StdEncoding.EncodeToString(ephemeralPublicKey[:]),
		"nonceB64":                   base64.StdEncoding.EncodeToString(challengeNonce),
		"ciphertextB64":              base64.StdEncoding.EncodeToString(ciphertext),
		"expiresAt":                  expiresAt,
	})
	readControlFrame(socket, 10_000, "host proof timeout",
		func(raw []byte, isBinary bool) {
			var ack relaycontract.HostChallengeAck
			validAck := false
			if !isBinary {
				if stripped, ok := payload(raw, false, "host-challenge-ack"); ok {
					if parsed, parseErr := relaycontract.ParseHostChallengeAck(stripped); parseErr == nil {
						ack = parsed
						validAck = true
					}
				}
			}
			proof, proofOK := decodeCanonicalBase64(ack.ProofB64, 32)
			if !validAck || ack.ChallengeID != challengeID || !proofOK || r.now() > expiresAt ||
				!hmac.Equal(proof, expectedProof) {
				refuse(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host proof")
				return
			}
			settlePreAuth(observability.HostPreAuthOutcomeAdmitted, path)
			r.recordAuth(true)
			var reserved *reservedAdmission
			if admittedFromMemory {
				reserved = &reservedAdmission{reservedBy: reservedBy}
			}
			r.guardSessionTask(func() error {
				return r.activate(
					socket, identity, existing, generation, rebind, hello.AssignmentEpoch,
					hello.AppVersion, options.ConnectionInclusionWatermark, reserved,
				)
			}, socket, "host activation", nil)
		},
		func(how string) {
			settlePreAuth(hostPreAuthEnded(how), path)
		},
	)
	return nil
}

type reservedAdmission struct {
	reservedBy *string
}

type randReader struct{}

func (randReader) Read(buffer []byte) (int, error) {
	source := randomBytes(len(buffer))
	copy(buffer, source)
	return len(buffer), nil
}

func optionalStringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// isRebindHello reports whether this hello resumes an existing control.
func isRebindHello(existing *HostSession, controlResumeSecret *string, identity authn.RelayTokenClaims) bool {
	return existing != nil &&
		controlResumeSecret != nil &&
		*controlResumeSecret == existing.ControlResumeSecret &&
		(existing.State == HostStateOrphaned || existing.State == HostStateActive) &&
		SameHostIdentity(existing.Identity, identity)
}

// decideGeneration keeps a rebind's generation and otherwise advances beyond
// both the live session and the remembered floor.
func decideGeneration(existing *HostSession, floor int64, rebind bool) int64 {
	if rebind {
		return existing.Generation
	}
	return max(existingGeneration(existing), floor) + 1
}

func existingGeneration(session *HostSession) int64 {
	if session == nil {
		return 0
	}
	return session.Generation
}

// readControlFrame reads exactly one control frame with a deadline.
func readControlFrame(
	socket Socket,
	timeoutMs int64,
	timeoutReason string,
	receive func(raw []byte, isBinary bool),
	ended func(how string),
) {
	if socket.ReadyState() != StateOpen {
		ended("closed")
		return
	}
	var once sync.Once
	finish := func() bool {
		selected := false
		once.Do(func() { selected = true })
		return selected
	}
	timer := time.AfterFunc(time.Duration(timeoutMs)*time.Millisecond, func() {
		if finish() {
			ended("timeout")
			socket.Close(int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), timeoutReason)
		}
	})
	socket.OnMessage(func(raw []byte, isBinary bool) {
		if finish() {
			timer.Stop()
			receive(raw, isBinary)
		}
	})
	socket.OnClose(func(int, string) {
		if finish() {
			timer.Stop()
			ended("closed")
		}
	})
}
