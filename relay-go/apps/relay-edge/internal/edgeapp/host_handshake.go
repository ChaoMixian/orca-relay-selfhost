package edgeapp

// Port of cloud/apps/relay-edge/src/host-relay-handshake.ts and the control
// frame dispatch of host-relay-control.ts.

import (
	"crypto/rand"
	"encoding/json"
	"strconv"

	"golang.org/x/crypto/nacl/box"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func (h *HostRelay) onControl(ws *wsConn, messageType int, data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a := h.sockets[ws]
	if a == nil {
		return
	}
	now := nowMs()
	if a.Phase == "active" {
		a.LastPongAt = &now
	}
	if messageType != 1 {
		if a.Phase != "active" {
			h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "binary hello")
		}
		return
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil || object == nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid control JSON")
		return
	}
	frameType := ""
	if rawType, ok := object["type"]; ok {
		if err := json.Unmarshal(rawType, &frameType); err != nil {
			frameType = ""
		}
		delete(object, "type")
	}
	body, err := json.Marshal(object)
	if err != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid control JSON")
		return
	}
	switch a.Phase {
	case "hello":
		h.onHostHelloLocked(ws, a, frameType, body)
		return
	case "checking":
		return
	case "proof":
		h.onHostProofLocked(ws, a, frameType, body)
		return
	}
	if frameType == "pong" {
		if raw, ok := object["t"]; ok {
			if stamp, err := rawInt(raw); err == nil {
				metric(h.env, metricPongRTT, float64(now-stamp), "", nil, "", a.Place)
			}
		}
		return
	}
	if frameType == "keepalive" {
		ws.writeText(relaycontract.RELAY_CLIENT_KEEPALIVE_ACK_FRAME)
		return
	}
	if frameType == "auth-refresh" {
		h.onAuthRefreshLocked(ws, body)
		return
	}
	if frameType == "" {
		return
	}
	h.onCommandLocked(ws, a, frameType, object)
}

func (h *HostRelay) onHostHelloLocked(ws *wsConn, a *ControlAttachment, frameType string, body []byte) {
	hello, err := relaycontract.ParseHostHello(body)
	if frameType != "host-hello" || err != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid host hello")
		return
	}
	hostPublicKey, ok := fromB64(hello.HostPublicKeyB64)
	if !ok || len(hostPublicKey) != 32 {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid host hello")
		return
	}
	keyHostID := sha256B64url(hostPublicKey)
	if len(keyHostID) > 16 {
		keyHostID = keyHostID[:16]
	}
	if hello.RelayHostID != a.Claims.RelayHostID || keyHostID != a.Claims.RelayHostID {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "host key binding mismatch")
		return
	}
	a.Phase = "checking"
	a.Deadline = nowMs() + ASSIGNMENT_CHECK_DEADLINE_MS
	backend, backendErr := h.ensureBackendLocked()
	if backendErr != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
		return
	}
	assignmentValid, verifyErr := backend.VerifyAssignment(a.Claims.UserID, a.Claims.RelayHostID, hello.AssignmentEpoch)
	if verifyErr != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
		return
	}
	if !assignmentValid {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeWrongCell), "wrong assignment epoch")
		return
	}
	current := h.sockets[ws]
	if current == nil || current.K != "control" || current.Phase != "checking" {
		return
	}
	rebind := h.canRebindLocked(ws, current.Claims, hello.PreviousGeneration, hello.ControlResumeSecret)
	issuedAt := nowMs()
	expiresAt := issuedAt + 10_000
	ephemeralPublic, ephemeralSecret, err := box.GenerateKey(rand.Reader)
	if err != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
		return
	}
	nonce := [24]byte{}
	_, _ = rand.Read(nonce[:])
	challengeID := randomUUID()
	secretBytes := make([]byte, 32)
	_, _ = rand.Read(secretBytes)
	var hostKey [32]byte
	copy(hostKey[:], hostPublicKey)
	transcript, err := relaycontract.BuildHostProofTranscript(relaycontract.HostProofTranscriptInput{
		RelayOrigin:             current.Origin,
		RelayEphemeralPublicKey: ephemeralPublic[:],
		ChallengeNonce:          nonce[:],
		ChallengeID:             challengeID,
		IssuedAt:                uint64(issuedAt),
		ExpiresAt:               uint64(expiresAt),
		UserID:                  current.Claims.UserID,
		ProfileID:               current.Claims.ProfileID,
		OrganizationID:          current.Claims.OrganizationID,
		RelayHostID:             current.Claims.RelayHostID,
		HostPublicKey:           hostPublicKey,
		AssignmentEpoch:         uint64(hello.AssignmentEpoch),
		PreviousGeneration:      uint64Pointer(hello.PreviousGeneration),
		ResumeRequested:         rebind,
	})
	if err != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
		return
	}
	plaintext, err := relaycontract.BuildHostChallengePlaintext(transcript, secretBytes)
	if err != nil {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeLimitExceeded), "relay temporarily unavailable")
		return
	}
	ciphertext := box.Seal(nil, plaintext, &nonce, &hostKey, ephemeralSecret)
	current.Phase = "proof"
	current.Deadline = expiresAt
	current.ChallengeID = challengeID
	current.ExpectedProof = b64(hmacSha256(secretBytes, relaycontract.BuildHostProofMacInput(transcript)))
	current.HelloPrevious = hello.PreviousGeneration
	current.HelloSecret = hello.ControlResumeSecret
	current.Rebind = rebind
	h.sendLocked(ws, map[string]any{
		"type":                       "host-challenge",
		"challengeId":                challengeID,
		"relayEphemeralPublicKeyB64": b64(ephemeralPublic[:]),
		"nonceB64":                   b64(nonce[:]),
		"ciphertextB64":              b64(ciphertext),
		"expiresAt":                  expiresAt,
	})
	h.rescheduleLocked()
}

func int64Round(value float64) int64 {
	if value < 0 {
		return int64(value - 0.5)
	}
	return int64(value + 0.5)
}

func randomFloat64() float64 {
	var bytes [8]byte
	_, _ = rand.Read(bytes[:])
	value := uint64(0)
	for _, b := range bytes {
		value = value<<8 | uint64(b)
	}
	return float64(value>>11) / float64(1<<53)
}

func uint64Pointer(value *int64) *uint64 {
	if value == nil {
		return nil
	}
	converted := uint64(*value)
	return &converted
}

func (h *HostRelay) canRebindLocked(ws *wsConn, claims EdgeClaims, previousGeneration *int64, secret *string) bool {
	if secret == nil {
		return false
	}
	stored, err := h.sessionLocked()
	if err != nil || stored == nil {
		return false
	}
	now := nowMs()
	withinGrace := len(h.otherActiveControlsLocked(ws)) > 0
	if stored.OrphanedAt != nil && now-*stored.OrphanedAt <= h.configLocked().OrphanGraceMs {
		withinGrace = true
	}
	if stored.OrphanedAt == nil && now-h.bootAt <= h.configLocked().OrphanGraceMs {
		withinGrace = true
	}
	return withinGrace &&
		stored.UserID == claims.UserID &&
		stored.ProfileID == claims.ProfileID &&
		stored.OrganizationID == claims.OrganizationID &&
		previousGeneration != nil && *previousGeneration == stored.Generation &&
		timingSafeEqualStr(sha256B64url([]byte(*secret)), stored.ResumeSecretHash)
}

func (h *HostRelay) onHostProofLocked(ws *wsConn, a *ControlAttachment, frameType string, body []byte) {
	ack, err := relaycontract.ParseHostChallengeAck(body)
	if frameType != "host-challenge-ack" || err != nil || ack.ChallengeID != a.ChallengeID ||
		nowMs() > a.Deadline || !timingSafeEqualStr(ack.ProofB64, a.ExpectedProof) {
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "invalid host proof")
		return
	}
	now := nowMs()
	stored, _ := h.sessionLocked()
	otherControls := h.otherActiveControlsLocked(ws)
	rebind := a.Rebind && stored != nil && h.canRebindLocked(ws, a.Claims, a.HelloPrevious, a.HelloSecret)
	var generation int64
	var resumeSecret string
	if rebind {
		generation = stored.Generation
		if a.HelloSecret != nil {
			resumeSecret = *a.HelloSecret
		}
		for _, old := range otherControls {
			h.closeControlLocked(old, int(relaycontract.RelayCloseCodePeerDropped), "control rebound")
		}
	} else {
		if stored != nil {
			generation = stored.Generation + 1
		} else {
			generation = 1
		}
		random := make([]byte, 32)
		_, _ = rand.Read(random)
		resumeSecret = b64url(random)
		for _, old := range otherControls {
			h.closeControlLocked(old, int(relaycontract.RelayCloseCodePeerDropped), "replaced by a newer generation")
		}
		h.closeSplicesLocked(func(*Conn) bool { return true }, int(relaycontract.RelayCloseCodePeerDropped), "host control replaced")
	}
	h.saveSessionLocked(&Session{
		Generation:       generation,
		ResumeSecretHash: sha256B64url([]byte(resumeSecret)),
		UserID:           a.Claims.UserID,
		ProfileID:        a.Claims.ProfileID,
		OrganizationID:   a.Claims.OrganizationID,
		OrphanedAt:       nil,
	})
	leaseExpiresAt := now + LEASE_BASE_MS + int64Round((randomFloat64()*2-1)*float64(LEASE_JITTER_MS))
	a.Phase = "active"
	a.ActiveAt = &now
	a.Generation = generation
	a.LastPongAt = &now
	a.LastPingAt = &now
	a.LeaseExpiresAt = &leaseExpiresAt
	a.Deadline = NO_DEADLINE
	_, hasKeepalive := a.Caps[relaycontract.RELAY_HOST_CAPABILITY_CLIENT_KEEPALIVE]
	a.ClientKeepalive = h.configLocked().ClientKeepalive && hasKeepalive
	a.ExpectedProof = ""
	a.HelloPrevious = nil
	a.HelloSecret = nil
	a.Rebind = false
	details := false
	if _, ok := a.Caps[relaycontract.RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS]; ok {
		details = true
	}
	activeConnIDs := []string{}
	pendingConns := []map[string]any{}
	conns, _ := h.connsLocked()
	for connID, conn := range conns {
		if conn.Phase == "active" {
			activeConnIDs = append(activeConnIDs, connID)
		}
		if conn.Phase == "pending" && conn.ConnTicket != "" && conn.Generation == generation {
			entry := map[string]any{"connId": connID, "connTicket": conn.ConnTicket}
			if details {
				entry["kind"] = conn.Reservation.CredentialKind
				entry["relayDeviceId"] = conn.Reservation.RelayDeviceID
			}
			pendingConns = append(pendingConns, entry)
		}
	}
	if len(activeConnIDs) > 8 {
		activeConnIDs = activeConnIDs[:8]
	}
	if len(pendingConns) > 8 {
		pendingConns = pendingConns[:8]
	}
	h.sendLocked(ws, map[string]any{
		"type":                "host-hello-ack",
		"v":                   1,
		"generation":          generation,
		"controlResumeSecret": resumeSecret,
		"leaseExpiresAt":      leaseExpiresAt,
		"activeConnIds":       activeConnIDs,
		"pendingConns":        pendingConns,
	})
	if a.ClientKeepalive {
		h.sendLocked(ws, map[string]any{"type": "keepalive-offer", "v": 1, "intervalMs": h.configLocked().PingIntervalMs})
	}
	label := "new"
	if rebind {
		label = "rebind"
	}
	opened := int64(-1)
	if a.OpenedAt != nil {
		opened = now - *a.OpenedAt
	}
	reason := "legacy"
	if a.ClientKeepalive {
		reason = "keepalive"
	}
	metric(h.env, metricControlActive, 1, label, []float64{float64(opened)}, reason, a.Place)
	var last LastControlClose
	if found, _ := h.db.KVGet(LAST_CONTROL_CLOSE_KEY, &last); found {
		_ = h.db.KVDelete(LAST_CONTROL_CLOSE_KEY)
		metric(h.env, metricReconnectGap, float64((now-last.GoneAt)/1000), strconv.Itoa(last.Code), []float64{float64((last.ClosedAt - last.GoneAt) / 1000)}, reason, a.Place)
	}
	h.rescheduleLocked()
}

func (h *HostRelay) onAuthRefreshLocked(ws *wsConn, body []byte) {
	refresh, err := relaycontract.ParseAuthRefresh(body)
	if err != nil {
		metric(h.env, metricAuthRefresh, 1, "invalid", nil, "", h.placeLocked(ws))
		return
	}
	verified := VerifyRelayJWT(h.env, refresh.RelayJWT)
	current := h.sockets[ws]
	if current == nil || current.K != "control" {
		return
	}
	if !verified.OK && verified.Reason == "keys_unavailable" {
		metric(h.env, metricAuthRefresh, 1, "keys_unavailable", nil, "", current.Place)
		return
	}
	var claims *EdgeClaims
	if verified.OK {
		claims = &verified.Claims
	}
	same := claims != nil &&
		claims.UserID == current.Claims.UserID &&
		claims.ProfileID == current.Claims.ProfileID &&
		claims.OrganizationID == current.Claims.OrganizationID &&
		claims.RelayHostID == current.Claims.RelayHostID
	if !same {
		label := "invalid"
		if claims != nil {
			label = "identity_changed"
		}
		metric(h.env, metricAuthRefresh, 1, label, nil, "", current.Place)
		h.closeControlLocked(ws, int(relaycontract.RelayCloseCodeBadOuterCredential), "refresh identity changed")
		return
	}
	extended := claims.Exp > current.Claims.Exp
	if extended {
		current.Claims = *claims
		now := nowMs()
		current.LastRefreshAt = &now
	}
	label := "unchanged"
	if extended {
		label = "extended"
	}
	metric(h.env, metricAuthRefresh, 1, label, nil, "", current.Place)
	h.rescheduleLocked()
}

func (h *HostRelay) placeLocked(ws *wsConn) string {
	if a := h.sockets[ws]; a != nil {
		return a.Place
	}
	return ""
}

func (h *HostRelay) sendLocked(ws *wsConn, payload map[string]any) {
	ws.sendJSON(payload)
}

func (h *HostRelay) closeControlLocked(ws *wsConn, code int, reason string) {
	place := h.placeLocked(ws)
	metric(h.env, metricRefuse, 1, "control:"+strconv.Itoa(code), nil, reason, place)
	ws.close(code, reason)
}

func (h *HostRelay) onCommandLocked(ws *wsConn, a *ControlAttachment, messageType string, object map[string]json.RawMessage) {
	identity := RelayIdentity{UserID: a.Claims.UserID, RelayHostID: a.Claims.RelayHostID}
	generation := a.Generation
	body, _ := json.Marshal(object)
	reqID := ""
	if raw, ok := object["reqId"]; ok {
		_ = json.Unmarshal(raw, &reqID)
	}
	fail := func(err error) {
		payload := map[string]any{"type": "control-error"}
		if reqID != "" {
			payload["reqId"] = reqID
		}
		payload["code"] = controlErrorCode(err)
		h.sendLocked(ws, payload)
	}
	backend, err := h.ensureBackendLocked()
	if err != nil {
		fail(err)
		return
	}
	now := nowMs()
	switch messageType {
	case "invite-create":
		if !h.authActive(a, now) {
			fail(&RelayStoreError{Code: "authorization_expired"})
			return
		}
		request, err := relaycontract.ParseInviteCreate(body)
		if err != nil {
			fail(err)
			return
		}
		invite, err := backend.CreateInvite(identity, request.RelayDeviceID)
		if err != nil {
			fail(err)
			return
		}
		h.sendLocked(ws, map[string]any{
			"type": "invite-created", "reqId": request.ReqID,
			"inviteToken": invite.InviteToken, "expiresAt": invite.ExpiresAt, "maxAttempts": invite.MaxAttempts,
		})
	case "device-credential-install":
		request, err := relaycontract.ParseDeviceCredentialInstall(body)
		if err != nil {
			fail(err)
			return
		}
		if !h.authActive(a, now) && request.Authorization.Mode == "authenticated-direct" {
			fail(&RelayStoreError{Code: "authorization_expired"})
			return
		}
		if request.Authorization.Mode == "authenticated-direct" {
			if err := backend.RecordDirectAuthorization(identity, request.RelayDeviceID, request.Authorization.DirectAuthID, generation, now+relaycontract.RELAY_PROTOCOL_LIMITS.ResumeConfirmationDeadlineMs); err != nil {
				fail(err)
				return
			}
		}
		input := InstallInput{
			RelayIdentity:           identity,
			RelayDeviceID:           request.RelayDeviceID,
			ReqID:                   request.ReqID,
			NewResumeTokenHash:      request.NewResumeTokenHash,
			ExpectedCurrentHash:     request.ExpectedCurrentHash,
			OwningControlGeneration: generation,
			Authorization: InstallAuthorization{
				Mode:         request.Authorization.Mode,
				BasisConnID:  request.Authorization.BasisConnID,
				DirectAuthID: request.Authorization.DirectAuthID,
			},
		}
		result, err := backend.InstallCredential(input)
		if err != nil {
			fail(err)
			return
		}
		payload := map[string]any{"type": "device-credential-installed"}
		addInstalledFields(payload, result)
		h.sendLocked(ws, payload)
	case "device-credential-install-status":
		request, err := relaycontract.ParseDeviceCredentialInstallStatus(body)
		if err != nil {
			fail(err)
			return
		}
		result, err := backend.InstallStatus(identity, request.RelayDeviceID, request.ReqID)
		if err != nil {
			fail(err)
			return
		}
		payload := map[string]any{"type": "device-credential-install-status-result", "v": 1, "reqId": request.ReqID}
		if result != nil {
			payload["state"] = "committed"
			inner := map[string]any{}
			addInstalledFields(inner, result)
			payload["result"] = inner
		} else {
			payload["state"] = "not-found"
		}
		h.sendLocked(ws, payload)
	case "device-resume-confirm":
		request, err := relaycontract.ParseDeviceResumeConfirm(body)
		if err != nil {
			fail(err)
			return
		}
		result, err := backend.ConfirmResume(identity, request.ReqID, request.BasisConnID, generation)
		if err != nil {
			fail(err)
			return
		}
		payload := map[string]any{"type": "device-resume-confirmed"}
		addConfirmedFields(payload, result)
		h.sendLocked(ws, payload)
	case "device-revoke":
		request, err := relaycontract.ParseDeviceRevoke(body)
		if err != nil {
			fail(err)
			return
		}
		if err := backend.Revoke(identity, request.RelayDeviceID); err != nil {
			fail(err)
			return
		}
		h.sendLocked(ws, map[string]any{"type": "device-revoked", "reqId": request.ReqID})
	default:
		h.sendLocked(ws, map[string]any{"type": "control-error", "code": "unknown_control_message"})
	}
}

func addInstalledFields(payload map[string]any, result *relaycontract.DeviceCredentialInstalled) {
	payload["v"] = result.V
	payload["reqId"] = result.ReqID
	payload["authorizationMode"] = result.AuthorizationMode
	payload["currentVersion"] = result.CurrentVersion
	payload["resumeExpiresAt"] = result.ResumeExpiresAt
	if result.GraceExpiresAt != nil {
		payload["graceExpiresAt"] = *result.GraceExpiresAt
	}
}

func addConfirmedFields(payload map[string]any, result *relaycontract.DeviceResumeConfirmed) {
	payload["v"] = result.V
	payload["reqId"] = result.ReqID
	payload["currentVersion"] = result.CurrentVersion
	payload["acceptedAs"] = result.AcceptedAs
	payload["renewed"] = result.Renewed
	payload["resumeExpiresAt"] = result.ResumeExpiresAt
	if result.GraceExpiresAt != nil {
		payload["graceExpiresAt"] = *result.GraceExpiresAt
	}
}
