package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/nacl/box"
)

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

type pendingConn struct {
	connID     string
	ticket     string
	res        *reservation
	client     *wsConn
	generation uint64
	timer      *time.Timer
}

type hostSession struct {
	identity            *relayClaims
	relayHostID         string
	generation          uint64
	epoch               uint64
	appVersion          string
	controlResumeSecret string
	capabilities        map[string]bool

	control        *wsConn
	state          string
	leaseExpiresAt int64
	lastPong       int64

	active  map[string]bool
	pending map[string]*pendingConn
	splices map[string]func()

	heartbeatStop chan struct{}
	orphanTimer   *time.Timer
}

func sameHostIdentity(a, b *relayClaims) bool {
	return a.Sub == b.Sub && a.Prof == b.Prof && a.Org == b.Org && a.RelayHostID == b.RelayHostID
}

func (r *relay) controlLeaseExpiry() int64 {
	jitter := int64((randFloat()*2 - 1) * controlLeaseJitterMs)
	return nowMs() + controlLeaseMs + jitter
}

var randMu sync.Mutex

// randFloat uses crypto/rand to avoid pulling math/rand state; the lease jitter
// does not need a fast generator.
func randFloat() float64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return float64(v>>11) / float64(1<<53)
}

func (r *relay) acceptControl(conn *wsConn, claims *relayClaims, capabilities map[string]bool) {
	conn.conn.SetReadLimit(maxControlFrameBytes)
	refuse := func(code int, reason string) {
		log.Printf("host hello refused host=%s code=%d reason=%q", formatHostIDForLog(claims.RelayHostID), code, reason)
		conn.closeWith(code, reason)
	}
	messageType, raw, err := conn.readFirst(firstFrameDeadlineMs * time.Millisecond)
	if err != nil || messageType != websocket.TextMessage {
		refuse(closeBadOuterCredential, "host hello must be text")
		return
	}
	typ, _, err := parseType(raw)
	if err != nil || typ != "host-hello" {
		refuse(closeBadOuterCredential, "invalid host hello")
		return
	}
	var hello hostHello
	if err := json.Unmarshal(raw, &hello); err != nil {
		refuse(closeBadOuterCredential, "invalid host hello")
		return
	}
	if hello.V != 1 || len(hello.AppVersion) == 0 || len(hello.AppVersion) > 128 {
		refuse(closeBadOuterCredential, "invalid host hello")
		return
	}
	hostKey, ok := decodeCanonical(hello.HostPublicKeyB64, 32)
	if !ok {
		refuse(closeBadOuterCredential, "invalid host public key")
		return
	}
	if hello.RelayHostID != claims.RelayHostID || relayHostID(hostKey) != claims.RelayHostID {
		refuse(closeBadOuterCredential, "host key binding mismatch")
		return
	}
	valid, err := r.store.VerifyAssignment(claims.Sub, claims.RelayHostID, r.cfg.CellID, hello.AssignmentEpoch, nowMs())
	if err != nil || !valid {
		refuse(closeWrongCell, "wrong assignment epoch")
		return
	}

	key := sessionKey(claims.Sub, claims.RelayHostID)
	r.mu.Lock()
	existing := r.sessions[key]
	rebind := existing != nil &&
		hello.ControlResumeSecret != "" &&
		hello.ControlResumeSecret == existing.controlResumeSecret &&
		(existing.state == "orphaned" || existing.state == "active") &&
		sameHostIdentity(existing.identity, claims)
	generation := uint64(0)
	if rebind {
		generation = existing.generation
	} else {
		floor := r.floors[key]
		generation = floor + 1
		if existing != nil && existing.generation > floor {
			generation = existing.generation + 1
		}
	}
	r.mu.Unlock()

	ephemeralPub, ephemeralPriv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		conn.closeWith(closeLimitExceeded, "relay temporarily unavailable")
		return
	}
	nonceBytes := randomBytes(24)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	challengeSecret := randomBytes(32)
	challengeID := newUUID()
	issuedAt := nowMs()
	expiresAt := issuedAt + 10_000
	var hostPub [32]byte
	copy(hostPub[:], hostKey)

	transcript := buildHostProofTranscript(proofTranscriptInput{
		RelayOrigin:             r.cfg.PublicURL,
		RelayEphemeralPublicKey: ephemeralPub[:],
		ChallengeNonce:          nonce[:],
		ChallengeID:             challengeID,
		IssuedAt:                issuedAt,
		ExpiresAt:               expiresAt,
		UserID:                  claims.Sub,
		ProfileID:               claims.Prof,
		OrganizationID:          claims.Org,
		RelayHostID:             claims.RelayHostID,
		HostPublicKey:           hostKey,
		AssignmentEpoch:         hello.AssignmentEpoch,
		PreviousGeneration:      hello.PreviousGeneration,
		ResumeRequested:         rebind,
	})
	plaintext := buildHostChallengePlaintext(transcript, challengeSecret)
	ciphertext := box.Seal(nil, plaintext, &nonce, &hostPub, ephemeralPriv)
	expectedProof := hostProof(challengeSecret, transcript)

	log.Printf("host challenge issued host=%s epoch=%d", formatHostIDForLog(claims.RelayHostID), hello.AssignmentEpoch)
	if err := conn.sendJSON(hostChallenge{
		Type:                       "host-challenge",
		ChallengeID:                challengeID,
		RelayEphemeralPublicKeyB64: b64std(ephemeralPub[:]),
		NonceB64:                   b64std(nonce[:]),
		CiphertextB64:              b64std(ciphertext),
		ExpiresAt:                  expiresAt,
	}); err != nil {
		conn.closeWith(closeLimitExceeded, "relay temporarily unavailable")
		return
	}

	messageType, raw, err = conn.readFirst(10 * time.Second)
	if err != nil || messageType != websocket.TextMessage {
		refuse(closeBadOuterCredential, "invalid host proof")
		return
	}
	typ, _, err = parseType(raw)
	if err != nil || typ != "host-challenge-ack" {
		refuse(closeBadOuterCredential, "invalid host proof")
		return
	}
	var ack hostChallengeAck
	if err := json.Unmarshal(raw, &ack); err != nil {
		refuse(closeBadOuterCredential, "invalid host proof")
		return
	}
	proof, ok := decodeCanonical(ack.ProofB64, 32)
	if !ok || ack.ChallengeID != challengeID || nowMs() > expiresAt || !hmac.Equal(proof, expectedProof) {
		refuse(closeBadOuterCredential, "invalid host proof")
		return
	}

	r.activate(conn, claims, hello, generation, rebind, capabilities)
}

func (r *relay) activate(conn *wsConn, claims *relayClaims, hello hostHello, generation uint64, rebind bool, capabilities map[string]bool) {
	key := sessionKey(claims.Sub, claims.RelayHostID)
	r.activation.Lock()
	defer r.activation.Unlock()

	r.mu.Lock()
	existing := r.sessions[key]
	if rebind {
		if existing == nil || existing.state == "closed" {
			r.mu.Unlock()
			conn.closeWith(closePeerDropped, "control activation superseded")
			return
		}
		previous := existing.control
		if existing.orphanTimer != nil {
			existing.orphanTimer.Stop()
			existing.orphanTimer = nil
		}
		existing.control = conn
		existing.state = "active"
		existing.identity = claims
		existing.capabilities = capabilities
		existing.epoch = hello.AssignmentEpoch
		existing.appVersion = hello.AppVersion
		existing.leaseExpiresAt = r.controlLeaseExpiry()
		existing.lastPong = nowMs()
		r.mu.Unlock()

		r.sendHelloAck(existing)
		if previous != nil {
			previous.closeWith(closePeerDropped, "control rebound")
		}
		go r.readControlLoop(existing, conn)
		return
	}

	var closeSplices []func()
	var rejectPending []*pendingConn
	if existing != nil {
		existing.state = "closed"
		if existing.heartbeatStop != nil {
			close(existing.heartbeatStop)
			existing.heartbeatStop = nil
		}
		if existing.orphanTimer != nil {
			existing.orphanTimer.Stop()
			existing.orphanTimer = nil
		}
		for _, closeFn := range existing.splices {
			closeSplices = append(closeSplices, closeFn)
		}
		for id, p := range existing.pending {
			delete(r.pendingOwners, id)
			rejectPending = append(rejectPending, p)
		}
		if existing.control != nil {
			existing.control.closeWith(closePeerDropped, "replaced by a newer generation")
		}
	}
	session := &hostSession{
		identity:            claims,
		relayHostID:         claims.RelayHostID,
		generation:          generation,
		epoch:               hello.AssignmentEpoch,
		appVersion:          hello.AppVersion,
		controlResumeSecret: b64url(randomBytes(32)),
		capabilities:        capabilities,
		control:             conn,
		state:               "active",
		leaseExpiresAt:      r.controlLeaseExpiry(),
		lastPong:            nowMs(),
		active:              map[string]bool{},
		pending:             map[string]*pendingConn{},
		splices:             map[string]func(){},
	}
	r.sessions[key] = session
	r.floors[key] = generation
	r.mu.Unlock()

	for _, closeFn := range closeSplices {
		closeFn()
	}
	for _, p := range rejectPending {
		if p.timer != nil {
			p.timer.Stop()
		}
		if p.client != nil {
			p.client.sendJSON(relayHelloFail{Type: "relay-hello", OK: false, Code: closePeerDropped})
			p.client.closeWith(closePeerDropped, "peer connection dropped")
		}
		r.store.FailReservation(p.res)
	}

	log.Printf("host control active host=%s generation=%d epoch=%d app=%q", formatHostIDForLog(claims.RelayHostID), generation, hello.AssignmentEpoch, hello.AppVersion)
	r.sendHelloAck(session)
	go r.readControlLoop(session, conn)
	go r.heartbeatLoop(session)
}

func (r *relay) sendHelloAck(s *hostSession) {
	r.mu.Lock()
	control := s.control
	details := s.capabilities[hostCapabilityPendingConnDetails]
	active := make([]string, 0, len(s.active))
	for id := range s.active {
		active = append(active, id)
	}
	pending := make([]pendingConnView, 0, len(s.pending))
	for _, p := range s.pending {
		view := pendingConnView{ConnID: p.connID, ConnTicket: p.ticket}
		if details {
			view.Kind = p.res.Kind
			view.RelayDeviceID = p.res.RelayDeviceID
		}
		pending = append(pending, view)
	}
	ack := hostHelloAck{
		Type:                "host-hello-ack",
		V:                   1,
		Generation:          s.generation,
		ControlResumeSecret: s.controlResumeSecret,
		LeaseExpiresAt:      s.leaseExpiresAt,
		ActiveConnIDs:       active,
		PendingConns:        pending,
	}
	r.mu.Unlock()
	if control != nil {
		_ = control.sendJSON(ack)
	}
}

func (r *relay) readControlLoop(s *hostSession, conn *wsConn) {
	for {
		messageType, raw, err := conn.conn.ReadMessage()
		if err != nil {
			r.controlGone(s, conn)
			return
		}
		if messageType != websocket.TextMessage {
			continue
		}
		typ, _, err := parseType(raw)
		if err != nil {
			conn.closeWith(closeBadOuterCredential, "invalid control JSON")
			return
		}
		switch typ {
		case "pong":
			r.mu.Lock()
			if s.control == conn {
				s.lastPong = nowMs()
			}
			r.mu.Unlock()
		case "auth-refresh":
			var msg authRefresh
			if err := json.Unmarshal(raw, &msg); err != nil || msg.RelayJWT == "" {
				continue
			}
			refreshed, err := r.verifier.Verify(msg.RelayJWT)
			if err != nil || !sameHostIdentity(s.identity, refreshed) {
				conn.closeWith(closeBadOuterCredential, "refresh identity changed")
				return
			}
			r.mu.Lock()
			if refreshed.Exp > s.identity.Exp {
				s.identity = refreshed
			}
			r.mu.Unlock()
		case "invite-create":
			r.handleInviteCreate(s, conn, raw)
		case "device-credential-install":
			r.handleDeviceCredentialInstall(s, raw)
		case "device-credential-install-status":
			r.handleInstallStatus(s, raw)
		case "device-resume-confirm":
			r.handleResumeConfirm(s, raw)
		case "device-revoke":
			r.handleDeviceRevoke(s, raw)
		default:
			r.sendControlError(conn, "", "unknown_control_message")
		}
	}
}

func (r *relay) sendControlError(conn *wsConn, reqID, code string) {
	if conn == nil {
		return
	}
	_ = conn.sendJSON(controlError{Type: "control-error", ReqID: reqID, Code: code})
}

func (r *relay) heartbeatLoop(s *hostSession) {
	ticker := time.NewTicker(controlPingIntervalMs * time.Millisecond)
	defer ticker.Stop()
	stop := make(chan struct{})
	r.mu.Lock()
	s.heartbeatStop = stop
	r.mu.Unlock()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		key := sessionKey(s.identity.Sub, s.relayHostID)
		r.mu.Lock()
		if r.sessions[key] != s || s.state == "closed" {
			r.mu.Unlock()
			return
		}
		control := s.control
		lastPong := s.lastPong
		lease := s.leaseExpiresAt
		exp := s.identity.Exp
		r.mu.Unlock()
		if control == nil {
			continue
		}
		now := nowMs()
		if now-lastPong > controlSilenceMs {
			control.closeWith(closePeerDropped, "control silence timeout")
			return
		}
		if now > exp*1000+expiredAuthGraceMs {
			control.closeWith(closeBadOuterCredential, "relay authorization expired")
			return
		}
		if now > lease {
			_ = control.sendJSON(drainMessage{Type: "drain", GraceMs: 0, Recovery: "resolve-director"})
			control.closeWith(closeDraining, "control lease expired")
			return
		}
		_ = control.sendJSON(pingMessage{Type: "ping", T: now})
	}
}

func (r *relay) controlGone(s *hostSession, conn *wsConn) {
	key := sessionKey(s.identity.Sub, s.relayHostID)
	r.mu.Lock()
	if r.sessions[key] != s || s.control != conn {
		r.mu.Unlock()
		return
	}
	s.control = nil
	s.state = "orphaned"
	s.orphanTimer = time.AfterFunc(orphanGraceMs*time.Millisecond, func() {
		r.expireOrphan(s)
	})
	r.mu.Unlock()
}

func (r *relay) expireOrphan(s *hostSession) {
	key := sessionKey(s.identity.Sub, s.relayHostID)
	r.mu.Lock()
	if r.sessions[key] != s || s.state != "orphaned" || s.control != nil {
		r.mu.Unlock()
		return
	}
	s.state = "closed"
	if s.heartbeatStop != nil {
		close(s.heartbeatStop)
		s.heartbeatStop = nil
	}
	delete(r.sessions, key)
	splices := make([]func(), 0, len(s.splices))
	for _, closeFn := range s.splices {
		splices = append(splices, closeFn)
	}
	pending := make([]*pendingConn, 0, len(s.pending))
	for id, p := range s.pending {
		delete(r.pendingOwners, id)
		pending = append(pending, p)
	}
	r.mu.Unlock()

	for _, closeFn := range splices {
		closeFn()
	}
	for _, p := range pending {
		if p.timer != nil {
			p.timer.Stop()
		}
		if p.client != nil {
			_ = p.client.sendJSON(relayHelloFail{Type: "relay-hello", OK: false, Code: closePeerDropped})
			p.client.closeWith(closePeerDropped, "peer connection dropped")
		}
		r.store.FailReservation(p.res)
	}
}

// ---- control commands -------------------------------------------------------

func (r *relay) handleInviteCreate(s *hostSession, conn *wsConn, raw []byte) {
	var msg inviteCreate
	if err := json.Unmarshal(raw, &msg); err != nil || msg.ReqID == "" || len(msg.ReqID) > 128 ||
		msg.RelayDeviceID == "" || len(msg.RelayDeviceID) > 128 {
		r.sendControlError(conn, msg.ReqID, "invalid_request")
		return
	}
	r.mu.Lock()
	state := s.state
	r.mu.Unlock()
	if state != "active" {
		r.sendControlError(conn, msg.ReqID, "authorization_expired")
		return
	}
	token, inv, err := r.store.CreateInvite(s.identity.Sub, s.relayHostID, msg.RelayDeviceID, nowMs())
	if err != nil || inv == nil {
		r.sendControlError(conn, msg.ReqID, "invite_mint_rate_limited")
		return
	}
	_ = conn.sendJSON(inviteCreated{
		Type:        "invite-created",
		ReqID:       msg.ReqID,
		InviteToken: token,
		ExpiresAt:   inv.ExpiresAt,
		MaxAttempts: inv.MaxAttempts,
	})
}

func (r *relay) handleDeviceCredentialInstall(s *hostSession, raw []byte) {
	var msg deviceCredentialInstall
	r.mu.Lock()
	conn := s.control
	state := s.state
	generation := s.generation
	r.mu.Unlock()
	if err := json.Unmarshal(raw, &msg); err != nil || msg.V != 1 || msg.ReqID == "" ||
		msg.RelayDeviceID == "" {
		r.sendControlError(conn, "", "invalid_request")
		return
	}
	if conn == nil {
		return
	}
	if state != "active" && msg.Authorization.Mode == "authenticated-direct" {
		r.sendControlError(conn, msg.ReqID, "authorization_expired")
		return
	}
	result, code := r.store.InstallCredential(s.identity.Sub, s.relayHostID, msg, generation, nowMs())
	if code != "" || result == nil {
		r.sendControlError(conn, msg.ReqID, code)
		return
	}
	_ = conn.sendJSON(deviceCredentialInstalled{
		Type:              "device-credential-installed",
		V:                 result.V,
		ReqID:             result.ReqID,
		AuthorizationMode: result.AuthorizationMode,
		CurrentVersion:    result.CurrentVersion,
		ResumeExpiresAt:   result.ResumeExpiresAt,
		GraceExpiresAt:    result.GraceExpiresAt,
	})
}

func (r *relay) handleInstallStatus(s *hostSession, raw []byte) {
	var msg deviceCredentialInstallStatus
	r.mu.Lock()
	conn := s.control
	r.mu.Unlock()
	if err := json.Unmarshal(raw, &msg); err != nil || msg.V != 1 {
		r.sendControlError(conn, "", "invalid_request")
		return
	}
	if conn == nil {
		return
	}
	result := r.store.InstallStatus(s.identity.Sub, s.relayHostID, msg.RelayDeviceID, msg.ReqID)
	if result == nil {
		_ = conn.sendJSON(deviceCredentialInstallStatusResult{
			Type: "device-credential-install-status-result", V: 1, ReqID: msg.ReqID, State: "not-found",
		})
		return
	}
	_ = conn.sendJSON(deviceCredentialInstallStatusResult{
		Type:  "device-credential-install-status-result",
		V:     1,
		ReqID: msg.ReqID,
		State: "committed",
		Result: &deviceCredentialInstalled{
			Type:              "device-credential-installed",
			V:                 result.V,
			ReqID:             result.ReqID,
			AuthorizationMode: result.AuthorizationMode,
			CurrentVersion:    result.CurrentVersion,
			ResumeExpiresAt:   result.ResumeExpiresAt,
			GraceExpiresAt:    result.GraceExpiresAt,
		},
	})
}

func (r *relay) handleResumeConfirm(s *hostSession, raw []byte) {
	var msg deviceResumeConfirm
	r.mu.Lock()
	conn := s.control
	generation := s.generation
	r.mu.Unlock()
	if err := json.Unmarshal(raw, &msg); err != nil || msg.V != 1 || msg.ReqID == "" {
		r.sendControlError(conn, "", "invalid_request")
		return
	}
	if conn == nil {
		return
	}
	result, code := r.store.ConfirmResume(s.identity.Sub, s.relayHostID, msg.ReqID, msg.BasisConnID, generation, nowMs())
	if code != "" || result == nil {
		r.sendControlError(conn, msg.ReqID, code)
		return
	}
	_ = conn.sendJSON(deviceResumeConfirmed{
		Type:            "device-resume-confirmed",
		V:               result.V,
		ReqID:           result.ReqID,
		CurrentVersion:  result.CurrentVersion,
		AcceptedAs:      result.AcceptedAs,
		Renewed:         result.Renewed,
		ResumeExpiresAt: result.ResumeExpiresAt,
		GraceExpiresAt:  result.GraceExpiresAt,
	})
}

func (r *relay) handleDeviceRevoke(s *hostSession, raw []byte) {
	var msg deviceRevoke
	r.mu.Lock()
	conn := s.control
	r.mu.Unlock()
	if err := json.Unmarshal(raw, &msg); err != nil || msg.ReqID == "" || msg.RelayDeviceID == "" {
		r.sendControlError(conn, "", "invalid_request")
		return
	}
	if conn == nil {
		return
	}
	r.store.RevokeDevice(s.identity.Sub, s.relayHostID, msg.RelayDeviceID)
	_ = conn.sendJSON(deviceRevoked{Type: "device-revoked", ReqID: msg.ReqID})
}
