package main

import (
	"encoding/json"
	"log"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

func (r *relay) rejectClient(client *wsConn, code int, reason string) {
	_ = client.sendJSON(relayHelloFail{Type: "relay-hello", OK: false, Code: code})
	client.closeWith(code, reason)
}

func (r *relay) rejectPhone(hostID string, client *wsConn, code int, reason string) {
	log.Printf("phone rejected host=%s code=%d reason=%q", formatHostIDForLog(hostID), code, reason)
	r.rejectClient(client, code, reason)
}

func (r *relay) acceptPhone(client *wsConn, hostID string) {
	messageType, raw, err := client.readFirst(firstFrameDeadlineMs * time.Millisecond)
	if err != nil || messageType != websocket.TextMessage {
		r.rejectPhone(hostID, client, closeBadOuterCredential, "invalid relay auth")
		return
	}
	typ, _, err := parseType(raw)
	if err != nil || typ != "relay-auth" {
		r.rejectPhone(hostID, client, closeBadOuterCredential, "invalid relay auth")
		return
	}
	var auth relayAuth
	if err := json.Unmarshal(raw, &auth); err != nil || auth.V != 1 || auth.Mode != "connect" {
		r.rejectPhone(hostID, client, closeBadOuterCredential, "invalid relay auth")
		return
	}
	if _, ok := decodeRawURL32(auth.Credential); !ok {
		r.rejectPhone(hostID, client, closeBadOuterCredential, "invalid relay auth")
		return
	}

	res, err := r.store.ReserveCredential(hostID, auth.Credential, nowMs())
	if err != nil || res == nil {
		r.rejectPhone(hostID, client, closeBadOuterCredential, "invalid relay auth")
		return
	}

	key := sessionKey(res.UserID, hostID)
	r.mu.Lock()
	session := r.sessions[key]
	if session == nil || session.state != "active" || session.control == nil {
		r.mu.Unlock()
		r.store.FailReservation(res)
		r.rejectPhone(hostID, client, closeHostOffline, "host offline")
		return
	}
	if len(session.active)+len(session.pending) >= maxConnsPerHost {
		r.mu.Unlock()
		r.store.FailReservation(res)
		r.rejectPhone(hostID, client, closeLimitExceeded, "connection limit exceeded")
		return
	}
	control := session.control
	connID := newUUID()
	ticket := b64url(randomBytes(32))
	pending := &pendingConn{
		connID:     connID,
		ticket:     ticket,
		res:        res,
		client:     client,
		generation: session.generation,
	}
	session.pending[connID] = pending
	r.pendingOwners[connID] = session
	pending.timer = time.AfterFunc(attachDeadlineMs*time.Millisecond, func() {
		r.attachTimeout(session, connID)
	})
	r.mu.Unlock()

	log.Printf("phone admitted host=%s kind=%s conn=%s", formatHostIDForLog(hostID), res.Kind, connID)
	if err := control.sendJSON(connectionOpen{
		Type:             "conn-open",
		ConnID:           connID,
		ConnTicket:       ticket,
		Kind:             res.Kind,
		RelayDeviceID:    res.RelayDeviceID,
		AttachDeadlineMs: attachDeadlineMs,
	}); err != nil {
		r.dropPending(session, connID)
		r.store.FailReservation(res)
		r.rejectPhone(hostID, client, closeHostOffline, "host offline")
	}
}

func (r *relay) dropPending(session *hostSession, connID string) *pendingConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := session.pending[connID]
	if p == nil {
		return nil
	}
	delete(session.pending, connID)
	if r.pendingOwners[connID] == session {
		delete(r.pendingOwners, connID)
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	return p
}

func (r *relay) attachTimeout(session *hostSession, connID string) {
	p := r.dropPending(session, connID)
	if p == nil {
		return
	}
	r.store.FailReservation(p.res)
	log.Printf("phone attach timeout host=%s conn=%s", formatHostIDForLog(p.res.RelayHostID), connID)
	if p.client != nil {
		_ = p.client.sendJSON(relayHelloFail{Type: "relay-hello", OK: false, Code: closeHostOffline})
		p.client.closeWith(closeHostOffline, "attach-timeout")
	}
}

func (r *relay) acceptHostData(conn *wsConn, connID string) {
	messageType, raw, err := conn.readFirst(firstFrameDeadlineMs * time.Millisecond)
	if err != nil || messageType != websocket.TextMessage {
		conn.closeWith(closeBadOuterCredential, "invalid host data auth")
		return
	}
	typ, _, err := parseType(raw)
	if err != nil || typ != "host-data-auth" {
		conn.closeWith(closeBadOuterCredential, "invalid host data auth")
		return
	}
	var auth hostDataAuth
	if err := json.Unmarshal(raw, &auth); err != nil || auth.V != 1 {
		conn.closeWith(closeBadOuterCredential, "invalid host data auth")
		return
	}

	r.mu.Lock()
	session := r.pendingOwners[connID]
	if session == nil {
		r.mu.Unlock()
		conn.closeWith(closeBadOuterCredential, "invalid host data ticket")
		return
	}
	p := session.pending[connID]
	valid := p != nil && p.ticket == auth.ConnTicket && session.generation == auth.Generation &&
		(session.state == "active" || session.state == "drain-only")
	if !valid {
		r.mu.Unlock()
		conn.closeWith(closeBadOuterCredential, "invalid host data ticket")
		return
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	delete(session.pending, connID)
	if r.pendingOwners[connID] == session {
		delete(r.pendingOwners, connID)
	}
	session.active[connID] = true
	client := p.client
	r.mu.Unlock()

	b := &basis{
		BasisConnID:   connID,
		UserID:        p.res.UserID,
		RelayHostID:   p.res.RelayHostID,
		RelayDeviceID: p.res.RelayDeviceID,
		Generation:    session.generation,
		Kind:          p.res.Kind,
		Active:        true,
	}
	if p.res.Kind == "invite" {
		b.InviteHash = p.res.TokenHash
		b.Deadline = p.res.LeaseExpiresAt
	} else {
		b.AcceptedVersion = p.res.AcceptedVersion
		b.AcceptedAs = p.res.AcceptedAs
		b.Deadline = nowMs() + resumeConfirmMs
	}
	if err := r.store.RecordBasis(b); err != nil {
		r.mu.Lock()
		delete(session.active, connID)
		r.mu.Unlock()
		r.store.FailReservation(p.res)
		if client != nil {
			r.rejectClient(client, closeLimitExceeded, "relay temporarily unavailable")
		}
		conn.closeWith(closeLimitExceeded, "basis persistence failed")
		return
	}

	closeFn := r.wireSplice(session, connID, client, conn)
	r.mu.Lock()
	session.splices[connID] = closeFn
	r.mu.Unlock()

	if client == nil || client.closed.Load() {
		closeFn()
		return
	}
	hello := relayHelloOK{
		Type:           "relay-hello",
		OK:             true,
		CredentialKind: p.res.Kind,
		LeaseExpiresAt: p.res.LeaseExpiresAt,
	}
	if p.res.Kind == "resume" {
		hello.AcceptedCredentialVersion = p.res.AcceptedVersion
		hello.AcceptedAs = p.res.AcceptedAs
		hello.ResumeExpiresAt = p.res.ResumeExpiresAt
		hello.GraceExpiresAt = p.res.GraceExpiresAt
	}
	log.Printf("phone splice active host=%s kind=%s conn=%s", formatHostIDForLog(p.res.RelayHostID), p.res.Kind, connID)
	if err := client.sendJSON(hello); err != nil {
		closeFn()
	}
}

// wireSplice forwards opaque frames in both directions until either side closes.
func (r *relay) wireSplice(session *hostSession, connID string, client, host *wsConn) func() {
	var once sync.Once
	close := func() {
		once.Do(func() {
			if client != nil {
				client.closeWith(closePeerDropped, "peer connection dropped")
			}
			host.closeWith(closePeerDropped, "peer connection dropped")
			r.mu.Lock()
			delete(session.active, connID)
			delete(session.splices, connID)
			r.mu.Unlock()
			r.store.CloseBasis(connID)
		})
	}
	forward := func(src, dst *wsConn) {
		for {
			messageType, data, err := src.conn.ReadMessage()
			if err != nil {
				close()
				return
			}
			if err := dst.write(messageType, data); err != nil {
				close()
				return
			}
		}
	}
	go forward(client, host)
	go forward(host, client)
	return close
}
