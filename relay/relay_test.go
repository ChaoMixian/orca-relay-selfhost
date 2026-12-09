package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/nacl/box"
)

type testRelay struct {
	cfg      *Config
	server   *httptest.Server
	relay    *relay
	priv     *ecdsa.PrivateKey
	kid      string
	stores   *store
	jwksSrv  *httptest.Server
	httpBase string
	wsBase   string
}

func newTestRelay(t *testing.T) *testRelay {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kid := "test-key"
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"keys": []any{map[string]any{
				"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
				"x": base64.RawURLEncoding.EncodeToString(priv.X.FillBytes(make([]byte, 32))),
				"y": base64.RawURLEncoding.EncodeToString(priv.Y.FillBytes(make([]byte, 32))),
			}},
		})
	}))
	cfg := &Config{
		ListenAddr:           "127.0.0.1:0",
		PublicURL:            "https://relay.test",
		CellURL:              "https://relay.test",
		AuthIssuer:           "https://auth.test",
		AuthAudience:         "orca-relay",
		JWKSURL:              jwks.URL,
		AssignmentSigningKey: strings.Repeat("s", 48),
		Role:                 "combined",
		CellID:               "combined",
		Region:               "us-central1",
		DataDir:              t.TempDir(),
	}
	st, err := openStore(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	verifier := newTokenVerifier(cfg.JWKSURL, cfg.AuthIssuer, cfg.AuthAudience)
	if err := verifier.Warm(); err != nil {
		t.Fatal(err)
	}
	r := newRelay(cfg, st, verifier)
	srv := httptest.NewServer(r.handler())
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	t.Cleanup(func() {
		srv.Close()
		jwks.Close()
	})
	return &testRelay{cfg: cfg, server: srv, relay: r, priv: priv, kid: kid, stores: st, jwksSrv: jwks, httpBase: srv.URL, wsBase: wsBase}
}

func (tr *testRelay) token(t *testing.T, userID, hostID string) string {
	t.Helper()
	header := map[string]any{"alg": "ES256", "kid": tr.kid, "typ": "JWT"}
	now := time.Now().Unix()
	payload := map[string]any{
		"sub": userID, "prof": "prof-1", "org": "org-1", "relayHostId": hostID,
		"purpose": "host-control", "iss": tr.cfg.AuthIssuer, "aud": "orca-relay",
		"iat": now, "exp": now + 300,
	}
	h, _ := json.Marshal(header)
	p, _ := json.Marshal(payload)
	input := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, tr.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

type testHost struct {
	pub         []byte
	priv        *[32]byte
	hostID      string
	control     *websocket.Conn
	controlGen  uint64
	epoch       uint64
	inviteToken string
	connOpens   chan connectionOpen
	messages    chan []byte
}

func dialWS(t *testing.T, url string, header http.Header) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.DefaultDialer.Dial(url, header)
	if err != nil {
		t.Fatalf("dial %s: %v", url, err)
	}
	return conn
}

func readJSON(t *testing.T, conn *websocket.Conn, out any) []byte {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s: %v", raw, err)
		}
	}
	return raw
}

func (tr *testRelay) assign(t *testing.T, token, hostID string) assignmentResponse {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"v": 1, "relayHostId": hostID})
	req, _ := http.NewRequest(http.MethodPost, tr.httpBase+"/v1/assign", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("assign status %d", resp.StatusCode)
	}
	var out assignmentResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (tr *testRelay) startHost(t *testing.T, userID string) *testHost {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostID := relayHostID(pub[:])
	token := tr.token(t, userID, hostID)
	assigned := tr.assign(t, token, hostID)
	h := &testHost{pub: pub[:], priv: priv, hostID: hostID, epoch: assigned.AssignmentEpoch, connOpens: make(chan connectionOpen, 8), messages: make(chan []byte, 16)}

	header := http.Header{"Authorization": []string{"Bearer " + token}, "x-orca-host-capabilities": []string{"pending-conn-details"}}
	h.control = dialWS(t, tr.wsBase+"/v1/host/control", header)

	hello := map[string]any{
		"type": "host-hello", "v": 1, "relayHostId": hostID,
		"assignmentEpoch":  assigned.AssignmentEpoch,
		"hostPublicKeyB64": base64.StdEncoding.EncodeToString(pub[:]),
		"appVersion":       "test/1.0",
	}
	if err := h.control.WriteJSON(hello); err != nil {
		t.Fatal(err)
	}
	var challenge hostChallenge
	readJSON(t, h.control, &challenge)

	eph, err := base64.StdEncoding.DecodeString(challenge.RelayEphemeralPublicKeyB64)
	if err != nil || len(eph) != 32 {
		t.Fatalf("bad ephemeral key: %v", err)
	}
	nonceBytes, err := base64.StdEncoding.DecodeString(challenge.NonceB64)
	if err != nil || len(nonceBytes) != 24 {
		t.Fatalf("bad nonce: %v", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(challenge.CiphertextB64)
	if err != nil {
		t.Fatal(err)
	}
	var ephKey [32]byte
	copy(ephKey[:], eph)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	plaintext, ok := box.Open(nil, ciphertext, &nonce, &ephKey, priv)
	if !ok {
		t.Fatal("host could not open challenge")
	}
	prefix := []byte("orca-relay-host-challenge/v1\x00")
	if !bytes.HasPrefix(plaintext, prefix) || len(plaintext) < len(prefix)+4+32 {
		t.Fatal("bad challenge plaintext")
	}
	rest := plaintext[len(prefix):]
	transcriptLen := int(rest[0])<<24 | int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
	transcript := rest[4 : 4+transcriptLen]
	secret := rest[4+transcriptLen:]
	mac := hmac.New(sha256.New, secret)
	mac.Write(append([]byte("orca-relay-host-proof/v1\x00ack\x00"), transcript...))
	proof := mac.Sum(nil)

	if err := h.control.WriteJSON(map[string]any{
		"type": "host-challenge-ack", "challengeId": challenge.ChallengeID,
		"proofB64": base64.StdEncoding.EncodeToString(proof),
	}); err != nil {
		t.Fatal(err)
	}
	var ack hostHelloAck
	readJSON(t, h.control, &ack)
	if ack.Generation == 0 || ack.ControlResumeSecret == "" {
		t.Fatalf("bad hello ack: %+v", ack)
	}
	h.controlGen = ack.Generation

	go func() {
		for {
			_ = h.control.SetReadDeadline(time.Now().Add(120 * time.Second))
			if _, raw, err := h.control.ReadMessage(); err == nil {
				var envelope struct {
					Type string `json:"type"`
				}
				_ = json.Unmarshal(raw, &envelope)
				if envelope.Type == "conn-open" {
					var open connectionOpen
					if json.Unmarshal(raw, &open) == nil {
						h.connOpens <- open
					}
					continue
				}
				h.messages <- raw
			} else {
				close(h.messages)
				return
			}
		}
	}()
	return h
}

func (h *testHost) createInvite(t *testing.T, reqID, deviceID string) inviteCreated {
	t.Helper()
	if err := h.control.WriteJSON(map[string]any{"type": "invite-create", "reqId": reqID, "relayDeviceId": deviceID}); err != nil {
		t.Fatal(err)
	}
	return readControl[inviteCreated](t, h, "invite-created")
}

func readControl[T any](t *testing.T, h *testHost, wantType string) T {
	t.Helper()
	var zero T
	deadline := time.After(5 * time.Second)
	for {
		select {
		case raw, ok := <-h.messages:
			if !ok {
				t.Fatalf("control socket closed while waiting for %s", wantType)
			}
			var envelope struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(raw, &envelope) != nil {
				continue
			}
			if envelope.Type != wantType {
				continue
			}
			var out T
			if err := json.Unmarshal(raw, &out); err != nil {
				t.Fatalf("decode %s: %v", wantType, err)
			}
			return out
		case <-deadline:
			t.Fatalf("timeout waiting for %s", wantType)
			return zero
		}
	}
}

func waitConnOpen(t *testing.T, h *testHost) connectionOpen {
	t.Helper()
	select {
	case open := <-h.connOpens:
		return open
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for conn-open")
		return connectionOpen{}
	}
}

func attachHostData(t *testing.T, tr *testRelay, h *testHost, open connectionOpen) *websocket.Conn {
	t.Helper()
	conn := dialWS(t, tr.wsBase+"/v1/host/data/"+open.ConnID, nil)
	if err := conn.WriteJSON(map[string]any{
		"type": "host-data-auth", "v": 1, "connTicket": open.ConnTicket, "generation": h.controlGen,
	}); err != nil {
		t.Fatal(err)
	}
	return conn
}

func connectPhone(t *testing.T, tr *testRelay, hostID, credential string) *websocket.Conn {
	t.Helper()
	conn := dialWS(t, tr.wsBase+"/v1/connect/"+hostID, nil)
	if err := conn.WriteJSON(map[string]any{"type": "relay-auth", "v": 1, "mode": "connect", "credential": credential}); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestHostPhoneInviteAndResume(t *testing.T) {
	tr := newTestRelay(t)
	h := tr.startHost(t, "user-1")
	inv := h.createInvite(t, "req-1", "device-1")

	phone := connectPhone(t, tr, h.hostID, inv.InviteToken)
	open := waitConnOpen(t, h)
	if open.Kind != "invite" || open.RelayDeviceID != "device-1" {
		t.Fatalf("unexpected conn-open: %+v", open)
	}
	hostData := attachHostData(t, tr, h, open)
	var hello relayHelloOK
	readJSON(t, phone, &hello)
	if !hello.OK || hello.CredentialKind != "invite" {
		t.Fatalf("unexpected relay-hello: %+v", hello)
	}

	// Opaque frames both ways, preserving text/binary.
	if err := phone.WriteMessage(websocket.TextMessage, []byte("phone-frame")); err != nil {
		t.Fatal(err)
	}
	_ = hostData.SetReadDeadline(time.Now().Add(5 * time.Second))
	mt, payload, err := hostData.ReadMessage()
	if err != nil || mt != websocket.TextMessage || string(payload) != "phone-frame" {
		t.Fatalf("host did not receive phone frame: %v %q", err, payload)
	}
	if err := hostData.WriteMessage(websocket.BinaryMessage, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatal(err)
	}
	_ = phone.SetReadDeadline(time.Now().Add(5 * time.Second))
	mt, payload, err = phone.ReadMessage()
	if err != nil || mt != websocket.BinaryMessage || !bytes.Equal(payload, []byte{1, 2, 3}) {
		t.Fatalf("phone did not receive host frame: %v %v", err, payload)
	}

	// Install a resume credential on the invite basis.
	resumeToken := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	install := map[string]any{
		"type": "device-credential-install", "v": 1, "reqId": "install-1",
		"relayDeviceId": "device-1", "newResumeTokenHash": hashCredential(resumeToken),
		"authorization": map[string]any{"mode": "relay-basis", "basisConnId": open.ConnID},
	}
	if err := h.control.WriteJSON(install); err != nil {
		t.Fatal(err)
	}
	installed := readControl[deviceCredentialInstalled](t, h, "device-credential-installed")
	if installed.Type != "device-credential-installed" || installed.CurrentVersion != 1 {
		t.Fatalf("unexpected install result: %+v", installed)
	}

	phone.Close()
	hostData.Close()
	time.Sleep(100 * time.Millisecond)

	// A rotate install authorized by the host's authenticated control
	// (authenticated-direct) must also be accepted.
	directToken := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	directInstall := map[string]any{
		"type": "device-credential-install", "v": 1, "reqId": "install-direct-1",
		"relayDeviceId": "device-1", "newResumeTokenHash": hashCredential(directToken),
		"authorization": map[string]any{"mode": "authenticated-direct", "directAuthId": "direct-1"},
	}
	if err := h.control.WriteJSON(directInstall); err != nil {
		t.Fatal(err)
	}
	directInstalled := readControl[deviceCredentialInstalled](t, h, "device-credential-installed")
	if directInstalled.Type != "device-credential-installed" || directInstalled.CurrentVersion != 2 {
		t.Fatalf("unexpected direct install result: %+v", directInstalled)
	}
	resumeToken = directToken

	// Resume using the installed credential.
	phone2 := connectPhone(t, tr, h.hostID, resumeToken)
	open2 := waitConnOpen(t, h)
	if open2.Kind != "resume" {
		t.Fatalf("expected resume conn-open, got %+v", open2)
	}
	hostData2 := attachHostData(t, tr, h, open2)
	_ = hostData2.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hello2 relayHelloOK
	readJSON(t, phone2, &hello2)
	if !hello2.OK || hello2.CredentialKind != "resume" || hello2.AcceptedCredentialVersion != 2 {
		t.Fatalf("unexpected resume hello: %+v", hello2)
	}

	if err := hostData2.WriteMessage(websocket.BinaryMessage, []byte{0x09}); err != nil {
		t.Fatal(err)
	}
	_ = phone2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if mt, payload, err := phone2.ReadMessage(); err != nil || mt != websocket.BinaryMessage || !bytes.Equal(payload, []byte{9}) {
		t.Fatalf("resume splice failed: %v %v", err, payload)
	}
	if err := h.control.WriteJSON(map[string]any{
		"type": "device-resume-confirm", "v": 1, "reqId": "confirm-1", "basisConnId": open2.ConnID,
	}); err != nil {
		t.Fatal(err)
	}
	confirmed := readControl[deviceResumeConfirmed](t, h, "device-resume-confirmed")
	if confirmed.Type != "device-resume-confirmed" || !confirmed.Renewed {
		t.Fatalf("unexpected confirm result: %+v", confirmed)
	}

	// /v1/resolve answers with this cell for the resume credential.
	body, _ := json.Marshal(map[string]any{"v": 1, "relayHostId": h.hostID, "resumeToken": resumeToken})
	resp, err := http.Post(tr.httpBase+"/v1/resolve", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("resolve status %d", resp.StatusCode)
	}
	var resolved struct {
		CellURL string `json:"cellUrl"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&resolved)
	if resolved.CellURL != tr.cfg.CellURL {
		t.Fatalf("unexpected resolve cell %q", resolved.CellURL)
	}
}

func TestHealthAndAdminBlocked(t *testing.T) {
	tr := newTestRelay(t)
	for _, path := range []string{"/health", "/ready"} {
		resp, err := http.Get(tr.httpBase + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%s status %d", path, resp.StatusCode)
		}
	}
	resp, err := http.Get(tr.httpBase + "/v1/admin/drain")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("admin must be hidden, got %d", resp.StatusCode)
	}
}
