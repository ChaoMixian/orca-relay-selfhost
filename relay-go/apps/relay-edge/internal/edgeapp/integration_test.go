package edgeapp

import (
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/nacl/box"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type testHost struct {
	relayHostID string
	publicKey   [32]byte
	privateKey  [32]byte
}

func newTestHost(t *testing.T) testHost {
	t.Helper()
	publicKey, privateKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256B64url(publicKey[:])[:16]
	return testHost{relayHostID: id, publicKey: *publicKey, privateKey: *privateKey}
}

func dialWS(t *testing.T, url string, headers map[string]string) *websocket.Conn {
	t.Helper()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	requestHeader := http.Header{}
	for name, value := range headers {
		requestHeader.Set(name, value)
	}
	conn, response, err := dialer.Dial(url, requestHeader)
	if err != nil {
		if response != nil {
			t.Fatalf("dial %s: %v (status %d)", url, err, response.StatusCode)
		}
		t.Fatalf("dial %s: %v", url, err)
	}
	return conn
}

func readFrame(t *testing.T, conn *websocket.Conn) map[string]any {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, data, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var frame map[string]any
	if err := json.Unmarshal(data, &frame); err != nil {
		t.Fatalf("frame %q: %v", string(data), err)
	}
	return frame
}

func readUntil(t *testing.T, conn *websocket.Conn, frameType string) map[string]any {
	t.Helper()
	for {
		frame := readFrame(t, conn)
		if frame["type"] == frameType {
			return frame
		}
	}
}

func sendJSON(t *testing.T, conn *websocket.Conn, payload any) {
	t.Helper()
	encoded, _ := json.Marshal(payload)
	_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, encoded); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func connectHost(t *testing.T, serverURL string, keys testKeys, host testHost, epoch int64, capabilities string) (*websocket.Conn, int64) {
	t.Helper()
	token := keys.token(t, host.relayHostID, "user-mvp")
	conn := dialWS(t, strings.Replace(serverURL, "http://", "ws://", 1)+"/v1/host/control", map[string]string{
		"authorization": "Bearer " + token,
		relaycontract.RELAY_HOST_CAPABILITIES_HEADER: capabilities,
	})
	t.Cleanup(func() { _ = conn.Close() })
	sendJSON(t, conn, map[string]any{
		"type": "host-hello", "v": 1, "relayHostId": host.relayHostID,
		"assignmentEpoch": epoch, "hostPublicKeyB64": b64(host.publicKey[:]), "appVersion": "test",
	})
	challenge := readFrame(t, conn)
	if challenge["type"] != "host-challenge" {
		t.Fatalf("expected challenge, got %v", challenge)
	}
	ephemeral, ok := fromB64(challenge["relayEphemeralPublicKeyB64"].(string))
	if !ok {
		t.Fatal("ephemeral key")
	}
	nonce, ok := fromB64(challenge["nonceB64"].(string))
	if !ok {
		t.Fatal("nonce")
	}
	ciphertext, ok := fromB64(challenge["ciphertextB64"].(string))
	if !ok {
		t.Fatal("ciphertext")
	}
	var ephemeralKey [32]byte
	copy(ephemeralKey[:], ephemeral)
	var nonceArray [24]byte
	copy(nonceArray[:], nonce)
	plaintext, ok := box.Open(nil, ciphertext, &nonceArray, &ephemeralKey, &host.privateKey)
	if !ok {
		t.Fatal("challenge did not decrypt")
	}
	prefix := []byte(relaycontract.HOST_CHALLENGE_PLAINTEXT_DOMAIN + "\x00")
	if len(plaintext) < len(prefix)+4+32 || string(plaintext[:len(prefix)]) != string(prefix) {
		t.Fatalf("challenge plaintext malformed: %d bytes", len(plaintext))
	}
	length := int(binary.BigEndian.Uint32(plaintext[len(prefix):]))
	transcript := plaintext[len(prefix)+4 : len(prefix)+4+length]
	secret := plaintext[len(plaintext)-32:]
	proof := b64(hmacSha256(secret, relaycontract.BuildHostProofMacInput(transcript)))
	sendJSON(t, conn, map[string]any{
		"type": "host-challenge-ack", "challengeId": challenge["challengeId"], "proofB64": proof,
	})
	ack := readFrame(t, conn)
	if ack["type"] != "host-hello-ack" {
		t.Fatalf("expected hello-ack, got %v", ack)
	}
	generation, _ := ack["generation"].(float64)
	if generation < 1 {
		t.Fatalf("generation = %v", ack["generation"])
	}
	return conn, int64(generation)
}

func startPhone(t *testing.T, serverURL, relayHostID, credential string) *websocket.Conn {
	t.Helper()
	conn := dialWS(t, strings.Replace(serverURL, "http://", "ws://", 1)+"/v1/connect/"+relayHostID, nil)
	t.Cleanup(func() { _ = conn.Close() })
	sendJSON(t, conn, map[string]any{"type": "relay-auth", "v": 1, "mode": "connect", "credential": credential})
	return conn
}

func TestHostControlObjectRoundTrip(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.Logf = t.Logf
	server := newTestServer(t, env)
	host := newTestHost(t)
	const epoch = 7
	status, payload := adminSend(t, server, "assign", map[string]any{
		"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": epoch, "devices": []any{},
	}, nil)
	if status != http.StatusOK || payload["outcome"] != "applied" {
		t.Fatalf("assign = %d %v", status, payload)
	}
	control, controlGeneration := connectHost(t, server.URL, keys, host, epoch, "pending-conn-details")

	// Invite, phone admission, and a data splice.
	sendJSON(t, control, map[string]any{"type": "invite-create", "reqId": "invite-1", "relayDeviceId": "device-a"})
	invite := readUntil(t, control, "invite-created")
	inviteToken, _ := invite["inviteToken"].(string)
	if inviteToken == "" {
		t.Fatalf("invite = %v", invite)
	}
	phone := startPhone(t, server.URL, host.relayHostID, inviteToken)
	connOpen := readUntil(t, control, "conn-open")
	connID, _ := connOpen["connId"].(string)
	ticket, _ := connOpen["connTicket"].(string)
	data := dialWS(t, strings.Replace(server.URL, "http://", "ws://", 1)+"/v1/host/data/"+connID, nil)
	t.Cleanup(func() { _ = data.Close() })
	sendJSON(t, data, map[string]any{"type": "host-data-auth", "v": 1, "connTicket": ticket, "generation": controlGeneration})
	phoneHello := readFrame(t, phone)
	if phoneHello["type"] != "relay-hello" || phoneHello["ok"] != true {
		t.Fatalf("phone hello = %v", phoneHello)
	}
	if err := data.WriteMessage(websocket.BinaryMessage, []byte("to-phone")); err != nil {
		t.Fatal(err)
	}
	_ = phone.SetReadDeadline(time.Now().Add(5 * time.Second))
	messageType, echo, err := phone.ReadMessage()
	if err != nil || messageType != websocket.BinaryMessage || string(echo) != "to-phone" {
		t.Fatalf("phone echo = %d %q %v", messageType, echo, err)
	}
	if err := phone.WriteMessage(websocket.BinaryMessage, []byte("to-host")); err != nil {
		t.Fatal(err)
	}
	_ = data.SetReadDeadline(time.Now().Add(5 * time.Second))
	messageType, echo, err = data.ReadMessage()
	if err != nil || messageType != websocket.BinaryMessage || string(echo) != "to-host" {
		t.Fatalf("data echo = %d %q %v", messageType, echo, err)
	}

	// Install a resume credential on the invite's basis; repeat is idempotent.
	resumeTokenBytes := make([]byte, 32)
	_, _ = rand.Read(resumeTokenBytes)
	resumeToken := b64url(resumeTokenBytes)
	install := map[string]any{
		"type": "device-credential-install", "v": 1, "reqId": "install-1", "relayDeviceId": "device-a",
		"newResumeTokenHash": HashCredential(resumeToken),
		"authorization":      map[string]any{"mode": "relay-basis", "basisConnId": connID},
	}
	sendJSON(t, control, install)
	first := readUntil(t, control, "device-credential-installed")
	sendJSON(t, control, install)
	again := readUntil(t, control, "device-credential-installed")
	if first["currentVersion"] != again["currentVersion"] || first["authorizationMode"] != again["authorizationMode"] {
		t.Fatalf("install not idempotent: %v / %v", first, again)
	}
	sendJSON(t, control, map[string]any{"type": "device-credential-install-status", "v": 1, "reqId": "install-1", "relayDeviceId": "device-a"})
	installStatus := readUntil(t, control, "device-credential-install-status-result")
	if installStatus["state"] != "committed" {
		t.Fatalf("install status = %v", installStatus)
	}
	_ = phone.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, ""), time.Now().Add(time.Second))
	_ = phone.Close()
	time.Sleep(200 * time.Millisecond)

	// Resume phone and confirm the resume.
	resumePhone := startPhone(t, server.URL, host.relayHostID, resumeToken)
	resumeOpen := readUntil(t, control, "conn-open")
	resumeConnID, _ := resumeOpen["connId"].(string)
	resumeTicket, _ := resumeOpen["connTicket"].(string)
	resumeData := dialWS(t, strings.Replace(server.URL, "http://", "ws://", 1)+"/v1/host/data/"+resumeConnID, nil)
	t.Cleanup(func() { _ = resumeData.Close() })
	sendJSON(t, resumeData, map[string]any{"type": "host-data-auth", "v": 1, "connTicket": resumeTicket, "generation": controlGeneration})
	if hello := readFrame(t, resumePhone); hello["type"] != "relay-hello" || hello["ok"] != true {
		t.Fatalf("resume phone hello = %v", hello)
	}
	confirm := map[string]any{"type": "device-resume-confirm", "v": 1, "reqId": "confirm-1", "basisConnId": resumeConnID}
	sendJSON(t, control, confirm)
	firstConfirm := readUntil(t, control, "device-resume-confirmed")
	sendJSON(t, control, confirm)
	secondConfirm := readUntil(t, control, "device-resume-confirmed")
	if firstConfirm["acceptedAs"] != secondConfirm["acceptedAs"] || firstConfirm["renewed"] != secondConfirm["renewed"] {
		t.Fatalf("confirm not idempotent: %v / %v", firstConfirm, secondConfirm)
	}

	// Export is busy while the desktop is connected.
	status, export := adminSend(t, server, "export", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusConflict || export["outcome"] != "busy" {
		t.Fatalf("busy export = %d %v", status, export)
	}

	// Revoke, then the token is refused 4401.
	sendJSON(t, control, map[string]any{"type": "device-revoke", "reqId": "revoke-1", "relayDeviceId": "device-a"})
	if revoked := readUntil(t, control, "device-revoked"); revoked["reqId"] != "revoke-1" {
		t.Fatalf("revoke = %v", revoked)
	}
	refused := startPhone(t, server.URL, host.relayHostID, resumeToken)
	refusedHello := readFrame(t, refused)
	if refusedHello["ok"] != false || refusedHello["code"] != float64(4401) {
		t.Fatalf("revoked hello = %v", refusedHello)
	}
	_ = refused.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := refused.ReadMessage(); err == nil {
		t.Fatal("revoked phone stayed open")
	}

	_ = control.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, ""), time.Now().Add(time.Second))
	_ = control.Close()
	time.Sleep(300 * time.Millisecond)
	status, exported := adminSend(t, server, "export", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusOK || exported["outcome"] != "exported" {
		t.Fatalf("export = %d %v", status, exported)
	}
	devices, _ := exported["devices"].([]any)
	if len(devices) != 1 {
		t.Fatalf("devices = %v", exported["devices"])
	}
	device := devices[0].(map[string]any)
	if device["relay_device_id"] != "device-a" || device["current_hash"] != HashCredential(resumeToken) {
		t.Fatalf("exported device = %v", device)
	}

	// Move away, then erasure refuses a live phone and another account.
	status, away := adminSend(t, server, "assign", map[string]any{
		"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "c10", "assignmentEpoch": epoch + 1,
	}, nil)
	if status != http.StatusOK || away["outcome"] != "applied" {
		t.Fatalf("move away = %d %v", status, away)
	}
	status, mismatch := adminSend(t, server, "erase", map[string]any{"userId": "someone-else", "relayHostId": host.relayHostID}, nil)
	if status != http.StatusConflict || mismatch["outcome"] != "mismatch" {
		t.Fatalf("mismatch erase = %d %v", status, mismatch)
	}
	status, erased := adminSend(t, server, "erase", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID}, nil)
	if status != http.StatusOK || erased["outcome"] != "erased" {
		t.Fatalf("erase = %d %v", status, erased)
	}
	status, after := adminSend(t, server, "export", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusOK || after["assignment"] != nil || len(after["devices"].([]any)) != 0 {
		t.Fatalf("after erase = %d %v", status, after)
	}
}

func TestPhoneForUnpushedHost(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	server := newTestServer(t, env)
	host := newTestHost(t)
	phone := startPhone(t, server.URL, host.relayHostID, b64url([]byte(strings.Repeat("z", 32))))
	hello := readFrame(t, phone)
	if hello["ok"] != false || hello["code"] != float64(4409) {
		t.Fatalf("hello = %v", hello)
	}
	_ = phone.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := phone.ReadMessage(); err == nil {
		t.Fatal("unpushed host phone stayed open")
	}
}

func TestHealthRoutes(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	server := newTestServer(t, env)
	response := doRequest(t, http.MethodGet, server.URL+"/health", nil, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("health = %d", response.StatusCode)
	}
	response = doRequest(t, http.MethodGet, server.URL+"/__health/object", nil, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("object health = %d", response.StatusCode)
	}
	response = doRequest(t, http.MethodPost, server.URL+"/__health/object", nil, "")
	if response.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("object health POST = %d", response.StatusCode)
	}
	response = doRequest(t, http.MethodGet, server.URL+"/v1/host/control?x=1", nil, "")
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("query status = %d", response.StatusCode)
	}
	response = doRequest(t, http.MethodGet, server.URL+"/v1/host/control", nil, "")
	if response.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("plain control = %d", response.StatusCode)
	}
}

func TestControlOversizedFrameCloses1009(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	server := newTestServer(t, env)
	host := newTestHost(t)
	if status, _ := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": 1, "devices": []any{}}, nil); status != http.StatusOK {
		t.Fatal(status)
	}
	control, _ := connectHost(t, server.URL, keys, host, 1, "pending-conn-details")
	_ = control.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("x", CONTROL_MAX_FRAME_BYTES+1)))
	_ = control.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, _, err := control.ReadMessage()
		if err == nil {
			continue
		}
		if !strings.Contains(err.Error(), "1009") {
			t.Fatalf("close = %v", err)
		}
		break
	}
}

func TestKeepaliveHostIsOfferedAndNotPinged(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.PingInterval = 1000
	env.Silence = 3000
	server := newTestServer(t, env)
	host := newTestHost(t)
	if status, _ := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": 1, "devices": []any{}}, nil); status != http.StatusOK {
		t.Fatal(status)
	}
	control, _ := connectHost(t, server.URL, keys, host, 1, "pending-conn-details,client-keepalive-v1")
	offer := readUntil(t, control, "keepalive-offer")
	if offer["intervalMs"] != float64(1000) {
		t.Fatalf("offer = %v", offer)
	}
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = control.WriteMessage(websocket.TextMessage, []byte(relaycontract.RELAY_CLIENT_KEEPALIVE_FRAME))
			}
		}
	}()
	pings := 0
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		_ = control.SetReadDeadline(deadline)
		_, data, err := control.ReadMessage()
		if err != nil {
			if strings.Contains(err.Error(), "timeout") {
				break
			}
			close(stop)
			t.Fatalf("keepalive control closed: %v", err)
		}
		var frame map[string]any
		if json.Unmarshal(data, &frame) == nil && frame["type"] == "ping" {
			pings++
		}
	}
	close(stop)
	if pings != 0 {
		t.Fatalf("keepalive host got %d pings", pings)
	}
}

func TestPreAuthLimiterCountsKindsApart(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.Limiter = NewSimpleRateLimiter(1, time.Minute)
	server := newTestServer(t, env)
	host := newTestHost(t)
	first := doRequest(t, http.MethodGet, server.URL+"/v1/connect/"+host.relayHostID, nil, "")
	if first.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("first phone = %d", first.StatusCode)
	}
	second := doRequest(t, http.MethodGet, server.URL+"/v1/connect/"+host.relayHostID, nil, "")
	if second.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second phone = %d", second.StatusCode)
	}
	data := doRequest(t, http.MethodGet, server.URL+"/v1/host/data/x", nil, "")
	if data.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("data = %d", data.StatusCode)
	}
}

func TestUnpushedHostWritesNoObjectTables(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.ObjectsDir = t.TempDir()
	server := newTestServer(t, env)
	host := newTestHost(t)
	phone := startPhone(t, server.URL, host.relayHostID, b64url([]byte(strings.Repeat("z", 32))))
	hello := readFrame(t, phone)
	if hello["code"] != float64(4409) {
		t.Fatalf("hello = %v", hello)
	}
	entries, err := os.ReadDir(env.ObjectsDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".sqlite") {
			continue
		}
		handle, err := sql.Open("sqlite", filepath.Join(env.ObjectsDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var count int
		if err := handle.QueryRow("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").Scan(&count); err != nil {
			handle.Close()
			t.Fatal(err)
		}
		handle.Close()
		if count != 0 {
			t.Fatalf("unpushed host object %s has %d tables", entry.Name(), count)
		}
	}
	response := doRequest(t, http.MethodGet, server.URL+"/__health/object", nil, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("health = %d", response.StatusCode)
	}
}

func TestParseConnIDCanonicalizesSlot(t *testing.T) {
	base := "AAAAAAAAAAAAAAAA"
	for _, slot := range []string{"0", "00", "000"} {
		parsed, ok := parseConnID(base + "." + slot + ".uuid")
		if !ok {
			t.Fatalf("slot %q rejected", slot)
		}
		if parsed.Object != base+".0" || parsed.Slot != 0 {
			t.Fatalf("slot %q parsed as %+v", slot, parsed)
		}
	}
}

func TestRegistryEvictsUntouchedHost(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.ObjectsDir = t.TempDir()
	server := newTestServer(t, env)
	host := newTestHost(t)
	phone := startPhone(t, server.URL, host.relayHostID, b64url([]byte(strings.Repeat("z", 32))))
	if hello := readFrame(t, phone); hello["code"] != float64(4409) {
		t.Fatalf("hello = %v", hello)
	}
	env.Objects.mu.Lock()
	_, retained := env.Objects.hosts[host.relayHostID]
	env.Objects.mu.Unlock()
	if retained {
		t.Fatal("unpushed host actor retained")
	}
	entries, _ := os.ReadDir(env.ObjectsDir)
	if len(entries) != 0 {
		t.Fatalf("unpushed host wrote %d files", len(entries))
	}
}

func TestSweepWipesHostGonePastRetention(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.SweepInterval = 50
	env.SweepIntervalSet = true
	env.LeftRetention = 100
	env.LeftRetentionSet = true
	server := newTestServer(t, env)
	host := newTestHost(t)
	status, away := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "c10", "assignmentEpoch": 5, "devices": []any{}}, nil)
	if status != http.StatusOK || away["outcome"] != "applied" {
		t.Fatalf("move away = %d %v", status, away)
	}
	waitFor(t, func() bool {
		status, applied := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": 1, "devices": []any{}}, nil)
		return status == http.StatusOK && applied["outcome"] == "applied"
	})
}

func TestControlLivenessAnyFrameKeepsItUp(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.PingInterval = 300
	env.Silence = 900
	server := newTestServer(t, env)
	host := newTestHost(t)
	if status, _ := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": 1, "devices": []any{}}, nil); status != http.StatusOK {
		t.Fatal(status)
	}
	control, _ := connectHost(t, server.URL, keys, host, 1, "pending-conn-details")
	readErrors := make(chan error, 1)
	go func() {
		for {
			if _, _, err := control.ReadMessage(); err != nil {
				readErrors <- err
				return
			}
		}
	}()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				_ = control.WriteMessage(websocket.TextMessage, []byte(`{"type":"pong","t":`+jsonNumber(int(time.Now().UnixMilli()))+`}`))
			}
		}
	}()
	time.Sleep(1500 * time.Millisecond)
	select {
	case err := <-readErrors:
		close(stop)
		<-done
		t.Fatalf("chatty control closed: %v", err)
	default:
	}
	close(stop)
	<-done
	select {
	case err := <-readErrors:
		if !strings.Contains(err.Error(), "4408") && !strings.Contains(err.Error(), "1006") {
			t.Fatalf("silent control close = %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("silent control stayed open")
	}
}

func TestKeepaliveHostProbedWhenAnsweringRelayPings(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	env.PingInterval = 1000
	env.Silence = 2000
	env.SweepInterval = 100
	env.SweepIntervalSet = true
	server := newTestServer(t, env)
	host := newTestHost(t)
	if status, _ := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": 1, "devices": []any{}}, nil); status != http.StatusOK {
		t.Fatal(status)
	}
	control, _ := connectHost(t, server.URL, keys, host, 1, "pending-conn-details,client-keepalive-v1")
	if offer := readUntil(t, control, "keepalive-offer"); offer["intervalMs"] != float64(1000) {
		t.Fatalf("offer = %v", offer)
	}
	pings := make(chan struct{}, 16)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_, data, err := control.ReadMessage()
			if err != nil {
				return
			}
			var frame map[string]any
			if json.Unmarshal(data, &frame) != nil {
				continue
			}
			if frame["type"] == "ping" {
				select {
				case pings <- struct{}{}:
				default:
				}
				_ = control.WriteMessage(websocket.TextMessage, []byte(`{"type":"pong","t":`+jsonNumber(int(time.Now().UnixMilli()))+`}`))
			}
		}
	}()
	deadline := time.After(4 * time.Second)
	select {
	case <-pings:
	case <-deadline:
		close(done)
		t.Fatal("keepalive host was never probed")
	}
	time.Sleep(500 * time.Millisecond)
	status, export := adminSend(t, server, "export", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusConflict || export["outcome"] != "busy" {
		t.Fatalf("export of probed host = %d %v", status, export)
	}
	_ = control.Close()
}
