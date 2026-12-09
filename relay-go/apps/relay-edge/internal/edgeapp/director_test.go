package edgeapp

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func testEnvWithDirector(t *testing.T, keys testKeys) (*Env, *httptest.Server) {
	t.Helper()
	env := newTestEnv(t, keys)
	env.DirectorHostname = "director.test.example"
	env.DirectorEdgeURL = "https://edge.test.example"
	env.DirectorFrontDoorURL = "https://front.test.example"
	env.DirectorFrontDoorCountries = "CN"
	server := newTestServer(t, env)
	return env, server
}

func directorRequest(t *testing.T, serverURL, method, path, body, authorization string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, serverURL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Host = "director.test.example"
	if authorization != "" {
		request.Header.Set("authorization", authorization)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func TestDirectorAssignResolveRegions(t *testing.T) {
	keys := newTestKeys(t)
	env, server := testEnvWithDirector(t, keys)
	host := newTestHost(t)
	jwt := keys.token(t, host.relayHostID, "user-mvp")
	response := directorRequest(t, server.URL, http.MethodPost, "/v1/assign",
		`{"v":1,"relayHostId":"`+host.relayHostID+`","preferredRegion":"us-central1"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("assign status = %d", response.StatusCode)
	}
	var assignResponse relaycontract.AssignmentResponse
	if err := decodeJSONResponse(t, response, &assignResponse); err != nil {
		t.Fatal(err)
	}
	if assignResponse.CellURL != "https://edge.test.example" || assignResponse.AssignmentEpoch != 1 || assignResponse.Lease == "" {
		t.Fatalf("assign = %+v", assignResponse)
	}
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("second assign = %d", response.StatusCode)
	}
	if response.Header.Get("content-type") != "application/json" {
		t.Fatalf("content-type = %q", response.Header.Get("content-type"))
	}
	// Put a device in the object and resolve its token.
	actor := env.Objects.Host(host.relayHostID)
	actor.mu.Lock()
	if err := actor.ensureStoreLocked(); err != nil {
		actor.mu.Unlock()
		t.Fatal(err)
	}
	devices := []DeviceRow{testDevice("phone-edge", strings.Repeat("A", 43), nil)}
	devices[0].UserID = "user-mvp"
	devices[0].RelayHostID = host.relayHostID
	if _, err := actor.store.ApplyAssignment(AssignBody{UserID: "user-mvp", RelayHostID: host.relayHostID, CellID: "edge", AssignmentEpoch: 1, Devices: &devices}, nowMs()); err != nil {
		actor.mu.Unlock()
		t.Fatal(err)
	}
	actor.mu.Unlock()
	resolveBody := `{"v":1,"relayHostId":"` + host.relayHostID + `","resumeToken":"` + strings.Repeat("A", 43) + `"}`
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/resolve", resolveBody, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("resolve = %d", response.StatusCode)
	}
	var resolveResponse relaycontract.ResolveResponse
	if err := decodeJSONResponse(t, response, &resolveResponse); err != nil {
		t.Fatal(err)
	}
	if resolveResponse.CellURL != "https://edge.test.example" || resolveResponse.LeaseExpiresAt <= nowMs() {
		t.Fatalf("resolve = %+v", resolveResponse)
	}
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/resolve", `{"v":1,"relayHostId":"`+host.relayHostID+`","resumeToken":"`+strings.Repeat("B", 43)+`"}`, "")
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown resolve = %d", response.StatusCode)
	}
	response = directorRequest(t, server.URL, http.MethodGet, "/v1/regions", "", "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("regions = %d", response.StatusCode)
	}
	var catalog relaycontract.RelayRegionCatalogResponse
	if err := decodeJSONResponse(t, response, &catalog); err != nil {
		t.Fatal(err)
	}
	if len(catalog.Regions) != len(relaycontract.RELAY_REGIONS) {
		t.Fatalf("regions = %+v", catalog)
	}
	// A request dialled elsewhere is routed normally (404 here).
	response = doRequest(t, http.MethodPost, server.URL+"/v1/assign", nil, "")
	if response.StatusCode == http.StatusOK {
		t.Fatal("director endpoints answered for another hostname")
	}
}

func TestDirectorAssignErrors(t *testing.T) {
	keys := newTestKeys(t)
	_, server := testEnvWithDirector(t, keys)
	host := newTestHost(t)
	response := directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "")
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token = %d", response.StatusCode)
	}
	jwt := keys.token(t, host.relayHostID, "user-mvp")
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"BBBBBBBBBBBBBBBB"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("identity mismatch = %d", response.StatusCode)
	}
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad body = %d", response.StatusCode)
	}
}

func TestDirectorInviteMove(t *testing.T) {
	keys := newTestKeys(t)
	env, server := testEnvWithDirector(t, keys)
	host := newTestHost(t)
	jwt := keys.token(t, host.relayHostID, "user-mvp")
	response := directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusOK {
		t.Fatal(response.Status)
	}
	actor := env.Objects.Host(host.relayHostID)
	actor.mu.Lock()
	_ = actor.ensureStoreLocked()
	credentials := NewRelayCredentialStore(actor.store.database, nil)
	invite, err := credentials.CreateInvite(context.Background(), RelayIdentity{UserID: "user-mvp", RelayHostID: host.relayHostID}, "phone-new")
	actor.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	address := server.Listener.Addr().String()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second, NetDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	header := http.Header{"Host": []string{"director.test.example"}}
	conn, _, err := dialer.Dial("ws://director.test.example/v1/connect/"+host.relayHostID, header)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	sendJSON(t, conn, map[string]any{"type": "relay-auth", "v": 1, "mode": "connect", "credential": invite.InviteToken})
	frame := readFrame(t, conn)
	if frame["type"] != "relay-moved" || frame["cellUrl"] != "https://edge.test.example" {
		t.Fatalf("invite move = %v", frame)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _, readErr := conn.ReadMessage()
	if readErr == nil {
		t.Fatal("invite move socket stayed open")
	}
	if !strings.Contains(readErr.Error(), "4503") {
		t.Fatalf("invite move close = %v", readErr)
	}
}

func TestAdminDrainLiveControl(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	server := newTestServer(t, env)
	host := newTestHost(t)
	const epoch = 3
	status, _ := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "edge", "assignmentEpoch": epoch, "devices": []any{}}, nil)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	control, _ := connectHost(t, server.URL, keys, host, epoch, "pending-conn-details")
	status, drained := adminSend(t, server, "drain", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusOK || drained["outcome"] != "drained" || drained["controls"] != float64(1) {
		t.Fatalf("drain = %d %v", status, drained)
	}
	drainFrame := readUntil(t, control, "drain")
	if drainFrame["recovery"] != "resolve-director" || drainFrame["graceMs"] != float64(0) {
		t.Fatalf("drain frame = %v", drainFrame)
	}
	_ = control.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := control.ReadMessage(); err == nil || !strings.Contains(err.Error(), "4503") {
		t.Fatalf("drain close = %v", err)
	}
	status, exported := adminSend(t, server, "export", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusOK || exported["outcome"] != "exported" {
		t.Fatalf("export after drain = %d %v", status, exported)
	}
	status, idle := adminSend(t, server, "drain", map[string]any{"relayHostId": host.relayHostID}, nil)
	if status != http.StatusOK || idle["outcome"] != "idle" {
		t.Fatalf("idle drain = %d %v", status, idle)
	}
}

func TestUserIndexAdminOps(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	server := newTestServer(t, env)
	status, indexed := adminSend(t, server, "index-host", map[string]any{"userId": "user-1", "relayHostId": "AAAAAAAAAAAAAAAA"}, nil)
	if status != http.StatusOK || indexed["outcome"] != "indexed" {
		t.Fatalf("index = %d %v", status, indexed)
	}
	response := doRequest(t, http.MethodPost, server.URL+"/__admin/list-hosts", map[string]string{
		"authorization": "Bearer " + adminTokenFor(t, "list-hosts", []byte(`{"userId":"user-1"}`), testKey, testAdminIssuer, "jti-list-hosts-1234"),
		"content-type":  "application/json",
	}, `{"userId":"user-1"}`)
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("list = %d", response.StatusCode)
	}
	status, erased := adminSend(t, server, "erase-user-index", map[string]any{"userId": "user-1"}, nil)
	if status != http.StatusOK || erased["outcome"] != "erased" {
		t.Fatalf("erase index = %d %v", status, erased)
	}
	env.DisableUserHosts = true
	status, _ = adminSend(t, server, "list-hosts", map[string]any{"userId": "user-1"}, nil)
	if status != http.StatusNotFound {
		t.Fatalf("unbound index = %d", status)
	}
}

func decodeJSONResponse(t *testing.T, response *http.Response, target any) error {
	t.Helper()
	return json.NewDecoder(response.Body).Decode(target)
}

func TestDirectorAssignWritesUserIndex(t *testing.T) {
	keys := newTestKeys(t)
	env, server := testEnvWithDirector(t, keys)
	host := newTestHost(t)
	jwt := keys.token(t, host.relayHostID, "user-mvp")
	response := directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("assign = %d", response.StatusCode)
	}
	indexed := func(userID string) []string {
		hosts, err := env.Objects.UserHosts(userID).List()
		if err != nil {
			t.Fatal(err)
		}
		out := []string{}
		for _, host := range hosts {
			out = append(out, host.RelayHostID)
		}
		return out
	}
	waitFor(t, func() bool {
		for _, id := range indexed("user-mvp") {
			if id == host.relayHostID {
				return true
			}
		}
		return false
	})
	other := keys.token(t, host.relayHostID, "user-other")
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "Bearer "+other)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("second assign = %d", response.StatusCode)
	}
	waitFor(t, func() bool {
		return len(indexed("user-mvp")) == 0 && len(indexed("user-other")) == 1
	})
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestDirectorVerifyAfterRestartAndDatabaseFailure(t *testing.T) {
	keys := newTestKeys(t)
	env, server := testEnvWithDirector(t, keys)
	env.ObjectsDir = t.TempDir()
	host := newTestHost(t)
	jwt := keys.token(t, host.relayHostID, "user-mvp")
	response := directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("assign = %d", response.StatusCode)
	}
	actor := env.Objects.Host(host.relayHostID)
	actor.mu.Lock()
	if err := actor.ensureStoreLocked(); err != nil {
		actor.mu.Unlock()
		t.Fatal(err)
	}
	device := testDevice("phone-edge", strings.Repeat("A", 43), nil)
	device.UserID = "user-mvp"
	device.RelayHostID = host.relayHostID
	if _, err := actor.store.database.Query(context.Background(),
		`INSERT INTO relay_devices (user_id, relay_host_id, relay_device_id, current_hash, current_version, current_expires_at,
		 grace_hash, grace_version, grace_expires_at, revoked_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		[]any{device.UserID, device.RelayHostID, device.RelayDeviceID, device.CurrentHash, device.CurrentVersion,
			device.CurrentExpiresAt, device.GraceHash, device.GraceVersion, device.GraceExpiresAt, device.RevokedAt, device.UpdatedAt}); err != nil {
		actor.mu.Unlock()
		t.Fatal(err)
	}
	actor.mu.Unlock()
	// Simulate a process restart: forget the actor, then answer from the file.
	env.Objects.mu.Lock()
	restarted := env.Objects.hosts[host.relayHostID]
	delete(env.Objects.hosts, host.relayHostID)
	env.Objects.mu.Unlock()
	restarted.close()
	resolveBody := `{"v":1,"relayHostId":"` + host.relayHostID + `","resumeToken":"` + strings.Repeat("A", 43) + `"}`
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/resolve", resolveBody, "")
	if response.StatusCode != http.StatusOK {
		t.Fatalf("resolve after restart = %d", response.StatusCode)
	}
	// A failed read is a retry, never a bad credential.
	actor = env.Objects.Host(host.relayHostID)
	actor.mu.Lock()
	_ = actor.ensureStoreLocked()
	invite, inviteErr := NewRelayCredentialStore(actor.store.database, nil).CreateInvite(context.Background(), RelayIdentity{UserID: "user-mvp", RelayHostID: host.relayHostID}, "phone-new")
	_ = actor.ensureDBLocked()
	_ = actor.db.Close()
	actor.mu.Unlock()
	if inviteErr != nil {
		t.Fatal(inviteErr)
	}
	response = directorRequest(t, server.URL, http.MethodPost, "/v1/resolve", resolveBody, "")
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "5" {
		t.Fatalf("resolve with db down = %d retry=%q", response.StatusCode, response.Header.Get("Retry-After"))
	}
	// The invite move answers 4429, never a credential refusal.
	conn := directorDial(t, server, host.relayHostID)
	sendJSON(t, conn, map[string]any{"type": "relay-auth", "v": 1, "mode": "connect", "credential": invite.InviteToken})
	frame := readFrame(t, conn)
	if frame["type"] != "relay-hello" || frame["code"] != float64(4429) {
		t.Fatalf("invite frame with db down = %v", frame)
	}
}

func directorDial(t *testing.T, server *httptest.Server, relayHostID string) *websocket.Conn {
	t.Helper()
	address := server.Listener.Addr().String()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second, NetDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}}
	conn, _, err := dialer.Dial("ws://director.test.example/v1/connect/"+relayHostID, http.Header{"Host": []string{"director.test.example"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestDirectorAssignElsewhereKeepsRetryAfter(t *testing.T) {
	keys := newTestKeys(t)
	_, server := testEnvWithDirector(t, keys)
	host := newTestHost(t)
	status, _ := adminSend(t, server, "assign", map[string]any{"userId": "user-mvp", "relayHostId": host.relayHostID, "cellId": "c10", "assignmentEpoch": 4, "devices": []any{}}, nil)
	if status != http.StatusOK {
		t.Fatal(status)
	}
	jwt := keys.token(t, host.relayHostID, "user-mvp")
	response := directorRequest(t, server.URL, http.MethodPost, "/v1/assign", `{"v":1,"relayHostId":"`+host.relayHostID+`"}`, "Bearer "+jwt)
	if response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") != "30" {
		t.Fatalf("elsewhere = %d retry=%q", response.StatusCode, response.Header.Get("Retry-After"))
	}
}
