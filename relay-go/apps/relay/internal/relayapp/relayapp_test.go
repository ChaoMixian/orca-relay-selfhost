package relayapp

// Focused route, status and upgrade-rejection tests for the app/server port.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/connections"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/processlifecycle"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

func testConfig(role string) config.RelayConfig {
	return config.RelayConfig{
		Role: role, CellID: "cell-test", CellURL: "https://cell.test",
		Region:    relaycontract.RELAY_DEFAULT_REGION,
		PublicURL: "https://relay.test", JwksURL: "https://auth.test/jwks.json",
		PublicAssignmentsEnabled:          true,
		RegionalPlacementEnabled:          true,
		PublicAssignmentConcurrency:       4,
		PublicAssignmentQueueMax:          8,
		PublicAssignmentWaitMs:            100,
		PublicResolveConcurrency:          1,
		PublicResolveWaitMs:               100,
		PublicAssignmentRetryAfterSeconds: 3,
		PublicStickyConcurrency:           1,
		PublicStickyQueueMax:              8,
		PublicStickyWaitMs:                100,
		PublicStickyRetryAfterSeconds:     2,
		DrainReturnConcurrency:            1,
		DrainReturnQueueMax:               4,
		DrainReturnWaitMs:                 100,
		DrainReturnMaxRetryAfterSeconds:   300,
		DatabasePoolMax:                   3,
	}
}

func decodeBody(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON body %q: %v", response.Body.String(), err)
	}
	return body
}

func TestHealthAndReadyRoutes(t *testing.T) {
	app := CreateRelayApp(testConfig("cell"), AppOperations{})
	request := httptest.NewRequest(http.MethodGet, "/health", nil)
	response := httptest.NewRecorder()
	app.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d", response.Code)
	}
	body := decodeBody(t, response)
	if body["ok"] != true || body["connectionCapacityProtocol"] != float64(2) {
		t.Fatalf("health body = %v", body)
	}
	if _, present := body["capacityReportedCapMin"]; present {
		t.Fatalf("cell health must not report capacityReportedCapMin: %v", body)
	}

	directorApp := CreateRelayApp(testConfig("director"), AppOperations{})
	response = httptest.NewRecorder()
	directorApp.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health", nil))
	body = decodeBody(t, response)
	if body["capacityReportedCapMin"] != true {
		t.Fatalf("director health = %v", body)
	}
}

func TestReadyRouteDependencyAndLocalReadiness(t *testing.T) {
	cfg := testConfig("director")
	app := CreateRelayApp(cfg, AppOperations{Ready: func(context.Context) bool { return false }})
	response := httptest.NewRecorder()
	app.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("ready status = %d", response.Code)
	}
	if body := decodeBody(t, response); body["error"] != "dependency_unavailable" {
		t.Fatalf("ready body = %v", body)
	}

	app = CreateRelayApp(cfg, AppOperations{
		Ready:          func(context.Context) bool { return true },
		ReadinessLocal: func() bool { return true },
		ReadinessDegradation: func() []processlifecycle.RelayReadinessDependency {
			return []processlifecycle.RelayReadinessDependency{processlifecycle.RelayReadinessDependencyJwks}
		},
		LocalReadiness: func() processlifecycle.RelayLocalReadinessVerdict {
			return processlifecycle.RelayLocalReadinessVerdict{
				Ready: true, Failing: []processlifecycle.RelayReadinessDependency{processlifecycle.RelayReadinessDependencySQL},
			}
		},
	})
	response = httptest.NewRecorder()
	app.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("local ready status = %d", response.Code)
	}
	body := decodeBody(t, response)
	if body["degraded"] != true {
		t.Fatalf("local ready body = %v", body)
	}
}

func TestDirectorOnlyRoutesOnCellAndUnknownPaths(t *testing.T) {
	app := CreateRelayApp(testConfig("cell"), AppOperations{})
	for _, path := range []string{"/v1/regions", "/v1/admin/cell-status"} {
		response := httptest.NewRecorder()
		method := http.MethodGet
		if strings.HasPrefix(path, "/v1/admin/") {
			method = http.MethodPost
		}
		app.ServeHTTP(response, httptest.NewRequest(method, path, strings.NewReader(`{"v":1}`)))
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s status = %d", path, response.Code)
		}
		if body := decodeBody(t, response); body["error"] != "director_only" {
			t.Fatalf("%s body = %v", path, body)
		}
	}
	response := httptest.NewRecorder()
	app.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/unknown", nil))
	if response.Code != http.StatusNotFound || response.Body.String() != "404 Not Found" {
		t.Fatalf("unknown route = %d %q", response.Code, response.Body.String())
	}
}

func TestAdminRoutesRequireBearer(t *testing.T) {
	app := CreateRelayApp(testConfig("director"), AppOperations{})
	response := httptest.NewRecorder()
	app.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/admin/drain", strings.NewReader(`{"v":1,"graceMs":0}`)))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("drain without bearer = %d", response.Code)
	}
	if body := decodeBody(t, response); body["error"] != "invalid_token" {
		t.Fatalf("drain body = %v", body)
	}
}

func TestBodyLimitRejectsOversizedRequest(t *testing.T) {
	client := &http.Client{}
	server := httptest.NewServer(CreateRelayApp(testConfig("director"), AppOperations{}))
	defer server.Close()
	payload := strings.Repeat("a", int(relaycontract.RELAY_PROTOCOL_LIMITS.MaxHTTPBodyBytes)+1)
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/assign", strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		body, _ := io.ReadAll(response.Body)
		t.Fatalf("oversized body status = %d body=%s", response.StatusCode, body)
	}
}

// upgradeStatus opens one websocket upgrade and returns the HTTP response status.
func upgradeStatus(t *testing.T, handler http.Handler, target string) int {
	t.Helper()
	server := httptest.NewServer(handler)
	defer server.Close()
	address := strings.TrimPrefix(server.URL, "http://")
	connection, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	request := "GET " + target + " HTTP/1.1\r\n" +
		"Host: " + address + "\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err := connection.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(connection), nil)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode
}

func newUpgradeTestServer(role string) *Server {
	cfg := testConfig(role)
	server := &Server{Config: cfg}
	server.Observability = observability.NewRelayObservability(observability.RelayIdentity{
		Role: role, CellID: cfg.CellID, Region: cfg.Region,
	}, func(map[string]any) {})
	server.Handler = http.HandlerFunc(server.serveHTTP)
	return server
}

func TestUpgradeRejections(t *testing.T) {
	server := newUpgradeTestServer("cell")
	if status := upgradeStatus(t, server.Handler, "/v1/nope"); status != http.StatusNotFound {
		t.Fatalf("unknown upgrade status = %d", status)
	}
	if status := upgradeStatus(t, server.Handler, "/v1/connect/AAAAAAAAAAAAAAAA?x=1"); status != http.StatusBadRequest {
		t.Fatalf("query upgrade status = %d", status)
	}
	if status := upgradeStatus(t, server.Handler, "/v1/connect/short"); status != http.StatusTooManyRequests {
		t.Fatalf("invalid host upgrade status = %d", status)
	}
	if status := upgradeStatus(t, server.Handler, "/v1/host/data/"); status != http.StatusTooManyRequests {
		t.Fatalf("invalid data upgrade status = %d", status)
	}
	if status := upgradeStatus(t, server.Handler, "/v1/host/control"); status != http.StatusUnauthorized {
		t.Fatalf("control without bearer status = %d", status)
	}
	director := newUpgradeTestServer("director")
	if status := upgradeStatus(t, director.Handler, "/v1/host/control"); status != http.StatusNotFound {
		t.Fatalf("director control status = %d", status)
	}
	if status := upgradeStatus(t, director.Handler, "/v1/host/data/abc"); status != http.StatusNotFound {
		t.Fatalf("director data status = %d", status)
	}
}

func waitForLedger(t *testing.T, ledger *connections.RelayConnectionLedger, physical, reserved int64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		counts := ledger.Counts()
		if counts.PhysicalConnections == physical && counts.ReservedConnectionUnits == reserved {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	counts := ledger.Counts()
	t.Fatalf("ledger = physical:%d inFlight:%d reserved:%d, want physical:%d reserved:%d",
		counts.PhysicalConnections, counts.InFlightConnections,
		counts.ReservedConnectionUnits, physical, reserved)
}

func TestPhoneUpgradePromotesAndReleasesLedgerUnits(t *testing.T) {
	ledger, err := connections.NewRelayConnectionLedger(600, 100)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Config: testConfig("cell"), ledger: ledger, ledgerHardCap: 600, ledgerReserve: 100}
	server.Handler = http.HandlerFunc(server.serveHTTP)
	httpServer := httptest.NewServer(server.Handler)
	defer httpServer.Close()
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/v1/connect/AAAAAAAAAAAAAAAA"
	const phones = 3
	connectionsToClose := make([]*websocket.Conn, 0, phones)
	for range phones {
		connection, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		connectionsToClose = append(connectionsToClose, connection)
	}
	waitForLedger(t, ledger, phones, phones)
	for _, connection := range connectionsToClose {
		_ = connection.Close()
	}
	waitForLedger(t, ledger, 0, 0)
}

func TestBackgroundRejectionFenceHonoursSwitch(t *testing.T) {
	fencedReason := database.MarkRelayDatabaseError(errors.New("Connection terminated"))
	guardWithFence(func() bool { return true }, func() { panic(fencedReason) })

	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		guardWithFence(func() bool { return false }, func() { panic(fencedReason) })
	}()
	if !panicked {
		t.Fatal("switching the fence off must leave the rejection fatal")
	}
}

func TestPhoneUpgradeWithoutLedgerCountsSockets(t *testing.T) {
	server := &Server{Config: testConfig("cell")}
	server.Handler = http.HandlerFunc(server.serveHTTP)
	httpServer := httptest.NewServer(server.Handler)
	defer httpServer.Close()
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/v1/connect/AAAAAAAAAAAAAAAA"
	connection, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && server.currentTotalConnections() != 1 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := server.currentTotalConnections(); got != 1 {
		t.Fatalf("total connections = %d, want 1", got)
	}
	_ = connection.Close()
	for time.Now().Before(deadline) && server.currentTotalConnections() != 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := server.currentTotalConnections(); got != 0 {
		t.Fatalf("total connections after close = %d, want 0", got)
	}
}

// failingDB makes every query fail, to exercise first-frame error paths.
type failingDB struct{}

var errDatabaseDown = errors.New("database_down")

func (failingDB) Dialect() string { return "sqlite" }
func (failingDB) Query(context.Context, string, []any) ([]database.SqlRow, error) {
	return nil, errDatabaseDown
}
func (failingDB) QueryPriority(context.Context, string, []any) ([]database.SqlRow, error) {
	return nil, errDatabaseDown
}
func (failingDB) QueryLocked(context.Context, string, []any, database.RelayLockOptions) ([]database.SqlRow, error) {
	return nil, errDatabaseDown
}
func (failingDB) Transaction(context.Context, func(context.Context, database.RelayDatabase) error, *database.RelayTransactionOptions) error {
	return errDatabaseDown
}
func (failingDB) CommitWithFinal(context.Context, string, []any) (bool, error) {
	return false, errDatabaseDown
}
func (failingDB) Close() error { return nil }

func TestDirectorPhoneDatabaseFailureClosesWithoutHelloAndReleasesReservation(t *testing.T) {
	ledger, err := connections.NewRelayConnectionLedger(600, 100)
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig("director")
	server := &Server{
		Config: cfg, Store: credentials.NewRelayCredentialStore(failingDB{}, nil),
		Observability: observability.NewRelayObservability(observability.RelayIdentity{
			Role: cfg.Role, CellID: cfg.CellID, Region: cfg.Region,
		}, func(map[string]any) {}),
		ledger: ledger, ledgerHardCap: 600, ledgerReserve: 100,
	}
	server.app = CreateRelayApp(cfg, AppOperations{})
	server.Handler = http.HandlerFunc(server.serveHTTP)
	httpServer := httptest.NewServer(server.Handler)
	defer httpServer.Close()
	wsURL := "ws" + strings.TrimPrefix(httpServer.URL, "http") + "/v1/connect/AAAAAAAAAAAAAAAA"
	connection, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	credential := strings.Repeat("A", 43)
	auth := []byte(`{"type":"relay-auth","v":1,"mode":"connect","credential":"` + credential + `"}`)
	if err := connection.WriteMessage(websocket.TextMessage, auth); err != nil {
		t.Fatal(err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, message, err := connection.ReadMessage()
	if !websocket.IsCloseError(err, 4429) {
		t.Fatalf("first frame = %q, %v; want close 4429 without a relay-hello", message, err)
	}
	waitForLedger(t, ledger, 0, 0)
}

func TestCellStatusReserveAwareChecksAdmitModeFirst(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := assignment.NewRelayAssignmentStore(db, nil, assignment.RelayAssignmentStoreOptions{})
	const cellID = "cell-x"
	if err := store.ConfigureCell(ctx, assignment.RelayCellConfig{
		ID: cellID, URL: "https://cell.x", CapacityRequests: 10,
	}, true); err != nil {
		t.Fatal(err)
	}
	app := CreateRelayApp(testConfig("director"), AppOperations{Assignments: store})
	app.verifyAdminToken = func(string, string) bool { return true }
	requestStatus := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/v1/admin/cell-status",
			strings.NewReader(`{"v":1,"cellId":"`+cellID+`","view":"reserve-aware"}`))
		request.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		app.ServeHTTP(response, request)
		return response
	}

	response := requestStatus()
	if response.Code != http.StatusOK {
		t.Fatalf("db-mode status = %d body=%s", response.Code, response.Body.String())
	}
	body := decodeBody(t, response)
	status, ok := body["status"].(map[string]any)
	if !ok {
		t.Fatalf("status body = %v", body)
	}
	reserve, present := status["reserve"]
	if !present || reserve != nil {
		t.Fatalf("db-mode status.reserve = %v (present %v), want null", reserve, present)
	}

	if err := store.SetCellAdmitMode(ctx, cellID, "reserve"); err != nil {
		t.Fatal(err)
	}
	response = requestStatus()
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("reserve-mode status = %d body=%s", response.Code, response.Body.String())
	}
	body = decodeBody(t, response)
	if body["error"] != "reserve_status_unavailable" || body["reason"] != "placement-off" {
		t.Fatalf("reserve-mode body = %v", body)
	}
}

func TestParseCellHeartbeatCappedTelemetry(t *testing.T) {
	base := `"v":1,"cellId":"cell-a","cellUrl":"https://cell.a","cellIncarnation":"00000000-0000-4000-8000-000000000001","startedAt":1,"ready":true,"observedRequests":1`
	valid := "{" + base + `,"totalConnections":10,"inFlightConnections":2,"reservedConnectionUnits":3,"enforcedConnectionUnits":15,"connectionHardCap":600,"connectionUnobservedBound":10,"connectionInclusionWatermark":42}`
	heartbeat, err := parseCellHeartbeat([]byte(valid))
	if err != nil {
		t.Fatalf("capped heartbeat: %v", err)
	}
	if heartbeat.ConnectionHardCap == nil || *heartbeat.ConnectionHardCap != 600 ||
		heartbeat.ConnectionUnobservedBound == nil || *heartbeat.ConnectionUnobservedBound != 10 ||
		heartbeat.ConnectionInclusionWatermark == nil || *heartbeat.ConnectionInclusionWatermark != 42 {
		t.Fatalf("capped telemetry not parsed: %+v", heartbeat)
	}

	missingBound := "{" + base + `,"totalConnections":10,"inFlightConnections":2,"reservedConnectionUnits":3,"enforcedConnectionUnits":15,"connectionHardCap":600}`
	if _, err := parseCellHeartbeat([]byte(missingBound)); err == nil {
		t.Fatal("all-six-or-none telemetry must reject a missing unobserved bound")
	}
	badCap := "{" + base + `,"totalConnections":10,"inFlightConnections":2,"reservedConnectionUnits":3,"enforcedConnectionUnits":15,"connectionHardCap":601,"connectionUnobservedBound":10}`
	if _, err := parseCellHeartbeat([]byte(badCap)); err == nil {
		t.Fatal("connectionHardCap must be one of the supported caps")
	}
	badBound := "{" + base + `,"totalConnections":10,"inFlightConnections":2,"reservedConnectionUnits":3,"enforcedConnectionUnits":15,"connectionHardCap":600,"connectionUnobservedBound":500}`
	if _, err := parseCellHeartbeat([]byte(badBound)); err == nil {
		t.Fatal("connectionUnobservedBound must leave ordinary admission capacity")
	}
}

func TestCombinedRoleDoesNotServeDirectorAdminRoutes(t *testing.T) {
	app := CreateRelayApp(testConfig("combined"), AppOperations{})
	type route struct {
		method string
		path   string
	}
	routes := []route{
		{http.MethodPost, "/v1/admin/cell-heartbeat"},
		{http.MethodPost, "/v1/admin/cell-status"},
		{http.MethodPost, "/v1/admin/evacuate"},
		{http.MethodPost, "/v1/admin/cell-fence-attest"},
		{http.MethodPost, "/v1/admin/drain-attempt-send"},
		{http.MethodGet, "/v1/admin/regional-rehome-preview"},
	}
	for _, entry := range routes {
		response := httptest.NewRecorder()
		app.ServeHTTP(response, httptest.NewRequest(entry.method, entry.path, strings.NewReader("{}")))
		if response.Code != http.StatusNotFound {
			t.Fatalf("%s %s status = %d, want 404", entry.method, entry.path, response.Code)
		}
		if body := decodeBody(t, response); body["error"] != "director_only" {
			t.Fatalf("%s %s body = %v", entry.method, entry.path, body)
		}
	}
	// Runtime status is not director-only; combined still authenticates.
	response := httptest.NewRecorder()
	app.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/admin/runtime-status", strings.NewReader(`{"v":1}`)))
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("combined runtime-status = %d, want 401", response.Code)
	}
}

func TestEvacuationStatusSpreadsFieldsAndWhereaboutsUsesArrays(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := assignment.NewRelayAssignmentStore(db, nil, assignment.RelayAssignmentStoreOptions{})
	for _, suffix := range []string{"a", "b"} {
		if err := store.ConfigureCell(ctx, assignment.RelayCellConfig{
			ID: "cell-" + suffix, URL: "https://cell-" + suffix + ".test", CapacityRequests: 10,
		}, true); err != nil {
			t.Fatal(err)
		}
	}
	app := CreateRelayApp(testConfig("director"), AppOperations{Assignments: store})
	app.verifyAdminToken = func(string, string) bool { return true }

	post := func(path, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer test")
		response := httptest.NewRecorder()
		app.ServeHTTP(response, request)
		return response
	}

	response := post("/v1/admin/evacuation-status",
		`{"v":1,"sourceCellId":"cell-a","targetCellId":"cell-b"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("evacuation-status = %d body=%s", response.Code, response.Body.String())
	}
	body := decodeBody(t, response)
	if _, nested := body["status"]; nested {
		t.Fatalf("evacuation-status must spread fields: %v", body)
	}
	if body["v"] != float64(1) || body["inProgress"] != float64(0) {
		t.Fatalf("evacuation-status body = %v", body)
	}
	for _, key := range []string{"oldestExpiresAt", "oldestRemainingMs"} {
		value, present := body[key]
		if !present || value != nil {
			t.Fatalf("evacuation-status %s = %v (present %v), want explicit null", key, value, present)
		}
	}

	response = post("/v1/admin/host-whereabouts", `{"v":1,"relayHostId":"AAAAAAAAAAAAAAAA","userId":"u1"}`)
	if response.Code != http.StatusOK {
		t.Fatalf("host-whereabouts = %d body=%s", response.Code, response.Body.String())
	}
	body = decodeBody(t, response)
	users, ok := body["users"].([]any)
	if !ok || len(users) != 1 {
		t.Fatalf("host-whereabouts users = %v", body["users"])
	}
	user, ok := users[0].(map[string]any)
	if !ok {
		t.Fatalf("host-whereabouts user = %v", users[0])
	}
	for _, key := range []string{"seats", "recentlyLeft"} {
		value, isArray := user[key].([]any)
		if !isArray || len(value) != 0 {
			t.Fatalf("host-whereabouts user.%s = %v, want []", key, user[key])
		}
	}
}

func TestDrainAttemptSendNestsAttempt(t *testing.T) {
	ctx := context.Background()
	db, err := database.OpenInMemoryRelayDatabase(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	store := assignment.NewRelayAssignmentStore(db, nil, assignment.RelayAssignmentStoreOptions{})
	const cellID = "cell-a"
	if err := store.ConfigureCell(ctx, assignment.RelayCellConfig{
		ID: cellID, URL: "https://cell-a.test", CapacityRequests: 10,
	}, true); err != nil {
		t.Fatal(err)
	}
	incarnation := "00000000-0000-4000-8000-000000000002"
	region := relaycontract.RELAY_DEFAULT_REGION
	if err := store.RecordCellHeartbeat(ctx, assignment.CellHeartbeat{
		CellID: cellID, CellURL: "https://cell-a.test", CellIncarnation: incarnation,
		StartedAt: 1, Ready: true, ObservedRequests: 0, Region: &region,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SetCellEnabled(ctx, cellID, false); err != nil {
		t.Fatal(err)
	}
	attemptID := "00000000-0000-4000-8000-000000000003"
	traceValue := "00000000-0000-4000-8000-000000000004"
	if _, _, err := store.PrepareCellDrainAttempt(ctx, assignment.CellDrainPrepareInput{
		AttemptID: attemptID, CellID: cellID, CellIncarnation: incarnation,
		TraceValue: traceValue, PlannedGraceMs: 120_000,
	}); err != nil {
		t.Fatal(err)
	}
	app := CreateRelayApp(testConfig("director"), AppOperations{Assignments: store})
	app.verifyAdminToken = func(string, string) bool { return true }
	body := `{"v":1,"attemptId":"` + attemptID + `","cellId":"` + cellID + `","cellIncarnation":"` + incarnation + `"}`
	request := httptest.NewRequest(http.MethodPost, "/v1/admin/drain-attempt-send", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer test")
	response := httptest.NewRecorder()
	app.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("drain-attempt-send = %d body=%s", response.Code, response.Body.String())
	}
	decoded := decodeBody(t, response)
	if decoded["v"] != float64(1) {
		t.Fatalf("drain-attempt-send body = %v", decoded)
	}
	attempt, ok := decoded["attempt"].(map[string]any)
	if !ok {
		t.Fatalf("drain-attempt-send attempt = %v", decoded["attempt"])
	}
	if attempt["attemptId"] != attemptID {
		t.Fatalf("attempt = %v", attempt)
	}
	if _, present := attempt["shouldSend"]; !present {
		t.Fatalf("attempt.shouldSend missing: %v", attempt)
	}
}

func TestNullableEncodersEmitExplicitNulls(t *testing.T) {
	selector := encodeSelector(assignment.CellAdmissionSelector{})
	value, present := selector["attemptId"]
	if !present || value != nil {
		t.Fatalf("selector.attemptId = %v (present %v), want null", value, present)
	}
	reserve := encodeReserveCellStatus(assignment.ReserveCellStatus{})
	for _, key := range []string{"bookings", "units", "ceiling", "intakePerSec", "free"} {
		entry, present := reserve[key]
		if !present || entry != nil {
			t.Fatalf("reserve.%s = %v (present %v), want null", key, entry, present)
		}
	}
	base := encodeCellDeploymentBaseStatus(assignment.CellDeploymentBaseStatus{})
	for _, key := range []string{"reservedRequests", "assignments", "activityLeases"} {
		if _, present := base[key]; present {
			t.Fatalf("base cell status must omit per-host %s", key)
		}
	}
}
