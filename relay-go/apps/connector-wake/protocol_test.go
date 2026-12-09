package main

// Port of cloud/apps/connector-wake/test/wake-protocol.ts: drives the Worker
// the way the desktop and the connector do, in process rather than in workerd.

import (
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
	"github.com/gorilla/websocket"
)

const testAuthIssuer = "https://auth.test.invalid"

func protocolWorker(t *testing.T) (*testWorker, *ecdsa.PrivateKey, string, string) {
	t.Helper()
	key := newES256Key(t)
	adminKey := randomKey(t)
	adminNext := randomKey(t)
	env := &Env{
		WakeJWKS:         inlineJWKS(t, key),
		WakeAuthIssuer:   testAuthIssuer,
		WakeAdminKey:     adminKey,
		WakeAdminKeyNext: adminNext,
		WakeAdminIssuer:  testAdminIssuer,
		PreAuthLimiter:   NewMemoryRateLimiter(100, time.Minute),
	}
	return newTestWorker(t, env), key, adminKey, adminNext
}

func mintProtocolWake(t *testing.T, key *ecdsa.PrivateKey, host testHost, options mintOptions) string {
	t.Helper()
	if options.Issuer == "" {
		options.Issuer = testAuthIssuer
	}
	return mintWake(t, key, host, options)
}

func dial(t *testing.T, worker *testWorker, token string, headers map[string]string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	requestHeaders := http.Header{}
	if token != "" {
		requestHeaders.Set("authorization", "Bearer "+token)
	}
	for name, value := range headers {
		requestHeaders.Set(name, value)
	}
	conn, response, err := websocket.DefaultDialer.Dial(worker.wsURL()+"/v1/connector/wake", requestHeaders)
	if response != nil && err != nil {
		_ = response.Body.Close()
	}
	return conn, response, err
}

func waitFor(t *testing.T, condition func() bool, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if condition() {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return condition()
}

func readFrame(t *testing.T, conn *websocket.Conn, timeout time.Duration) (string, error) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	_, data, err := conn.ReadMessage()
	return string(data), err
}

func waitFrame(t *testing.T, conn *websocket.Conn, want string, timeout time.Duration) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		_, data, err := conn.ReadMessage()
		if err != nil {
			return false
		}
		if string(data) == want {
			return true
		}
	}
	return false
}

func closeCode(t *testing.T, conn *websocket.Conn, timeout time.Duration) int {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	for {
		_, _, err := conn.ReadMessage()
		if err == nil {
			continue
		}
		var closeErr *websocket.CloseError
		if ok := asCloseError(err, &closeErr); ok {
			return closeErr.Code
		}
		return -1
	}
}

func asCloseError(err error, target **websocket.CloseError) bool {
	for err != nil {
		if closeErr, ok := err.(*websocket.CloseError); ok {
			*target = closeErr
			return true
		}
		type unwrapper interface{ Unwrap() error }
		unwrapped, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = unwrapped.Unwrap()
	}
	return false
}

func TestWakeProtocol(t *testing.T) {
	worker, key, adminKey, adminNext := protocolWorker(t)

	t.Run("routing", func(t *testing.T) {
		response, err := http.Get(worker.Server.URL + "/v1/connector/wake?x=1")
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 400 {
			t.Fatalf("query status = %d", response.StatusCode)
		}
		host := newHost(t)
		token := mintProtocolWake(t, key, host, mintOptions{})
		request, _ := http.NewRequest("GET", worker.Server.URL+"/v1/connector/wake", nil)
		request.Header.Set("authorization", "Bearer "+token)
		plain, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		plain.Body.Close()
		if plain.StatusCode != 426 {
			t.Fatalf("plain status = %d", plain.StatusCode)
		}
		unknown, err := http.Get(worker.Server.URL + "/v1/other")
		if err != nil {
			t.Fatal(err)
		}
		unknown.Body.Close()
		if unknown.StatusCode != 404 {
			t.Fatalf("unknown status = %d", unknown.StatusCode)
		}
		health, err := http.Get(worker.Server.URL + "/__health/object")
		if err != nil {
			t.Fatal(err)
		}
		defer health.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(health.Body).Decode(&body)
		if health.StatusCode != 200 || body["ok"] != true {
			t.Fatalf("health = %d %v", health.StatusCode, body)
		}
	})

	t.Run("auth at the upgrade", func(t *testing.T) {
		host := newHost(t)
		other := newES256Key(t)
		now := time.Now().Unix()
		cases := []struct {
			name  string
			token string
		}{
			{"none", ""},
			{"other key", mintWake(t, other, host, mintOptions{Issuer: testAuthIssuer})},
			{"expired", mintProtocolWake(t, key, host, mintOptions{ExpiresAt: now - 120})},
			{"relay audience", mintProtocolWake(t, key, host, mintOptions{Audience: "orca-connector"})},
			{"connector purpose", mintProtocolWake(t, key, host, mintOptions{Purpose: "connector-host"})},
			{"other issuer", mintWake(t, key, host, mintOptions{Issuer: "https://evil.invalid"})},
			{"short mid", func() string {
				short := testHost{Sub: "acct", Mid: "health", HostID: "acct:health"}
				return mintProtocolWake(t, key, short, mintOptions{})
			}()},
		}
		statuses := map[string]int{}
		for _, testCase := range cases {
			conn, response, err := dial(t, worker, testCase.token, nil)
			if conn != nil {
				conn.Close()
			}
			if err == nil {
				t.Fatalf("%s: upgraded", testCase.name)
			}
			statuses[testCase.name] = response.StatusCode
		}
		for name, status := range statuses {
			if status != 401 {
				t.Fatalf("%s = %d", name, status)
			}
		}
	})

	host := newHost(t)
	token := mintProtocolWake(t, key, host, mintOptions{})
	first, _, err := dial(t, worker, token, map[string]string{connectorcontract.CONNECTOR_WAKE_GAP_HEADER: "1234"})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	t.Run("connect and keepalive", func(t *testing.T) {
		if err := first.WriteMessage(websocket.TextMessage, []byte(connectorcontract.CONNECTOR_WAKE_KEEPALIVE_FRAME)); err != nil {
			t.Fatal(err)
		}
		if !waitFrame(t, first, connectorcontract.CONNECTOR_WAKE_KEEPALIVE_ACK_FRAME, 3*time.Second) {
			t.Fatal("no keepalive ack")
		}
	})

	t.Run("admin wake and kinds", func(t *testing.T) {
		woke := worker.adminWake(t, []string{host.HostID}, "", nil, adminKey)
		if woke.Status != 200 || woke.JSON["delivered"] != float64(1) || woke.JSON["noSocket"] != float64(0) || woke.JSON["error"] != float64(0) {
			t.Fatalf("wake = %+v", woke)
		}
		if !waitFrame(t, first, connectorcontract.CONNECTOR_WAKE_FRAME, 3*time.Second) {
			t.Fatal("no wake frame")
		}
		never := newHost(t)
		mixed := worker.adminWake(t, []string{host.HostID, never.HostID, host.HostID}, "", nil, adminKey)
		if mixed.JSON["delivered"] != float64(1) || mixed.JSON["noSocket"] != float64(1) {
			t.Fatalf("mixed = %+v", mixed)
		}
		if !waitFrame(t, first, connectorcontract.CONNECTOR_WAKE_FRAME, 3*time.Second) {
			t.Fatal("no mixed wake frame")
		}
		shares := worker.adminWake(t, []string{host.HostID}, "shares_changed", nil, adminKey)
		if shares.JSON["delivered"] != float64(1) {
			t.Fatalf("shares = %+v", shares)
		}
		if !waitFrame(t, first, connectorcontract.CONNECTOR_SHARES_CHANGED_FRAME, 3*time.Second) {
			t.Fatal("no shares frame")
		}
	})

	t.Run("admin auth and bodies", func(t *testing.T) {
		body, _ := json.Marshal(map[string]any{"hosts": []string{host.HostID}})
		cases := []struct {
			name      string
			overrides map[string]any
			key       string
			want      int
		}{
			{"forged key", nil, randomKey(t), 401},
			{"other body", map[string]any{"bodySha256": AdminBodySHA256([]byte(`{"hosts":[]}`))}, adminKey, 401},
			{"other op", map[string]any{"op": "erase"}, adminKey, 401},
			{"other purpose", map[string]any{"purpose": "edge-admin"}, adminKey, 401},
			{"other audience", map[string]any{"aud": "orca-relay-edge-admin"}, adminKey, 401},
			{"other issuer", map[string]any{"iss": "https://evil.invalid"}, adminKey, 401},
		}
		for _, testCase := range cases {
			result := worker.adminWakeRaw(t, body, testCase.overrides, testCase.key)
			if result.Status != testCase.want {
				t.Fatalf("%s = %d", testCase.name, result.Status)
			}
		}
		if result := worker.adminWake(t, []string{host.HostID}, "", nil, adminNext); result.Status != 200 {
			t.Fatalf("next key = %d", result.Status)
		}
		if result := worker.adminWake(t, []string{"canary:health"}, "", nil, adminKey); result.Status != 400 {
			t.Fatalf("canary = %d", result.Status)
		}
		if result := worker.adminWake(t, []string{}, "", nil, adminKey); result.Status != 400 {
			t.Fatalf("empty = %d", result.Status)
		}
		many := make([]string, 501)
		for i := range many {
			many[i] = newHost(t).HostID
		}
		if result := worker.adminWake(t, many, "", nil, adminKey); result.Status != 400 {
			t.Fatalf("501 hosts = %d", result.Status)
		}
		big := worker.adminWakeRawBytes(t, strings.Repeat("x", 300*1024), nil, "x", adminKey)
		if big.Status != 401 {
			t.Fatalf("big body = %d", big.Status)
		}
		unknownKind, _ := json.Marshal(map[string]any{"hosts": []string{host.HostID}, "kind": "reload"})
		if result := worker.adminWakeRaw(t, unknownKind, nil, adminKey); result.Status != 400 {
			t.Fatalf("unknown kind = %d", result.Status)
		}
		request, _ := http.NewRequest("GET", worker.Server.URL+"/__admin/wake", nil)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != 405 {
			t.Fatalf("GET admin = %d", response.StatusCode)
		}
	})

	t.Run("replaced", func(t *testing.T) {
		second, _, err := dial(t, worker, token, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		if code := closeCode(t, first, 5*time.Second); code != connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.REPLACED {
			t.Fatalf("first close = %d", code)
		}
		if action := connectorcontract.ConnectorWakeCloseActionFor(connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.REPLACED); action != connectorcontract.ConnectorWakeCloseUntilHello {
			t.Fatalf("action = %s", action)
		}
		woke := worker.adminWake(t, []string{host.HostID}, "", nil, adminKey)
		if woke.JSON["delivered"] != float64(1) {
			t.Fatalf("wake after replace = %+v", woke)
		}
		if !waitFrame(t, second, connectorcontract.CONNECTOR_WAKE_FRAME, 3*time.Second) {
			t.Fatal("newer socket not woken")
		}
	})

	t.Run("closed socket counts no_socket", func(t *testing.T) {
		// Use a separate host so the replaced socket above does not interfere.
		closedHost := newHost(t)
		conn, _, err := dial(t, worker, mintProtocolWake(t, key, closedHost, mintOptions{}), nil)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		time.Sleep(150 * time.Millisecond)
		woke := worker.adminWake(t, []string{closedHost.HostID}, "", nil, adminKey)
		if woke.JSON["noSocket"] != float64(1) {
			t.Fatalf("closed wake = %+v", woke)
		}
	})

	t.Run("frame too big", func(t *testing.T) {
		conn, _, err := dial(t, worker, mintProtocolWake(t, key, newHost(t), mintOptions{}), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"later-frame"}`)); err != nil {
			t.Fatal(err)
		}
		// Below the 1024-byte cap: ignored, and the socket stays usable.
		if err := conn.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("x", 900))); err != nil {
			t.Fatal(err)
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte(connectorcontract.CONNECTOR_WAKE_KEEPALIVE_FRAME)); err != nil {
			t.Fatal(err)
		}
		if !waitFrame(t, conn, connectorcontract.CONNECTOR_WAKE_KEEPALIVE_ACK_FRAME, 3*time.Second) {
			t.Fatal("under-limit frame closed the socket")
		}
		if err := conn.WriteMessage(websocket.TextMessage, []byte(strings.Repeat("x", 2048))); err != nil {
			t.Fatal(err)
		}
		if code := closeCode(t, conn, 3*time.Second); code != 1009 {
			t.Fatalf("close = %d", code)
		}
		if !waitFor(t, func() bool {
			labels := worker.Metrics.labels()
			hasRefuse, hasClose := false, false
			for _, label := range labels {
				if label == "refuse:1009" {
					hasRefuse = true
				}
				if label == "socket_close:1009" {
					hasClose = true
				}
			}
			return hasRefuse && hasClose
		}, 3*time.Second) {
			t.Fatalf("read-limit metrics = %v", worker.Metrics.labels())
		}
	})

	t.Run("socket outlives its token", func(t *testing.T) {
		tokenHost := newHost(t)
		conn, _, err := dial(t, worker, mintProtocolWake(t, key, tokenHost, mintOptions{ExpiresAt: time.Now().Unix() + 2}), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		time.Sleep(3500 * time.Millisecond)
		woke := worker.adminWake(t, []string{tokenHost.HostID}, "", nil, adminKey)
		if woke.JSON["delivered"] != float64(1) {
			t.Fatalf("wake = %+v", woke)
		}
		if !waitFrame(t, conn, connectorcontract.CONNECTOR_WAKE_FRAME, 3*time.Second) {
			t.Fatal("no wake after expiry")
		}
	})

	t.Run("many hosts in one batch", func(t *testing.T) {
		hosts := make([]testHost, 40)
		conns := make([]*websocket.Conn, 0, len(hosts))
		ids := make([]string, 0, len(hosts))
		for i := range hosts {
			hosts[i] = newHost(t)
			ids = append(ids, hosts[i].HostID)
			conn, _, err := dial(t, worker, mintProtocolWake(t, key, hosts[i], mintOptions{}), nil)
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, conn)
		}
		defer func() {
			for _, conn := range conns {
				conn.Close()
			}
		}()
		woke := worker.adminWake(t, ids, "", nil, adminKey)
		if woke.JSON["delivered"] != float64(40) || woke.JSON["noSocket"] != float64(0) {
			t.Fatalf("batch = %+v", woke)
		}
		for i, conn := range conns {
			if !waitFrame(t, conn, connectorcontract.CONNECTOR_WAKE_FRAME, 5*time.Second) {
				t.Fatalf("socket %d not woken", i)
			}
		}
	})

	t.Run("preauth limiter", func(t *testing.T) {
		limiterWorker, _, _, _ := protocolWorker(t)
		statuses := make([]int, 0, 110)
		for range 110 {
			response, err := http.Get(limiterWorker.Server.URL + "/__health/object")
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			statuses = append(statuses, response.StatusCode)
		}
		saw429 := false
		for _, status := range statuses {
			if status == 429 {
				saw429 = true
			}
		}
		if !saw429 {
			t.Fatal("health limiter never answered 429")
		}
		upgrade429 := false
		for range 110 {
			conn, response, err := dial(t, limiterWorker, "not-a-token", nil)
			if conn != nil {
				conn.Close()
			}
			if err != nil && response != nil && response.StatusCode == 429 {
				upgrade429 = true
				break
			}
		}
		if !upgrade429 {
			t.Fatal("upgrade limiter never answered 429")
		}
	})
}

func TestNoKeySet(t *testing.T) {
	key := newES256Key(t)
	env := &Env{
		WakeJWKSURL:     fmt.Sprintf("http://127.0.0.1:9/jwks-%d", time.Now().UnixNano()),
		WakeAuthIssuer:  testAuthIssuer,
		WakeAdminKey:    strings.Repeat("k", 40),
		WakeAdminIssuer: testAdminIssuer,
		PreAuthLimiter:  NewMemoryRateLimiter(100, time.Minute),
	}
	worker := newTestWorker(t, env)
	token := mintProtocolWake(t, key, newHost(t), mintOptions{})
	conn, response, err := dial(t, worker, token, nil)
	if conn != nil {
		conn.Close()
	}
	if err == nil {
		t.Fatal("upgraded without keys")
	}
	if response.StatusCode != 503 || response.Header.Get("retry-after") != "5" {
		t.Fatalf("status = %d, retry-after = %q", response.StatusCode, response.Header.Get("retry-after"))
	}
}

func TestCountryRefused(t *testing.T) {
	key := newES256Key(t)
	env := &Env{
		WakeJWKS:            inlineJWKS(t, key),
		WakeRefuseCountries: "CN",
		WakeAdminKey:        strings.Repeat("k", 40),
		WakeAdminIssuer:     testAdminIssuer,
		PreAuthLimiter:      NewMemoryRateLimiter(100, time.Minute),
	}
	worker := newTestWorker(t, env)
	conn, _, err := dial(t, worker, "not-a-token", map[string]string{"CF-IPCountry": "CN"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if code := closeCode(t, conn, 5*time.Second); code != connectorcontract.CONNECTOR_WAKE_CLOSE_CODE.COUNTRY_REFUSED {
		t.Fatalf("close = %d", code)
	}
}

func (worker *testWorker) adminWakeRawBytes(t *testing.T, body string, overrides map[string]any, tokenKey, key string) adminResult {
	t.Helper()
	if tokenKey == "x" {
		// A body over 256 KB is refused before the token is read.
		request, _ := http.NewRequest("POST", worker.Server.URL+"/__admin/wake", strings.NewReader(body))
		request.Header.Set("authorization", "Bearer "+tokenKey)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, response.Body)
		return adminResult{Status: response.StatusCode}
	}
	token := worker.adminToken(t, []byte(body), overrides, key)
	request, _ := http.NewRequest("POST", worker.Server.URL+"/__admin/wake", strings.NewReader(body))
	request.Header.Set("authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	return adminResult{Status: response.StatusCode}
}
