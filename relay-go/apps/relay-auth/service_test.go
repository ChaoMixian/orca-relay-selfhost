package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestMintsRelayTokenVerifiableWithJWKSAndRevokesReusedRefreshFamily(t *testing.T) {
	service := newTestService(t, Config{
		Issuer:   "https://auth.example",
		ClientID: "orca-desktop",
		Secret:   strings.Repeat("a", 32),
		Email:    "admin@example.com",
		UserID:   "admin",
		DataDir:  t.TempDir(),
	})

	verifier := strings.Repeat("a", 43)
	query := authQuery("orca-desktop", verifier)
	login := formRequest(t, service, "/v1/desktop/auth/authorize?"+query.Encode(), url.Values{"secret": {strings.Repeat("a", 32)}})
	if login.Code != http.StatusSeeOther {
		t.Fatalf("authorize status = %d, body %s", login.Code, login.Body.String())
	}
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil {
		t.Fatalf("location: %v", err)
	}
	code := location.Query().Get("code")
	if code == "" {
		t.Fatal("missing authorization code")
	}
	exchange := jsonRequest(t, service, "/v1/desktop/auth/session", map[string]any{
		"code":           code,
		"codeVerifier":   verifier,
		"nonce":          "nonce",
		"state":          "state",
		"redirectUri":    "http://127.0.0.1:1234/auth/callback",
		"localProfileId": "local",
	}, "")
	if exchange.Code != http.StatusOK {
		t.Fatalf("session status = %d, body %s", exchange.Code, exchange.Body.String())
	}
	session := decodeJSON(t, exchange)
	accessToken := jsonString(t, session, "accessToken")
	refreshToken := jsonString(t, session, "refreshToken")
	cloud := session["cloud"].(map[string]any)
	profileID := jsonString(t, cloud, "cloudProfileId")

	key := make([]byte, 32)
	hostID := hash(string(key))[:16]
	if hostID != "Zmh6rfhivXdsj8GL" {
		t.Fatalf("unexpected host id %q", hostID)
	}
	minted := jsonRequest(t, service, "/v1/desktop/auth/relay-token", map[string]any{
		"relayHostId":      hostID,
		"hostPublicKeyB64": base64.StdEncoding.EncodeToString(key),
	}, accessToken)
	if minted.Code != http.StatusOK {
		t.Fatalf("relay-token status = %d, body %s", minted.Code, minted.Body.String())
	}
	mintedBody := decodeJSON(t, minted)
	relayToken := jsonString(t, mintedBody, "relayToken")

	jwksRecorder := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/.well-known/jwks.json", nil))
	keys, err := parseJWKS(jwksRecorder.Body.Bytes())
	if err != nil {
		t.Fatalf("parse jwks: %v", err)
	}
	parsed, err := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithIssuer("https://auth.example"),
		jwt.WithAudience("orca-relay"),
	).Parse(relayToken, func(token *jwt.Token) (any, error) {
		return findJWKKey(token, keys)
	})
	if err != nil {
		t.Fatalf("verify relay token: %v", err)
	}
	claims := parsed.Claims.(jwt.MapClaims)
	if claims["sub"] != "admin" || claims["prof"] != profileID || claims["relayHostId"] != hostID || claims["purpose"] != "host-control" {
		t.Fatalf("unexpected claims %#v", claims)
	}

	rotated := jsonRequest(t, service, "/v1/desktop/auth/refresh", map[string]any{"refreshToken": refreshToken}, "")
	if rotated.Code != http.StatusOK {
		t.Fatalf("refresh status = %d, body %s", rotated.Code, rotated.Body.String())
	}
	next := jsonString(t, decodeJSON(t, rotated), "refreshToken")
	replay := jsonRequest(t, service, "/v1/desktop/auth/refresh", map[string]any{"refreshToken": refreshToken}, "")
	if replay.Code != http.StatusOK {
		t.Fatalf("replay status = %d, body %s", replay.Code, replay.Body.String())
	}
	if got := jsonString(t, decodeJSON(t, replay), "refreshToken"); got != next {
		t.Fatalf("replay token = %q, want %q", got, next)
	}

	base := time.Now()
	service.nowFn = func() time.Time { return base.Add(60_001 * time.Millisecond) }
	if status := jsonRequest(t, service, "/v1/desktop/auth/refresh", map[string]any{"refreshToken": refreshToken}, "").Code; status != http.StatusUnauthorized {
		t.Fatalf("late replay status = %d", status)
	}
	if status := jsonRequest(t, service, "/v1/desktop/auth/refresh", map[string]any{"refreshToken": next}, "").Code; status != http.StatusUnauthorized {
		t.Fatalf("revoked successor status = %d", status)
	}
}

func TestLimitsFailuresBySocketAddressAndDoesNotCountSuccessfulLogins(t *testing.T) {
	service := newTestService(t, Config{
		Issuer:   "https://auth.example",
		ClientID: "orca-desktop",
		Secret:   strings.Repeat("a", 32),
		Email:    "admin@example.com",
		UserID:   "admin",
		DataDir:  t.TempDir(),
	})
	query := authQuery("orca-desktop", strings.Repeat("a", 43))
	login := func(address, secret, forwarded string) int {
		request := httptest.NewRequest(http.MethodPost, "https://auth.example/v1/desktop/auth/authorize?"+query.Encode(), strings.NewReader(url.Values{"secret": {secret}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if forwarded != "" {
			request.Header.Set("X-Forwarded-For", forwarded)
		}
		setRemote(request, address)
		return serve(service, request).Code
	}
	for index := range 12 {
		if status := login("192.0.2.1", strings.Repeat("a", 32), ""); status != http.StatusSeeOther {
			t.Fatalf("success %d status = %d", index, status)
		}
	}
	for index := range 10 {
		forwarded := "198.51.100." + strconv.Itoa(index+1)
		if status := login("192.0.2.2", "wrong", forwarded); status != http.StatusUnauthorized {
			t.Fatalf("failure %d status = %d", index, status)
		}
	}
	if status := login("192.0.2.2", strings.Repeat("a", 32), "198.51.100.42"); status != http.StatusTooManyRequests {
		t.Fatalf("limited status = %d", status)
	}
	if status := login("192.0.2.1", strings.Repeat("a", 32), ""); status != http.StatusSeeOther {
		t.Fatalf("other address status = %d", status)
	}
}

func TestCountsConcurrentLoginFailuresAgainstLiveLimit(t *testing.T) {
	service := newTestService(t, Config{
		Issuer:   "https://auth.example",
		ClientID: "desktop",
		Secret:   strings.Repeat("a", 32),
		Email:    "admin@example.com",
		UserID:   "admin",
		DataDir:  t.TempDir(),
	})
	query := authQuery("desktop", strings.Repeat("a", 43))
	login := func() int {
		request := httptest.NewRequest(http.MethodPost, "https://auth.example/v1/desktop/auth/authorize?"+query.Encode(), strings.NewReader("secret=wrong"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return serve(service, request).Code
	}
	statuses := make([]int, 10)
	var wg sync.WaitGroup
	for index := range 10 {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			statuses[index] = login()
		}(index)
	}
	wg.Wait()
	for index, status := range statuses {
		if status != http.StatusUnauthorized {
			t.Fatalf("concurrent failure %d status = %d", index, status)
		}
	}
	if status := login(); status != http.StatusTooManyRequests {
		t.Fatalf("live limit status = %d", status)
	}
}

type gateReader struct {
	data    []byte
	offset  int
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *gateReader) Read(buffer []byte) (int, error) {
	g.once.Do(func() { close(g.started) })
	<-g.release
	if g.offset >= len(g.data) {
		return 0, io.EOF
	}
	n := copy(buffer, g.data[g.offset:])
	g.offset += n
	return n, nil
}

func TestRechecksSessionsAndProfileRefreshTokensAfterPendingRequestWork(t *testing.T) {
	service := newTestService(t, Config{
		Issuer:   "https://auth.example",
		ClientID: "desktop",
		Secret:   strings.Repeat("a", 32),
		Email:    "admin@example.com",
		UserID:   "admin",
		DataDir:  t.TempDir(),
	})
	verifier := strings.Repeat("a", 43)
	query := authQuery("desktop", verifier)
	redirectURI := "http://127.0.0.1:1234/auth/callback"
	post := func(path string, data any, access string) *httptest.ResponseRecorder {
		return jsonRequest(t, service, "/v1/desktop/auth/"+path, data, access)
	}
	hostKey := make([]byte, 32)
	hostID := hash(string(hostKey))[:16]
	for _, scenario := range []string{"profile/logout", "relay-token/logout", "profile/refresh", "relay-token/signing"} {
		path := strings.SplitN(scenario, "/", 2)[0]
		login := formRequest(t, service, "/v1/desktop/auth/authorize?"+query.Encode(), url.Values{"secret": {strings.Repeat("a", 32)}})
		location, err := url.Parse(login.Header().Get("Location"))
		if err != nil {
			t.Fatalf("location: %v", err)
		}
		code := location.Query().Get("code")
		session := decodeJSON(t, post("session", map[string]any{
			"code":           code,
			"codeVerifier":   verifier,
			"nonce":          "nonce",
			"state":          "state",
			"redirectUri":    redirectURI,
			"localProfileId": "local",
		}, ""))
		accessToken := jsonString(t, session, "accessToken")
		refreshToken := jsonString(t, session, "refreshToken")
		var data any
		if path == "profile" {
			data = map[string]any{"refreshToken": refreshToken}
		} else {
			data = map[string]any{"relayHostId": hostID, "hostPublicKeyB64": base64.StdEncoding.EncodeToString(hostKey)}
		}
		encoded, err := json.Marshal(data)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		started := make(chan struct{})
		release := make(chan struct{})
		var request *http.Request
		if scenario == "relay-token/signing" {
			request = httptest.NewRequest(http.MethodPost, "https://auth.example/v1/desktop/auth/"+path, bytes.NewReader(encoded))
			service.beforeRelayTokenRecheck = func() {
				close(started)
				<-release
			}
		} else {
			request = httptest.NewRequest(http.MethodPost, "https://auth.example/v1/desktop/auth/"+path, nil)
			request.Body = io.NopCloser(&gateReader{data: encoded, started: started, release: release})
			request.ContentLength = int64(len(encoded))
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+accessToken)
		result := make(chan int, 1)
		go func() { result <- serve(service, request).Code }()
		<-started
		other := "logout"
		if scenario == "profile/refresh" {
			other = "refresh"
		}
		status := post(other, map[string]any{"refreshToken": refreshToken}, accessToken).Code
		if status != http.StatusOK {
			t.Fatalf("%s concurrent status = %d", scenario, status)
		}
		close(release)
		if pending := <-result; pending != http.StatusUnauthorized {
			t.Fatalf("%s pending status = %d", scenario, pending)
		}
		service.beforeRelayTokenRecheck = nil
	}
}
