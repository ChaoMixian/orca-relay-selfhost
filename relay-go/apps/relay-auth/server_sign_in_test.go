package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type signInHarness struct {
	service *Service
	post    func(path string, data any) *httptest.ResponseRecorder
	form    func(requestID, action, secret string) *httptest.ResponseRecorder
	begin   func(t *testing.T) map[string]any
}

func newSignInHarness(t *testing.T, upstream *UpstreamConfig) *signInHarness {
	t.Helper()
	service := newTestService(t, Config{
		Issuer:   "https://auth.example",
		ClientID: "orca-desktop",
		Secret:   strings.Repeat("a", 32),
		Email:    "admin@example.com",
		UserID:   "admin",
		DataDir:  t.TempDir(),
		Upstream: upstream,
	})
	post := func(path string, data any) *httptest.ResponseRecorder {
		return jsonRequest(t, service, path, data, "")
	}
	form := func(requestID, action, secret string) *httptest.ResponseRecorder {
		return formRequest(t, service, "/v1/server-sign-in/approve", url.Values{
			"request": {requestID},
			"secret":  {secret},
			"action":  {action},
		})
	}
	begin := func(t *testing.T) map[string]any {
		t.Helper()
		start := post("/v1/server-sign-in/requests", map[string]any{
			"clientId":            "orca-server",
			"scope":               "user",
			"codeChallenge":       strings.Repeat("c", 43),
			"codeChallengeMethod": "S256",
			"state":               "st",
			"nonce":               "no",
			"localProfileId":      "prof",
			"machineLabel":        "box",
			"machinePlatform":     "linux",
		})
		if start.Code != http.StatusOK {
			t.Fatalf("start status = %d, body %s", start.Code, start.Body.String())
		}
		return decodeJSON(t, start)
	}
	return &signInHarness{service: service, post: post, form: form, begin: begin}
}

func TestServesHeadlessServerSignInEndToEnd(t *testing.T) {
	harness := newSignInHarness(t, nil)
	service := harness.service

	if status := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/v1/desktop/auth/clients/orca-server", nil)).Code; status != http.StatusOK {
		t.Fatalf("orca-server probe = %d", status)
	}
	if status := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/v1/desktop/auth/clients/orca-desktop", nil)).Code; status != http.StatusOK {
		t.Fatalf("orca-desktop probe = %d", status)
	}
	if status := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/v1/desktop/auth/clients/other", nil)).Code; status != http.StatusNotFound {
		t.Fatalf("other probe = %d", status)
	}

	verifier := strings.Repeat("b", 43)
	start := harness.post("/v1/server-sign-in/requests", map[string]any{
		"clientId":            "orca-server",
		"scope":               "user",
		"codeChallenge":       hash(verifier),
		"codeChallengeMethod": "S256",
		"state":               "st",
		"nonce":               "no",
		"localProfileId":      "prof",
		"machineLabel":        "build-box",
		"machinePlatform":     "linux",
	})
	if start.Code != http.StatusOK {
		t.Fatalf("start status = %d, body %s", start.Code, start.Body.String())
	}
	request := decodeJSON(t, start)
	requestID := jsonString(t, request, "requestId")
	claimToken := jsonString(t, request, "claimToken")
	userCode := jsonString(t, request, "userCode")
	verificationURL := jsonString(t, request, "verificationUrl")
	if matched, _ := matchUserCode(userCode); !matched {
		t.Fatalf("user code %q", userCode)
	}
	if verificationURL != "https://auth.example/v1/server-sign-in/approve?request="+url.QueryEscape(requestID) {
		t.Fatalf("verification url %q", verificationURL)
	}
	if request["intervalSeconds"].(float64) != 5 || request["expiresInSeconds"].(float64) != 600 {
		t.Fatalf("unexpected timing %#v", request)
	}

	poll := func() (int, map[string]any) {
		recorder := harness.post("/v1/server-sign-in/requests/poll", map[string]any{"requestId": requestID, "claimToken": claimToken})
		return recorder.Code, decodeJSON(t, recorder)
	}
	if status, body := poll(); status != http.StatusOK || body["status"] != "pending" {
		t.Fatalf("first poll = %d %#v", status, body)
	}
	approvalPage := serve(service, httptest.NewRequest(http.MethodGet, "https://auth.example/v1/server-sign-in/approve?request="+url.QueryEscape(requestID), nil))
	if approvalPage.Code != http.StatusOK {
		t.Fatalf("approval page = %d", approvalPage.Code)
	}
	if approvalPage.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("referrer policy = %q", approvalPage.Header().Get("Referrer-Policy"))
	}
	html := approvalPage.Body.String()
	if !strings.Contains(html, userCode) || !strings.Contains(html, "build-box") {
		t.Fatalf("approval html %s", html)
	}
	if status := harness.form(requestID, "approve", "wrong-secret").Code; status != http.StatusUnauthorized {
		t.Fatalf("wrong secret = %d", status)
	}
	if status, body := poll(); status != http.StatusOK || body["status"] != "pending" {
		t.Fatalf("poll after wrong secret = %d %#v", status, body)
	}
	if status := harness.form(requestID, "approve", strings.Repeat("a", 32)).Code; status != http.StatusOK {
		t.Fatalf("approve = %d", status)
	}
	status, approved := poll()
	if status != http.StatusOK || approved["status"] != "approved" {
		t.Fatalf("approved poll = %d %#v", status, approved)
	}
	if approved["redirectUri"] != "https://auth.example/v1/desktop/auth/server-sign-in/code" {
		t.Fatalf("redirect uri %#v", approved["redirectUri"])
	}
	code := jsonString(t, approved, "code")
	exchange := harness.post("/v1/desktop/auth/session", map[string]any{
		"code":           code,
		"codeVerifier":   verifier,
		"nonce":          "no",
		"state":          "st",
		"redirectUri":    "https://auth.example/v1/desktop/auth/server-sign-in/code",
		"localProfileId": "prof",
	})
	if exchange.Code != http.StatusOK {
		t.Fatalf("exchange = %d, body %s", exchange.Code, exchange.Body.String())
	}
	if jsonString(t, decodeJSON(t, exchange), "accessToken") == "" {
		t.Fatal("missing access token")
	}
	reuse := harness.post("/v1/desktop/auth/session", map[string]any{
		"code":           code,
		"codeVerifier":   verifier,
		"nonce":          "no",
		"state":          "st",
		"redirectUri":    "https://auth.example/v1/desktop/auth/server-sign-in/code",
		"localProfileId": "prof",
	})
	if reuse.Code != http.StatusUnauthorized {
		t.Fatalf("code reuse = %d", reuse.Code)
	}
	if status, _ := poll(); status != http.StatusNotFound {
		t.Fatalf("poll after approval = %d", status)
	}
}

func matchUserCode(value string) (bool, error) {
	if len(value) != 9 || value[4] != '-' {
		return false, nil
	}
	for index, char := range value {
		if index == 4 {
			continue
		}
		if char == '-' || !strings.ContainsRune(userCodeAlphabet, char) {
			return false, nil
		}
	}
	return true, nil
}

func TestIgnoresExtraRequestFieldsRejectsUnknownClaimTokensAndClosesRequests(t *testing.T) {
	harness := newSignInHarness(t, nil)
	request := harness.begin(t)
	requestID := jsonString(t, request, "requestId")
	claimToken := jsonString(t, request, "claimToken")
	if !strings.HasPrefix(jsonString(t, request, "verificationUrl"), "https://auth.example/") {
		t.Fatalf("verification url %q", request["verificationUrl"])
	}
	extras := harness.post("/v1/server-sign-in/requests", map[string]any{
		"clientId":            "orca-server",
		"scope":               "user",
		"codeChallenge":       strings.Repeat("c", 43),
		"codeChallengeMethod": "S256",
		"state":               "st",
		"nonce":               "no",
		"localProfileId":      "prof",
		"machineLabel":        "box",
		"machinePlatform":     "linux",
		"previousUserId":      "u1",
		"previousEmail":       "old@example.com",
		"linkOwnerUserIds":    []string{"a"},
		"linkedBotNames":      []string{"b"},
	})
	if extras.Code != http.StatusOK {
		t.Fatalf("extras status = %d, body %s", extras.Code, extras.Body.String())
	}
	extrasBody := decodeJSON(t, extras)
	if extrasBody["intervalSeconds"].(float64) != 5 || extrasBody["expiresInSeconds"].(float64) != 600 {
		t.Fatalf("unexpected extras timing %#v", extrasBody)
	}
	if status := harness.post("/v1/server-sign-in/requests/poll", map[string]any{"requestId": requestID, "claimToken": "wrong"}).Code; status != http.StatusNotFound {
		t.Fatalf("wrong claim = %d", status)
	}
	if status := harness.post("/v1/server-sign-in/requests/poll", map[string]any{"requestId": "nope", "claimToken": "x"}).Code; status != http.StatusNotFound {
		t.Fatalf("unknown request = %d", status)
	}
	if status := harness.post("/v1/server-sign-in/requests/close", map[string]any{"requestId": requestID, "claimToken": claimToken}).Code; status != http.StatusOK {
		t.Fatalf("close = %d", status)
	}
	if status := harness.post("/v1/server-sign-in/requests/poll", map[string]any{"requestId": requestID, "claimToken": claimToken}).Code; status != http.StatusNotFound {
		t.Fatalf("poll after close = %d", status)
	}
	if status := harness.post("/v1/server-sign-in/requests/close", map[string]any{"requestId": requestID, "claimToken": claimToken}).Code; status != http.StatusNotFound {
		t.Fatalf("second close = %d", status)
	}
}

func TestReturnsDeniedAfterExplicitDenial(t *testing.T) {
	harness := newSignInHarness(t, nil)
	request := harness.begin(t)
	requestID := jsonString(t, request, "requestId")
	claimToken := jsonString(t, request, "claimToken")
	poll := func() map[string]any {
		return decodeJSON(t, harness.post("/v1/server-sign-in/requests/poll", map[string]any{"requestId": requestID, "claimToken": claimToken}))
	}
	if status := harness.form(requestID, "deny", strings.Repeat("a", 32)).Code; status != http.StatusOK {
		t.Fatalf("deny = %d", status)
	}
	if body := poll(); body["status"] != "denied" {
		t.Fatalf("poll = %#v", body)
	}
	if body := poll(); body["status"] != "denied" {
		t.Fatalf("second poll = %#v", body)
	}
	if status := harness.form(requestID, "approve", strings.Repeat("a", 32)).Code; status != http.StatusOK {
		t.Fatalf("approve after deny = %d", status)
	}
	if body := poll(); body["status"] != "denied" {
		t.Fatalf("poll after approve = %#v", body)
	}
}

func TestExpiresPendingRequestsAfterSixHundredSeconds(t *testing.T) {
	harness := newSignInHarness(t, nil)
	request := harness.begin(t)
	requestID := jsonString(t, request, "requestId")
	claimToken := jsonString(t, request, "claimToken")
	base := time.Now()
	harness.service.nowFn = func() time.Time { return base.Add(600_001 * time.Millisecond) }
	poll := harness.post("/v1/server-sign-in/requests/poll", map[string]any{"requestId": requestID, "claimToken": claimToken})
	if poll.Code != http.StatusOK {
		t.Fatalf("poll = %d", poll.Code)
	}
	if body := decodeJSON(t, poll); body["status"] != "expired" {
		t.Fatalf("poll = %#v", body)
	}
	if status := harness.form(requestID, "approve", strings.Repeat("a", 32)).Code; status != http.StatusGone {
		t.Fatalf("approve after expiry = %d", status)
	}
}

func TestRejectsServerSignInWhenUpstreamOIDCIsConfigured(t *testing.T) {
	harness := newSignInHarness(t, &UpstreamConfig{Issuer: "https://id.example", ClientID: "id-client", AllowAny: true})
	start := harness.post("/v1/server-sign-in/requests", map[string]any{
		"clientId":            "orca-server",
		"scope":               "user",
		"codeChallenge":       strings.Repeat("c", 43),
		"codeChallengeMethod": "S256",
		"state":               "st",
		"nonce":               "no",
		"localProfileId":      "prof",
		"machineLabel":        "box",
		"machinePlatform":     "linux",
	})
	if start.Code != http.StatusNotImplemented {
		t.Fatalf("start status = %d", start.Code)
	}
	body := decodeJSON(t, start)
	if body["error"] != "server_sign_in_requires_admin_secret" {
		t.Fatalf("start body %#v", body)
	}
	page := serve(harness.service, httptest.NewRequest(http.MethodGet, "https://auth.example/v1/server-sign-in/approve?request=x", nil))
	if page.Code != http.StatusNotImplemented {
		t.Fatalf("approval page = %d", page.Code)
	}
	if !strings.Contains(page.Body.String(), "admin-secret mode") {
		t.Fatalf("approval page body %s", page.Body.String())
	}
}
