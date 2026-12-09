package edgeapp

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestAdminTokenBinding(t *testing.T) {
	env := &Env{AdminSigningKey: testKey, AdminIssuer: testAdminIssuer}
	body := []byte(`{"relayHostId":"AAAAAAAAAAAAAAAA"}`)
	token := adminTokenFor(t, "erase", body, testKey, testAdminIssuer, "jti-0123456789abcdef")
	declared := int64(len(body))
	if verified := verifyAdminRequest(env, "Bearer "+token, declared, true, body, "drain"); verified != nil {
		t.Error("token accepted for another op")
	}
	if verified := verifyAdminRequest(env, "Bearer "+token, declared, true, []byte(`{}`), "erase"); verified != nil {
		t.Error("token accepted for another body")
	}
	if verified := verifyAdminRequest(env, "Bearer "+token, declared, true, body, "erase"); verified == nil {
		t.Error("valid token refused")
	}
}

func TestAdminKeysAndErasureIssuer(t *testing.T) {
	next := strings.Repeat("n", 40)
	eraser := strings.Repeat("e", 40)
	eraserNext := strings.Repeat("r", 40)
	eraserIssuer := "https://erasure.test.invalid"
	body := []byte(`{"relayHostId":"AAAAAAAAAAAAAAAA"}`)
	env := &Env{AdminSigningKey: testKey, AdminIssuer: testAdminIssuer, AdminSigningKeyNext: next}
	declared := int64(len(body))
	primary := adminTokenFor(t, "drain", body, testKey, testAdminIssuer, "jti-0123456789abcdef")
	if verifyAdminRequest(env, "Bearer "+primary, declared, true, body, "drain") == nil {
		t.Error("primary key refused")
	}
	rotation := adminTokenFor(t, "drain", body, next, testAdminIssuer, "jti-0123456789abcdef")
	if verifyAdminRequest(env, "Bearer "+rotation, declared, true, body, "drain") == nil {
		t.Error("next key refused")
	}
	withoutNext := &Env{AdminSigningKey: testKey, AdminIssuer: testAdminIssuer}
	if verifyAdminRequest(withoutNext, "Bearer "+rotation, declared, true, body, "drain") != nil {
		t.Error("unconfigured next key accepted")
	}
	eraseEnv := &Env{AdminSigningKey: testKey, AdminIssuer: testAdminIssuer, EraseSigningKey: eraser, EraseSigningKeyNext: eraserNext, EraseIssuer: eraserIssuer}
	for _, key := range []string{eraser, eraserNext} {
		eraseToken := adminTokenFor(t, "erase", body, key, eraserIssuer, "jti-0123456789abcdef")
		if verifyAdminRequest(eraseEnv, "Bearer "+eraseToken, declared, true, body, "erase") == nil {
			t.Errorf("erase key %s refused", key[:2])
		}
		drainToken := adminTokenFor(t, "drain", body, key, eraserIssuer, "jti-0123456789abcdef")
		if verifyAdminRequest(eraseEnv, "Bearer "+drainToken, declared, true, body, "drain") != nil {
			t.Error("erase key pushed assignments")
		}
		wrongIssuer := adminTokenFor(t, "erase", body, key, testAdminIssuer, "jti-0123456789abcdef")
		if verifyAdminRequest(eraseEnv, "Bearer "+wrongIssuer, declared, true, body, "erase") != nil {
			t.Error("erase key accepted under the director issuer")
		}
	}
}

func TestAdminJtiRules(t *testing.T) {
	body := []byte(`{"relayHostId":"AAAAAAAAAAAAAAAA"}`)
	declared := int64(len(body))
	env := &Env{AdminSigningKey: testKey, AdminIssuer: testAdminIssuer, AdminRequireJTI: "1"}
	without := adminTokenFor(t, "drain", body, testKey, testAdminIssuer, "")
	if verifyAdminRequest(env, "Bearer "+without, declared, true, body, "drain") != nil {
		t.Error("token without jti accepted while required")
	}
	short := adminTokenFor(t, "drain", body, testKey, testAdminIssuer, "short")
	if verifyAdminRequest(env, "Bearer "+short, declared, true, body, "drain") != nil {
		t.Error("short jti accepted")
	}
	valid := adminTokenFor(t, "drain", body, testKey, testAdminIssuer, "jti-0123456789abcdef")
	verified := verifyAdminRequest(env, "Bearer "+valid, declared, true, body, "drain")
	if verified == nil || verified.Replay == nil || verified.Replay.Jti != "jti-0123456789abcdef" {
		t.Fatalf("valid jti refused: %+v", verified)
	}
	expired := adminTokenFor(t, "drain", body, testKey, testAdminIssuer, "jti-0123456789abcdef")
	_ = expired
}

func TestAdmitJti(t *testing.T) {
	now := int64(1_000_000)
	guard := &AdminReplayGuard{Jti: "id-0123456789abcdef", ExpiresAt: now + 10_000}
	first := admitJti(nil, guard, now)
	if first.Outcome != "fresh" || first.Seen[guard.Jti] != guard.ExpiresAt+ADMIN_JTI_SLACK_MS {
		t.Fatalf("first admission = %+v", first)
	}
	second := admitJti(first.Seen, guard, now)
	if second.Outcome != "replay" {
		t.Fatalf("replay outcome = %s", second.Outcome)
	}
	seen := SeenJtis{}
	for index := range ADMIN_JTI_MAX {
		seen["jti-"+strings.Repeat("x", 12)+"-"+string(rune('a'+index%26))] = now + 1000
	}
	// Fill a map of exactly the maximum with distinct ids.
	seen = SeenJtis{}
	for index := range ADMIN_JTI_MAX {
		seen["jti-"+strings.Repeat("y", 10)+"-"+paddedInt(index)] = now + 1000
	}
	full := admitJti(seen, &AdminReplayGuard{Jti: "id-0123456789abcdef", ExpiresAt: now + 10_000}, now)
	if full.Outcome != "jti_full" {
		t.Fatalf("full outcome = %s", full.Outcome)
	}
}

func paddedInt(value int) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func TestAdminHTTPStatusesAndReplay(t *testing.T) {
	keys := newTestKeys(t)
	env := newTestEnv(t, keys)
	server := newTestServer(t, env)
	hostID := "AAAAAAAAAAAAAAAA"
	body := map[string]any{"userId": "user-1", "relayHostId": hostID, "cellId": "edge", "assignmentEpoch": 7, "devices": []any{}}
	status, payload := adminSend(t, server, "assign", body, map[string]string{"jti": "jti-aaaaaaaaaaaaaaaa"})
	if status != http.StatusOK || payload["outcome"] != "applied" {
		t.Fatalf("assign = %d %v", status, payload)
	}
	// The same jti again is a replay.
	raw, _ := json.Marshal(body)
	token := adminTokenFor(t, "assign", raw, testKey, testAdminIssuer, "jti-0123456789abcdef")
	request := func() (int, map[string]any) {
		response := doRequest(t, http.MethodPost, server.URL+"/__admin/assign", map[string]string{
			"authorization": "Bearer " + token, "content-type": "application/json",
		}, string(raw))
		var decoded map[string]any
		_ = json.NewDecoder(response.Body).Decode(&decoded)
		return response.StatusCode, decoded
	}
	firstStatus, first := request()
	secondStatus, second := request()
	if firstStatus != http.StatusOK || first["outcome"] != "unchanged" || secondStatus != http.StatusConflict || second["outcome"] != "replay" {
		t.Fatalf("replay = %d %v / %d %v", firstStatus, first, secondStatus, second)
	}
	status, payload = adminSend(t, server, "export", map[string]any{"relayHostId": hostID}, nil)
	if status != http.StatusOK || payload["outcome"] != "exported" {
		t.Fatalf("export = %d %v", status, payload)
	}
	if payload["assignment"] == nil {
		t.Fatal("export lost the assignment")
	}
	status, payload = adminSend(t, server, "drain", map[string]any{"relayHostId": "BBBBBBBBBBBBBBBB"}, nil)
	if status != http.StatusOK || payload["outcome"] != "idle" {
		t.Fatalf("idle drain = %d %v", status, payload)
	}
	status, _ = adminSend(t, server, "drain", map[string]any{"relayHostId": "short"}, nil)
	if status != http.StatusBadRequest {
		t.Fatalf("bad drain status = %d", status)
	}
	_ = time.Now()
}

func TestRemoteJWKSUnknownKidUsesCooldown(t *testing.T) {
	keys := newTestKeys(t)
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		writer.Header().Set("content-type", "application/json")
		_, _ = writer.Write([]byte(keys.jwks))
	}))
	t.Cleanup(server.Close)
	env := &Env{JwksURL: server.URL, JWTAudience: testAudience, Logf: func(string, ...any) {}}
	source := newJWTKeySource(env)
	known := &jwt.Token{Header: map[string]any{"alg": "ES256", "kid": "test"}}
	if _, err := source.keyfunc(known); err != nil {
		t.Fatalf("known kid: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("initial fetches = %d", hits.Load())
	}
	unknown := &jwt.Token{Header: map[string]any{"alg": "ES256", "kid": "other"}}
	if _, err := source.keyfunc(unknown); !errors.Is(err, errJWKSNoMatchingKey) {
		t.Fatalf("unknown kid error = %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("unknown kid forced a fetch: %d", hits.Load())
	}
}

func TestDatabaseTransientClassification(t *testing.T) {
	if !isDatabaseTransient(&EdgeDatabaseError{Cause: errors.New("dial failed")}) {
		t.Fatal("wrapped connect failure not transient")
	}
	if !isDatabaseTransient(errors.New("connect timeout")) {
		t.Fatal("connect timeout not transient")
	}
	if !isDatabaseTransient(errors.New("Connection terminated unexpectedly")) {
		t.Fatal("terminated connection not transient")
	}
	if isDatabaseTransient(errors.New("constraint failed")) {
		t.Fatal("constraint failure treated as transient")
	}
}

func TestAdminTokenWithoutJtiAcceptedByDefault(t *testing.T) {
	body := []byte(`{"relayHostId":"AAAAAAAAAAAAAAAA"}`)
	declared := int64(len(body))
	env := &Env{AdminSigningKey: testKey, AdminIssuer: testAdminIssuer}
	token := adminTokenFor(t, "drain", body, testKey, testAdminIssuer, "")
	if verified := verifyAdminRequest(env, "Bearer "+token, declared, true, body, "drain"); verified == nil || verified.Replay != nil {
		t.Fatalf("no-jti token = %+v", verified)
	}
}
