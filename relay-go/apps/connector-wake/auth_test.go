package main

// Port of cloud/apps/connector-wake/test/auth.test.ts: the publisher's admin
// token and the desktop's wake token, without a browser runtime.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testAdminIssuer = "https://connector.test.invalid"

func randomKey(t *testing.T) string {
	t.Helper()
	bytes := make([]byte, 36)
	if _, err := rand.Read(bytes); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(bytes)
}

func newES256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func jwkFor(key *ecdsa.PrivateKey, kid string) map[string]string {
	return map[string]string{
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))),
		"y":   base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32))),
		"kid": kid,
		"alg": "ES256",
	}
}

func inlineJWKS(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"keys": []map[string]string{jwkFor(key, "test")}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type testHost struct{ Sub, Mid, HostID string }

func newHost(t *testing.T) testHost {
	t.Helper()
	midBytes := make([]byte, 18)
	if _, err := rand.Read(midBytes); err != nil {
		t.Fatal(err)
	}
	sub := "acct-" + base64.RawURLEncoding.EncodeToString(midBytes[:6])
	mid := base64.RawURLEncoding.EncodeToString(midBytes)
	return testHost{Sub: sub, Mid: mid, HostID: sub + ":" + mid}
}

type mintOptions struct {
	Issuer    string
	Audience  string
	Purpose   string
	ExpiresAt int64
	Iat       int64
	Nbf       int64
	Kid       string
	Exp       bool
	UseExp    bool
}

func mintWake(t *testing.T, key *ecdsa.PrivateKey, host testHost, options mintOptions) string {
	t.Helper()
	if options.Audience == "" {
		options.Audience = "orca-connector-wake"
	}
	if options.Purpose == "" {
		options.Purpose = "connector-wake"
	}
	if options.Kid == "" {
		options.Kid = "test"
	}
	claims := jwt.MapClaims{
		"purpose": options.Purpose,
		"mid":     host.Mid,
		"sub":     host.Sub,
		"aud":     options.Audience,
	}
	now := time.Now().Unix()
	if options.Iat != 0 {
		claims["iat"] = options.Iat
	} else {
		claims["iat"] = now
	}
	if options.Nbf != 0 {
		claims["nbf"] = options.Nbf
	}
	if options.UseExp {
		claims["exp"] = options.ExpiresAt
	} else if options.ExpiresAt != 0 {
		claims["exp"] = options.ExpiresAt
	} else {
		claims["exp"] = now + 300
	}
	if options.Issuer != "" {
		claims["iss"] = options.Issuer
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = options.Kid
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func adminRequest(t *testing.T, body string, claims map[string]any, key string) *http.Request {
	t.Helper()
	tokenClaims := jwt.MapClaims{
		"purpose":    "connector-wake-admin",
		"op":         "wake",
		"bodySha256": AdminBodySHA256([]byte(body)),
		"iat":        time.Now().Unix(),
		"exp":        time.Now().Unix() + 60,
		"aud":        "orca-connector-wake-admin",
		"iss":        testAdminIssuer,
	}
	for name, value := range claims {
		tokenClaims[name] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, tokenClaims)
	signed, err := token.SignedString([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "https://wake.test/__admin/wake", strings.NewReader(body))
	request.Header.Set("authorization", "Bearer "+signed)
	request.Header.Set("content-length", strconv.Itoa(len(body)))
	return request
}

func TestAdminWakeToken(t *testing.T) {
	key := randomKey(t)
	next := randomKey(t)
	other := randomKey(t)
	env := &Env{WakeAdminKey: key, WakeAdminKeyNext: next, WakeAdminIssuer: testAdminIssuer}
	body := `{"hosts":["` + newHost(t).HostID + `"]}`
	cases := []struct {
		name   string
		claims map[string]any
		key    string
		wantOK bool
	}{
		{"signed body", nil, key, true},
		{"rotation key", nil, next, true},
		{"wrong key", nil, other, false},
		{"other body hash", map[string]any{"bodySha256": AdminBodySHA256([]byte(`{"hosts":[]}`))}, key, false},
		{"other op", map[string]any{"op": "erase"}, key, false},
		{"other purpose", map[string]any{"purpose": "edge-admin"}, key, false},
	}
	for _, testCase := range cases {
		request := adminRequest(t, body, testCase.claims, testCase.key)
		verified, ok := VerifyAdminRequest(env, request, "wake")
		if ok != testCase.wantOK {
			t.Fatalf("%s: ok = %v", testCase.name, ok)
		}
		if ok && string(verified.Body) != body {
			t.Fatalf("%s: body = %s", testCase.name, verified.Body)
		}
	}
}

func TestWakeTokenVerification(t *testing.T) {
	key := newES256Key(t)
	env := &Env{WakeJWKS: inlineJWKS(t, key)}
	host := newHost(t)
	valid := mintWake(t, key, host, mintOptions{})
	result := VerifyWakeToken(env, valid)
	if !result.OK || result.HostID != host.HostID {
		t.Fatalf("valid token = %+v", result)
	}
	wrongAudience := mintWake(t, key, host, mintOptions{Audience: "orca-connector"})
	if result := VerifyWakeToken(env, wrongAudience); result.OK || result.Code != WakeRefuseAud {
		t.Fatalf("wrong audience = %+v", result)
	}
	wrongPurpose := mintWake(t, key, host, mintOptions{Purpose: "connector-host"})
	if result := VerifyWakeToken(env, wrongPurpose); result.OK || result.Code != WakeRefuseClaims {
		t.Fatalf("wrong purpose = %+v", result)
	}
	shortMid := host
	shortMid.Mid = "health"
	shortMid.HostID = "canary:health"
	shortToken := mintWake(t, key, shortMid, mintOptions{})
	if result := VerifyWakeToken(env, shortToken); result.OK || result.Code != WakeRefuseClaims {
		t.Fatalf("short mid = %+v", result)
	}

	now := time.Now().Unix()
	code := func(token string) WakeRefuseCode {
		result := VerifyWakeToken(env, token)
		if result.OK {
			return ""
		}
		if result.Reason == "invalid" {
			return result.Code
		}
		return WakeRefuseCode(result.Reason)
	}
	if got := code(mintWake(t, key, host, mintOptions{Iat: now - 600, ExpiresAt: now - 300})); got != WakeRefuseExp {
		t.Fatalf("expired code = %s", got)
	}
	if got := code(mintWake(t, key, host, mintOptions{Iat: now, Nbf: now + 300})); got != WakeRefuseNbf {
		t.Fatalf("nbf code = %s", got)
	}
	// A future iat alone is accepted: jose checks iat only under maxTokenAge.
	if got := code(mintWake(t, key, host, mintOptions{Iat: now + 300})); got != "" {
		t.Fatalf("future iat code = %s", got)
	}
	if got := code(mintWake(t, key, host, mintOptions{Kid: "rotated"})); got != WakeRefuseKid {
		t.Fatalf("rotated kid code = %s", got)
	}
	other := newES256Key(t)
	if got := code(mintWake(t, other, host, mintOptions{})); got != WakeRefuseSignature {
		t.Fatalf("other key code = %s", got)
	}
	if got := code("not-a-jwt"); got != WakeRefuseMalformed {
		t.Fatalf("malformed code = %s", got)
	}
	if got := code(mintWake(t, key, host, mintOptions{})); got != "" {
		t.Fatalf("valid code = %s", got)
	}

	// ES256 only.
	hmacToken := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": host.Sub, "mid": host.Mid, "purpose": "connector-wake", "exp": now + 300})
	signed, _ := hmacToken.SignedString([]byte("secret"))
	if got := code(signed); got != WakeRefuseAlg {
		t.Fatalf("hs256 code = %s", got)
	}
}

type collectedPoint struct {
	Indexes []string
	Blobs   []string
	Doubles []float64
}

type collectingSink struct{ points []collectedPoint }

func (sink *collectingSink) WriteDataPoint(point MetricsDataPoint) {
	sink.points = append(sink.points, collectedPoint{point.Indexes, point.Blobs, point.Doubles})
}

func TestMetricBlobs(t *testing.T) {
	sink := &collectingSink{}
	env := &Env{Metrics: sink, EdgeVersion: "test-1"}
	Metric(env, Refuse, 1, "401", nil, "token", "SA/GRU", "nbf")
	Metric(env, SocketOpen, 1, "new", nil, "", "EU/FRA", "")
	want := [][]string{
		{"refuse", "401", "test-1", "token", "SA/GRU", "nbf"},
		{"socket_open", "new", "test-1", "", "EU/FRA", ""},
	}
	if len(sink.points) != len(want) {
		t.Fatalf("points = %d", len(sink.points))
	}
	for i := range want {
		if strings.Join(sink.points[i].Blobs, "|") != strings.Join(want[i], "|") {
			t.Fatalf("blobs[%d] = %v", i, sink.points[i].Blobs)
		}
	}
}
