package edgeapp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testAudience    = "orca-relay"
	testIssuer      = "https://auth.test.invalid"
	testAdminIssuer = "https://director.test.invalid"
	testKey         = "kkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkkk"
)

var testJtiCounter atomic.Uint64

func paddedUint(value uint64) string {
	text := ""
	for value > 0 {
		text = string(rune('a'+value%26)) + text
		value /= 26
	}
	if text == "" {
		text = "a"
	}
	return text
}

type testKeys struct {
	private *ecdsa.PrivateKey
	jwks    string
}

func newTestKeys(t *testing.T) testKeys {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(private.PublicKey.X.FillBytes(make([]byte, 32)))
	y := base64.RawURLEncoding.EncodeToString(private.PublicKey.Y.FillBytes(make([]byte, 32)))
	document, _ := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "EC", "crv": "P-256", "kid": "test", "alg": "ES256", "use": "sig", "x": x, "y": y,
	}}})
	return testKeys{private: private, jwks: string(document)}
}

func (k testKeys) token(t *testing.T, relayHostID, userID string) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub": userID, "prof": "prof-" + userID, "relayHostId": relayHostID, "purpose": "host-control",
		"iss": testIssuer, "aud": testAudience, "exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	token.Header["kid"] = "test"
	signed, err := token.SignedString(k.private)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func adminTokenFor(t *testing.T, op string, body []byte, key, issuer, jti string) string {
	t.Helper()
	digest := sha256.Sum256(body)
	claims := jwt.MapClaims{
		"purpose": "edge-admin", "op": op,
		"bodySha256": base64.RawURLEncoding.EncodeToString(digest[:]),
		"iss":        issuer, "aud": ADMIN_AUDIENCE, "iat": time.Now().Unix(), "exp": time.Now().Add(60 * time.Second).Unix(),
	}
	if jti != "" {
		claims["jti"] = jti
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func newTestEnv(t *testing.T, keys testKeys) *Env {
	t.Helper()
	env := &Env{
		Backend: backendObject, CellID: "edge",
		Jwks: keys.jwks, AuthIssuer: testIssuer, JWTAudience: testAudience,
		PingInterval: 30000, Silence: 75000, OrphanGrace: 4000,
		SweepInterval: 60 * 60 * 1000, LeftRetention: 24 * 60 * 60 * 1000,
		AdminSigningKey: testKey, AdminIssuer: testAdminIssuer,
		Logf: func(string, ...any) {},
	}
	NewRegistry(env)
	t.Cleanup(env.Objects.Close)
	return env
}

func newTestServer(t *testing.T, env *Env) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(&EdgeHandler{Env: env})
	t.Cleanup(server.Close)
	return server
}

func doRequest(t *testing.T, method, url string, headers map[string]string, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func adminSend(t *testing.T, server *httptest.Server, op string, body any, options map[string]string) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	key := testKey
	if options != nil && options["key"] != "" {
		key = options["key"]
	}
	issuer := testAdminIssuer
	if options != nil && options["issuer"] != "" {
		issuer = options["issuer"]
	}
	jti := "jti-" + strings.Repeat("0", 12) + paddedUint(testJtiCounter.Add(1)-1)
	if options != nil {
		if value, ok := options["jti"]; ok {
			jti = value
		}
	}
	tokenOp := op
	if options != nil && options["op"] != "" {
		tokenOp = options["op"]
	}
	token := adminTokenFor(t, tokenOp, raw, key, issuer, jti)
	response := doRequest(t, http.MethodPost, server.URL+"/__admin/"+op, map[string]string{
		"authorization": "Bearer " + token, "content-type": "application/json",
	}, string(raw))
	var payload map[string]any
	_ = json.NewDecoder(response.Body).Decode(&payload)
	return response.StatusCode, payload
}
