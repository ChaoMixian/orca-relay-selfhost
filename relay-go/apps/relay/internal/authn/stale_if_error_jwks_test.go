package authn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
)

type signingKey struct {
	kid     string
	private *ecdsa.PrivateKey
	jwk     map[string]any
}

func testSigningKey(t *testing.T, kid string) signingKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	encode := func(value *big.Int) string {
		return base64.RawURLEncoding.EncodeToString(value.FillBytes(make([]byte, 32)))
	}
	return signingKey{
		kid:     kid,
		private: private,
		jwk: map[string]any{
			"kty": "EC",
			"crv": "P-256",
			"x":   encode(private.X),
			"y":   encode(private.Y),
			"kid": kid,
			"alg": "ES256",
			"use": "sig",
		},
	}
}

type testAuth struct {
	mu    sync.Mutex
	key   signingKey
	up    bool
	calls int
}

func (a *testAuth) fetch(_ context.Context, _ *http.Request) (*http.Response, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	if !a.up {
		return nil, errors.New("fetch failed")
	}
	body, err := json.Marshal(map[string]any{"keys": []any{a.key.jwk}})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}

func (a *testAuth) signedToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	a.mu.Lock()
	key := a.key
	a.mu.Unlock()
	token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims(claims))
	token.Header["kid"] = key.kid
	signed, err := token.SignedString(key.private)
	if err != nil {
		t.Fatalf("SignedString: %v", err)
	}
	return signed
}

const (
	testIssuer   = "https://auth.example.test"
	testAudience = "orca-relay"
)

func relayTokenClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"sub":         "user-1",
		"prof":        "profile-1",
		"relayHostId": "abcdefghijklmnop",
		"purpose":     "host-control",
		"iss":         testIssuer,
		"aud":         testAudience,
		"iat":         now.Unix(),
		"exp":         now.Add(5 * time.Minute).Unix(),
	}
}

func testVerifier(t *testing.T, auth *testAuth, clock *time.Time) func(string) (RelayTokenClaims, bool) {
	t.Helper()
	jwks, err := NewStaleIfErrorJWKSet(
		"https://auth.example.test/.well-known/jwks.json",
		&StaleIfErrorJWKSetOptions{
			Fetch: auth.fetch,
			Now:   func() time.Time { return *clock },
		},
	)
	if err != nil {
		t.Fatalf("NewStaleIfErrorJWKSet: %v", err)
	}
	return CreateRelayTokenVerifier(config.RelayConfig{
		JwksURL:      "https://auth.example.test/.well-known/jwks.json",
		AuthIssuer:   testIssuer,
		AuthAudience: testAudience,
	}, jwks)
}

func TestStaleIfErrorJWKS(t *testing.T) {
	t.Run("bounds the stale set at 30 minutes since the last served set", func(t *testing.T) {
		key := testSigningKey(t, "auth-1")
		auth := &testAuth{key: key, up: true}
		clock := time.Date(2026, 10, 11, 13, 0, 0, 0, time.UTC)
		verify := testVerifier(t, auth, &clock)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); !ok {
			t.Fatal("first token must verify")
		}
		auth.mu.Lock()
		auth.up = false
		auth.mu.Unlock()
		clock = clock.Add(29 * time.Minute)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); !ok {
			t.Fatal("token must verify inside the stale window")
		}
		clock = clock.Add(2 * time.Minute)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); ok {
			t.Fatal("token must not verify past the stale window")
		}
	})

	t.Run("fails closed in a process that has not fetched a set yet", func(t *testing.T) {
		key := testSigningKey(t, "auth-1")
		auth := &testAuth{key: key, up: false}
		clock := time.Date(2026, 10, 11, 13, 0, 0, 0, time.UTC)
		verify := testVerifier(t, auth, &clock)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); ok {
			t.Fatal("must fail closed without a fetched set")
		}
		auth.mu.Lock()
		auth.up = true
		auth.mu.Unlock()
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); !ok {
			t.Fatal("token must verify after auth returns")
		}
	})

	t.Run("picks up a rotated key once auth is back, and drops the rotated-out one", func(t *testing.T) {
		before := testSigningKey(t, "auth-1")
		auth := &testAuth{key: before, up: true}
		clock := time.Date(2026, 10, 11, 13, 0, 0, 0, time.UTC)
		verify := testVerifier(t, auth, &clock)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); !ok {
			t.Fatal("initial token must verify")
		}

		after := testSigningKey(t, "auth-2")
		auth.mu.Lock()
		auth.key = after
		auth.up = false
		auth.mu.Unlock()
		clock = clock.Add(20 * time.Minute)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); ok {
			t.Fatal("a rotated-in key must not verify while auth is down")
		}

		auth.mu.Lock()
		auth.up = true
		auth.mu.Unlock()
		clock = clock.Add(time.Minute)
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); !ok {
			t.Fatal("rotated-in key must verify once auth is back")
		}
		auth.mu.Lock()
		auth.key = before
		auth.mu.Unlock()
		if _, ok := verify(auth.signedToken(t, relayTokenClaims())); ok {
			t.Fatal("rotated-out key must stop verifying")
		}
	})
}

func TestRelayTokenClaimsValidation(t *testing.T) {
	key := testSigningKey(t, "auth-1")
	auth := &testAuth{key: key, up: true}

	t.Run("accepts org", func(t *testing.T) {
		clock := time.Now()
		verify := testVerifier(t, auth, &clock)
		claims := relayTokenClaims()
		claims["org"] = "org-1"
		validated, ok := verify(auth.signedToken(t, claims))
		if !ok || validated.Org == nil || *validated.Org != "org-1" {
			t.Fatalf("claims = %+v ok=%v", validated, ok)
		}
	})

	rejections := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing subject", func(claims map[string]any) { delete(claims, "sub") }},
		{"empty profile", func(claims map[string]any) { claims["prof"] = "" }},
		{"empty org", func(claims map[string]any) { claims["org"] = "" }},
		{"bad host id", func(claims map[string]any) { claims["relayHostId"] = "short" }},
		{"bad purpose", func(claims map[string]any) { claims["purpose"] = "other" }},
		{"no expiration", func(claims map[string]any) { delete(claims, "exp") }},
		{"fractional expiration", func(claims map[string]any) { claims["exp"] = float64(time.Now().Add(time.Hour).Unix()) + 0.5 }},
		{"wrong issuer", func(claims map[string]any) { claims["iss"] = "https://other.example" }},
		{"wrong audience", func(claims map[string]any) { claims["aud"] = "other" }},
	}
	for _, rejection := range rejections {
		t.Run(rejection.name, func(t *testing.T) {
			clock := time.Now()
			verify := testVerifier(t, auth, &clock)
			claims := relayTokenClaims()
			rejection.mutate(claims)
			if _, ok := verify(auth.signedToken(t, claims)); ok {
				t.Fatal("token must be rejected")
			}
		})
	}
}

func TestReadBearer(t *testing.T) {
	if token, ok := ReadBearer("Bearer abc.def"); !ok || token != "abc.def" {
		t.Fatalf("Bearer parse = %q/%v", token, ok)
	}
	for _, value := range []string{"", "bearer abc", "Bearer  abc", "Bearer abc def", "Basic abc"} {
		if _, ok := ReadBearer(value); ok {
			t.Fatalf("%q must be rejected", value)
		}
	}
}
