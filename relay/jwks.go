package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return b
}

func jsonUnmarshal(raw []byte, out any) error {
	return json.Unmarshal(raw, out)
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// ---- relay token verifier ---------------------------------------------------

type relayClaims struct {
	Sub         string `json:"sub"`
	Prof        string `json:"prof"`
	Org         string `json:"org,omitempty"`
	RelayHostID string `json:"relayHostId"`
	Purpose     string `json:"purpose"`
	Exp         int64  `json:"exp"`
}

type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

type cachedKey struct {
	kid string
	key *ecdsa.PublicKey
}

// tokenVerifier verifies ES256 relay tokens against the configured JWKS URL,
// caching keys and retaining a stale set for up to 30 minutes during outages,
// matching the upstream stale-if-error behaviour.
type tokenVerifier struct {
	url      string
	issuer   string
	audience string
	client   *http.Client

	mu          sync.Mutex
	cache       []jwk
	fetchedAt   time.Time
	lastFailure time.Time
	lastAttempt time.Time
	maxStale    time.Duration
	cacheTTL    time.Duration

	// parsed keys per (search) refresh
	parsed []cachedKey
}

func newTokenVerifier(url, issuer, audience string) *tokenVerifier {
	return &tokenVerifier{
		url:      url,
		issuer:   issuer,
		audience: audience,
		client:   &http.Client{Timeout: 10 * time.Second},
		maxStale: 30 * time.Minute,
		cacheTTL: 10 * time.Minute,
	}
}

func (v *tokenVerifier) hasKeys() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.parsed) > 0
}

// Warm fetches the key set; failure is non-fatal so the process can start before
// the network is ready.
func (v *tokenVerifier) Warm() error {
	_, err := v.refresh()
	return err
}

func (v *tokenVerifier) refresh() ([]jwk, error) {
	v.mu.Lock()
	v.lastAttempt = time.Now()
	v.mu.Unlock()

	req, err := http.NewRequest(http.MethodGet, v.url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("jwks has no keys")
	}
	now := time.Now()
	v.mu.Lock()
	v.cache = doc.Keys
	v.fetchedAt = now
	v.rebuildLocked()
	v.mu.Unlock()
	return doc.Keys, nil
}

func (v *tokenVerifier) rebuildLocked() {
	parsed := v.parsed[:0]
	for _, k := range v.cache {
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		parsed = append(parsed, cachedKey{kid: k.Kid, key: pub})
	}
	v.parsed = parsed
}

func parseJWK(k jwk) (*ecdsa.PublicKey, error) {
	if k.Kty != "EC" || k.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported jwk %s/%s", k.Kty, k.Crv)
	}
	xb, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, err
	}
	yb, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, err
	}
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	if !pub.Curve.IsOnCurve(x, y) {
		return nil, errors.New("jwk point not on curve")
	}
	return pub, nil
}

func (v *tokenVerifier) keyFor(kid string) (*ecdsa.PublicKey, error) {
	now := time.Now()
	v.mu.Lock()
	keys := append([]cachedKey(nil), v.parsed...)
	fresh := !v.fetchedAt.IsZero() && now.Sub(v.fetchedAt) < v.cacheTTL
	attemptedRecently := !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < 30*time.Second
	v.mu.Unlock()

	for _, k := range keys {
		if k.kid == kid {
			return k.key, nil
		}
	}
	// Unknown kid: the auth service rotates keys without overlap, so refetch.
	if !attemptedRecently || v.fetchedAt.IsZero() {
		if _, err := v.refresh(); err == nil {
			v.mu.Lock()
			keys = append([]cachedKey(nil), v.parsed...)
			v.mu.Unlock()
			for _, k := range keys {
				if k.kid == kid {
					return k.key, nil
				}
			}
			return nil, errors.New("jwks has no matching key")
		}
	}
	if !fresh {
		v.mu.Lock()
		age := time.Since(v.fetchedAt)
		stale := append([]cachedKey(nil), v.parsed...)
		v.mu.Unlock()
		if len(stale) > 0 && age < v.maxStale {
			for _, k := range stale {
				if k.kid == kid {
					return k.key, nil
				}
			}
		}
	}
	return nil, errors.New("jwks has no matching key")
}

// Verify checks signature, issuer, audience, expiry and the host-control claim set.
func (v *tokenVerifier) Verify(token string) (*relayClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, err
	}
	if header.Alg != "ES256" {
		return nil, errors.New("unsupported alg")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, err
	}
	iss, _ := payload["iss"].(string)
	if iss != v.issuer {
		return nil, errors.New("issuer mismatch")
	}
	if !audienceMatches(payload["aud"], v.audience) {
		return nil, errors.New("audience mismatch")
	}
	exp := parseMS(payload["exp"])
	if exp <= time.Now().Unix() {
		return nil, errors.New("token expired")
	}
	if payload["purpose"] != "host-control" {
		return nil, errors.New("wrong purpose")
	}
	claims := relayClaims{
		Sub:         stringClaim(payload, "sub"),
		Prof:        stringClaim(payload, "prof"),
		Org:         stringClaim(payload, "org"),
		RelayHostID: stringClaim(payload, "relayHostId"),
		Purpose:     "host-control",
		Exp:         exp,
	}
	if claims.Sub == "" || claims.Prof == "" || len(claims.RelayHostID) != 16 {
		return nil, errors.New("missing claims")
	}
	key, err := v.keyFor(header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature encoding")
	}
	digest := sha256Bytes([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, digest, r, s) {
		return nil, errors.New("bad signature")
	}
	return &claims, nil
}

func audienceMatches(value any, want string) bool {
	switch v := value.(type) {
	case string:
		return v == want
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func stringClaim(payload map[string]any, key string) string {
	s, _ := payload[key].(string)
	return s
}
