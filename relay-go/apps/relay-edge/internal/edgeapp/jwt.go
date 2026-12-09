package edgeapp

// Port of cloud/apps/relay-edge/src/jwt.ts and jwks-persist.ts.
//
// Runtime substitution: Cloudflare's Cache API is not available in-process.
// The same stale-if-error policy is implemented locally: a fetched JWKS is
// trusted for 10 minutes, reused for up to 30 minutes during an auth outage,
// and a cold process with no set reports keys_unavailable rather than invalid.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// HOST_ID matches a relay host id.
var HOST_ID = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)

// RelayJwtResult is one of the two verdicts.
type RelayJwtResult struct {
	OK     bool
	Claims EdgeClaims
	Reason string // 'invalid' | 'keys_unavailable'
}

type edgeJSONWebKey struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

type edgeJWKSet struct {
	Keys []edgeJSONWebKey `json:"keys"`
}

var (
	errJWKSNoMatchingKey       = errors.New("jwks_no_matching_key")
	errJWKSMultipleMatchingKey = errors.New("jwks_multiple_matching_keys")
)

func (set *edgeJWKSet) lookup(header map[string]any) (any, error) {
	algorithm, _ := header["alg"].(string)
	kid, hasKid := header["kid"].(string)
	var match *ecdsa.PublicKey
	matches := 0
	for index := range set.Keys {
		key := &set.Keys[index]
		if key.Kty != "EC" || key.Crv != "P-256" {
			continue
		}
		if hasKid && key.Kid != kid {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if len(key.KeyOps) > 0 && !containsString(key.KeyOps, "verify") {
			continue
		}
		if key.Alg != "" && key.Alg != algorithm {
			continue
		}
		publicKey, err := jwkECDSAKey(key)
		if err != nil {
			continue
		}
		match = publicKey
		matches++
	}
	if matches == 0 {
		return nil, errJWKSNoMatchingKey
	}
	if matches != 1 {
		return nil, errJWKSMultipleMatchingKey
	}
	return match, nil
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func jwkECDSAKey(key *edgeJSONWebKey) (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return nil, err
	}
	if len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, errors.New("invalid P-256 coordinate")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("point not on P-256")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

const (
	jwksMaxStaleMs   = int64(30 * 60 * 1000)
	jwksCacheAgeMs   = int64(10 * 60 * 1000)
	jwksRetryAfterMs = int64(30 * 1000)
)

type remoteJWKS struct {
	url       string
	client    *http.Client
	mu        sync.Mutex
	keys      *edgeJWKSet
	fetchedAt int64
	failedAt  int64
}

func (r *remoteJWKS) keyfunc(token *jwt.Token) (any, error) {
	now := nowMs()
	r.mu.Lock()
	keys := r.keys
	fetchedAt := r.fetchedAt
	failedAt := r.failedAt
	r.mu.Unlock()

	if keys != nil && failedAt != 0 && now-failedAt < jwksRetryAfterMs {
		return keys.lookup(token.Header)
	}
	if keys != nil && fetchedAt != 0 && now-fetchedAt < jwksCacheAgeMs {
		key, err := keys.lookup(token.Header)
		if err == nil || errors.Is(err, errJWKSMultipleMatchingKey) {
			return key, err
		}
		// A set fetched moments ago is auth's answer; do not hammer it for an
		// unknown kid before the same 30 s retry cooldown jose uses.
		if now-fetchedAt < jwksRetryAfterMs {
			return key, err
		}
		// No matching key and the set is older: auth may have rotated.
	}
	loaded, err := r.load()
	if err == nil {
		r.mu.Lock()
		r.keys = loaded
		r.fetchedAt = nowMs()
		r.failedAt = 0
		r.mu.Unlock()
		return loaded.lookup(token.Header)
	}
	r.mu.Lock()
	r.failedAt = nowMs()
	stale := r.keys
	staleAt := r.fetchedAt
	r.mu.Unlock()
	if stale != nil && staleAt != 0 && nowMs()-staleAt <= jwksMaxStaleMs {
		return stale.lookup(token.Header)
	}
	return nil, &keysUnavailableError{}
}

func (r *remoteJWKS) load() (*edgeJWKSet, error) {
	client := r.client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	response, err := client.Get(r.url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("jwks fetch failed")
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	var set edgeJWKSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, err
	}
	return &set, nil
}

type jwtKeySource struct {
	remote   *remoteJWKS
	local    *edgeJWKSet
	setupErr error
}

func newJWTKeySource(env *Env) *jwtKeySource {
	if env.JwksURL != "" {
		if parsed, err := url.Parse(env.JwksURL); err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return &jwtKeySource{setupErr: errors.New("relay_jwks_url_invalid")}
		}
		return &jwtKeySource{remote: &remoteJWKS{url: env.JwksURL}}
	}
	var set edgeJWKSet
	if err := json.Unmarshal([]byte(env.Jwks), &set); err != nil {
		return &jwtKeySource{setupErr: errors.New("relay_jwks_invalid")}
	}
	return &jwtKeySource{local: &set}
}

func (source *jwtKeySource) keyfunc(token *jwt.Token) (any, error) {
	if source.setupErr != nil {
		return nil, source.setupErr
	}
	if source.remote != nil {
		return source.remote.keyfunc(token)
	}
	return source.local.lookup(token.Header)
}

var jwtSources sync.Map // *Env -> *jwtKeySource

func keysFor(env *Env) *jwtKeySource {
	if source, ok := jwtSources.Load(env); ok {
		return source.(*jwtKeySource)
	}
	source := newJWTKeySource(env)
	actual, _ := jwtSources.LoadOrStore(env, source)
	return actual.(*jwtKeySource)
}

type edgeJWTClaims struct {
	Sub         string           `json:"sub"`
	Prof        string           `json:"prof"`
	Org         json.RawMessage  `json:"org"`
	RelayHostID string           `json:"relayHostId"`
	Purpose     string           `json:"purpose"`
	Exp         json.Number      `json:"exp"`
	Issuer      string           `json:"iss"`
	Audience    jwt.ClaimStrings `json:"aud"`
}

func (c *edgeJWTClaims) GetExpirationTime() (*jwt.NumericDate, error) {
	if c.Exp == "" {
		return nil, nil
	}
	seconds, err := strconv.ParseFloat(c.Exp.String(), 64)
	if err != nil {
		return nil, err
	}
	whole := float64(int64(seconds))
	fraction := seconds - whole
	return jwt.NewNumericDate(time.Unix(int64(whole), int64(fraction*1e9))), nil
}

func (c *edgeJWTClaims) GetIssuedAt() (*jwt.NumericDate, error)  { return nil, nil }
func (c *edgeJWTClaims) GetNotBefore() (*jwt.NumericDate, error) { return nil, nil }
func (c *edgeJWTClaims) GetIssuer() (string, error)              { return c.Issuer, nil }
func (c *edgeJWTClaims) GetSubject() (string, error)             { return c.Sub, nil }
func (c *edgeJWTClaims) GetAudience() (jwt.ClaimStrings, error)  { return c.Audience, nil }

// VerifyRelayJWT verifies a host-control token.
func VerifyRelayJWT(env *Env, token string) RelayJwtResult {
	source := keysFor(env)
	if source.setupErr != nil {
		return RelayJwtResult{Reason: "invalid"}
	}
	unavailable := false
	keyfunc := func(t *jwt.Token) (any, error) {
		key, err := source.keyfunc(t)
		if err != nil {
			var missing *keysUnavailableError
			if errors.As(err, &missing) {
				unavailable = true
			}
		}
		return key, err
	}
	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithAudience(env.JWTAudience),
		jwt.WithExpirationRequired(),
	}
	if env.AuthIssuer != "" {
		options = append(options, jwt.WithIssuer(env.AuthIssuer))
	}
	parser := jwt.NewParser(options...)
	claims := &edgeJWTClaims{}
	parsed, err := parser.ParseWithClaims(token, claims, keyfunc)
	if err != nil {
		if unavailable {
			return RelayJwtResult{Reason: "keys_unavailable"}
		}
		return RelayJwtResult{Reason: "invalid"}
	}
	if !parsed.Valid || claims.Sub == "" || claims.Prof == "" || claims.Purpose != "host-control" || !HOST_ID.MatchString(claims.RelayHostID) {
		return RelayJwtResult{Reason: "invalid"}
	}
	if claims.Exp == "" {
		return RelayJwtResult{Reason: "invalid"}
	}
	exp, err := strconv.ParseInt(claims.Exp.String(), 10, 64)
	if err != nil || exp <= 0 {
		return RelayJwtResult{Reason: "invalid"}
	}
	organization := ""
	if len(claims.Org) > 0 {
		if string(claims.Org) == "null" {
			return RelayJwtResult{Reason: "invalid"}
		}
		if err := json.Unmarshal(claims.Org, &organization); err != nil || organization == "" {
			return RelayJwtResult{Reason: "invalid"}
		}
	}
	return RelayJwtResult{OK: true, Claims: EdgeClaims{
		UserID: claims.Sub, ProfileID: claims.Prof, OrganizationID: organization,
		RelayHostID: claims.RelayHostID, Exp: exp * 1000,
	}}
}

type keysUnavailableError struct{}

func (e *keysUnavailableError) Error() string { return "relay_jwks_unavailable" }

// ReadBearer extracts the token from `Bearer <token>` (no whitespace).
func ReadBearer(value string) (string, bool) {
	const prefix = "Bearer "
	if len(value) <= len(prefix) || value[:len(prefix)] != prefix {
		return "", false
	}
	token := value[len(prefix):]
	for _, r := range token {
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' {
			return "", false
		}
	}
	return token, true
}
