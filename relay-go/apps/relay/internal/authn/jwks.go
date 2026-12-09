package authn

// Port of cloud/apps/relay/src/authentication/stale-if-error-jwks.ts.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// What the verifier and local readiness use: a key lookup, the cached set, and
// a refetch.
type RelayJWKSet interface {
	Keyfunc(token *jwt.Token) (any, error)
	JWKS() *JSONWebKeySet
	Reload(ctx context.Context) error
}

// JSONWebKey is one key in a JWKS document.
type JSONWebKey struct {
	Kty    string   `json:"kty"`
	Kid    string   `json:"kid"`
	Alg    string   `json:"alg"`
	Use    string   `json:"use"`
	KeyOps []string `json:"key_ops"`
	Crv    string   `json:"crv"`
	X      string   `json:"x"`
	Y      string   `json:"y"`
}

// JSONWebKeySet is a fetched key set.
type JSONWebKeySet struct {
	Keys []JSONWebKey `json:"keys"`
}

// ErrJWKSNoMatchingKey mirrors jose's JWKSNoMatchingKey: the set auth served is
// an answer, not an outage, so the stale-if-error fallback must not hide it.
var ErrJWKSNoMatchingKey = errors.New("jwks_no_matching_key")

// ErrJWKSMultipleMatchingKeys is a malformed/ambiguous set, not a missing key;
// like jose, it is not retried and may use the stale fallback.
var ErrJWKSMultipleMatchingKeys = errors.New("jwks_multiple_matching_keys")

const (
	// Auth rotates without key overlap: 10min cache + 5min token + 60s grace
	// expires legitimate stale-key tokens by ~16min. 30min caps trust in
	// rotated/leaked keys during outages or isolation; restart purges cache and
	// fails closed until fetch succeeds.
	RelayJwksMaxStaleMs int64 = 30 * 60 * 1000
	// After a failed fetch, verifies use the stale set without waiting on
	// another fetch's timeout.
	jwksFetchRetryAfterMs int64 = 30 * 1000

	jwksCacheMaxAgeMs int64 = 10 * 60 * 1000
	jwksCooldownMs    int64 = 30 * 1000
	jwksFetchTimeout        = 5 * time.Second
)

// JwksFetchFunc fetches a JWKS document, matching the injectable fetch surface.
type JwksFetchFunc func(ctx context.Context, request *http.Request) (*http.Response, error)

// StaleIfErrorJWKSetOptions overrides stale/cache behavior.
type StaleIfErrorJWKSetOptions struct {
	MaxStaleMs *int64
	Fetch      JwksFetchFunc
	Client     *http.Client
	Now        func() time.Time
}

// StaleIfErrorJWKSet is RelayJWKSet with bounded stale-key fallback: a fetch
// outage keeps otherwise valid tokens working until the last served set is
// older than 30 minutes.
type StaleIfErrorJWKSet struct {
	mu         sync.Mutex
	remote     *remoteJWKSet
	maxStaleMs int64
	failedAtMs *int64

	staleFetchedAt int64
	staleLocal     *localJWKSet
}

// NewStaleIfErrorJWKSet builds the set. A url.Parse failure is returned so a
// bad ORCA_RELAY_JWKS_URL cannot silently authenticate nobody.
func NewStaleIfErrorJWKSet(rawURL string, options *StaleIfErrorJWKSetOptions) (*StaleIfErrorJWKSet, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("invalid JWKS URL: %s", rawURL)
	}
	maxStaleMs := RelayJwksMaxStaleMs
	if options != nil && options.MaxStaleMs != nil {
		maxStaleMs = *options.MaxStaleMs
	}
	var fetch JwksFetchFunc
	var client *http.Client
	var now func() time.Time
	if options != nil {
		fetch = options.Fetch
		client = options.Client
		now = options.Now
	}
	remote := newRemoteJWKSet(parsedURL, fetch, client, now)
	return &StaleIfErrorJWKSet{
		remote:     remote,
		maxStaleMs: maxStaleMs,
	}, nil
}

func (s *StaleIfErrorJWKSet) nowMs() int64 {
	return s.remote.now().UnixMilli()
}

func (s *StaleIfErrorJWKSet) staleKeysLocked() (*localJWKSet, bool) {
	fetchedAt := s.remote.fetchedAtMs()
	if fetchedAt == 0 {
		return nil, false
	}
	if s.nowMs()-fetchedAt > s.maxStaleMs {
		return nil, false
	}
	if s.staleLocal == nil || s.staleFetchedAt != fetchedAt {
		jwks := s.remote.jwks()
		if jwks == nil {
			return nil, false
		}
		s.staleLocal = newLocalJWKSet(jwks)
		s.staleFetchedAt = fetchedAt
	}
	return s.staleLocal, true
}

// Keyfunc implements RelayJWKSet.
func (s *StaleIfErrorJWKSet) Keyfunc(token *jwt.Token) (any, error) {
	return s.GetKey(context.Background(), token.Header, token.Raw)
}

// GetKey mirrors the TypeScript getKey, including the failed-fetch cooldown.
func (s *StaleIfErrorJWKSet) GetKey(
	ctx context.Context,
	protectedHeader map[string]any,
	token string,
) (any, error) {
	s.mu.Lock()
	if keys, ok := s.staleKeysLocked(); ok {
		if failedAt := s.failedAtMs; failedAt != nil && s.nowMs()-*failedAt < jwksFetchRetryAfterMs {
			s.mu.Unlock()
			return keys.lookup(protectedHeader)
		}
	}
	s.mu.Unlock()
	key, err := s.remote.key(ctx, protectedHeader)
	if err == nil {
		s.mu.Lock()
		s.failedAtMs = nil
		s.mu.Unlock()
		return key, nil
	}
	if errors.Is(err, ErrJWKSNoMatchingKey) {
		return nil, err
	}
	s.mu.Lock()
	fallback, ok := s.staleKeysLocked()
	if !ok {
		s.mu.Unlock()
		return nil, err
	}
	failedAt := s.nowMs()
	s.failedAtMs = &failedAt
	s.mu.Unlock()
	return fallback.lookup(protectedHeader)
}

// JWKS returns the last successfully fetched set.
func (s *StaleIfErrorJWKSet) JWKS() *JSONWebKeySet {
	return s.remote.jwks()
}

// Reload refetches the key set.
func (s *StaleIfErrorJWKSet) Reload(ctx context.Context) error {
	return s.remote.reload(ctx)
}

type remoteJWKSet struct {
	url    *url.URL
	fetch  JwksFetchFunc
	client *http.Client
	now    func() time.Time

	mu         sync.Mutex
	local      *localJWKSet
	fetchedAt  int64
	pending    chan struct{}
	pendingErr error
}

func newRemoteJWKSet(
	rawURL *url.URL,
	fetch JwksFetchFunc,
	client *http.Client,
	now func() time.Time,
) *remoteJWKSet {
	if now == nil {
		now = time.Now
	}
	if client == nil {
		client = &http.Client{
			Timeout: jwksFetchTimeout,
			// jose fetches with redirect: 'manual'.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &remoteJWKSet{url: rawURL, fetch: fetch, client: client, now: now}
}

func (r *remoteJWKSet) fetchedAtMs() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fetchedAt
}

func (r *remoteJWKSet) jwks() *JSONWebKeySet {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.local == nil {
		return nil
	}
	return r.local.jwks
}

func (r *remoteJWKSet) fresh() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fetchedAt != 0 && r.now().UnixMilli()-r.fetchedAt < jwksCacheMaxAgeMs
}

func (r *remoteJWKSet) coolingDown() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.fetchedAt != 0 && r.now().UnixMilli()-r.fetchedAt < jwksCooldownMs
}

func (r *remoteJWKSet) key(ctx context.Context, header map[string]any) (any, error) {
	r.mu.Lock()
	needsReload := r.local == nil || r.fetchedAt == 0 ||
		r.now().UnixMilli()-r.fetchedAt >= jwksCacheMaxAgeMs
	r.mu.Unlock()
	if needsReload {
		if err := r.reload(ctx); err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	local := r.local
	r.mu.Unlock()
	key, err := local.lookup(header)
	if err == nil {
		return key, nil
	}
	if errors.Is(err, ErrJWKSNoMatchingKey) && !r.coolingDown() {
		if reloadErr := r.reload(ctx); reloadErr != nil {
			return nil, reloadErr
		}
		r.mu.Lock()
		local = r.local
		r.mu.Unlock()
		return local.lookup(header)
	}
	return nil, err
}

func (r *remoteJWKSet) reload(ctx context.Context) error {
	r.mu.Lock()
	if r.pending != nil {
		pending := r.pending
		r.mu.Unlock()
		<-pending
		r.mu.Lock()
		err := r.pendingErr
		r.mu.Unlock()
		return err
	}
	pending := make(chan struct{})
	r.pending = pending
	r.mu.Unlock()

	err := r.fetchAndApply(ctx)

	r.mu.Lock()
	r.pendingErr = err
	r.pending = nil
	close(pending)
	r.mu.Unlock()
	return err
}

func (r *remoteJWKSet) fetchAndApply(ctx context.Context) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url.String(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("accept", "application/json")
	request.Header.Add("accept", "application/jwk-set+json")
	fetchContext, cancel := context.WithTimeout(ctx, jwksFetchTimeout)
	defer cancel()
	request = request.WithContext(fetchContext)
	do := func(ctx context.Context, request *http.Request) (*http.Response, error) {
		return r.client.Do(request)
	}
	if r.fetch != nil {
		do = r.fetch
	}
	response, err := do(fetchContext, request)
	if err != nil {
		return err
	}
	if response == nil {
		return errors.New("jwks fetch returned no response")
	}
	if response.Body != nil {
		defer response.Body.Close()
	}
	if response.StatusCode != http.StatusOK {
		return errors.New("expected 200 OK from the JSON Web Key Set HTTP response")
	}
	if response.Body == nil {
		return errors.New("failed to parse the JSON Web Key Set HTTP response as JSON")
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	var document struct {
		Keys *[]JSONWebKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &document); err != nil {
		return err
	}
	if document.Keys == nil {
		return errors.New("failed to parse the JSON Web Key Set HTTP response as JSON")
	}
	keys := *document.Keys
	r.mu.Lock()
	r.local = newLocalJWKSet(&JSONWebKeySet{Keys: keys})
	r.fetchedAt = r.now().UnixMilli()
	r.mu.Unlock()
	return nil
}

// Keyfunc implements the jwt key lookup for an admin key set. It is separate
// from RelayJWKSet because admin JWKS never uses the stale fallback.
func (r *remoteJWKSet) Keyfunc(token *jwt.Token) (any, error) {
	return r.key(context.Background(), token.Header)
}

type localJWKSet struct {
	jwks *JSONWebKeySet
}

func newLocalJWKSet(jwks *JSONWebKeySet) *localJWKSet {
	return &localJWKSet{jwks: jwks}
}

func (l *localJWKSet) lookup(header map[string]any) (any, error) {
	alg, _ := header["alg"].(string)
	kid, hasKid := header["kid"].(string)
	if !hasKid {
		kid = ""
	}
	var match *ecdsa.PublicKey
	matches := 0
	for index := range l.jwks.Keys {
		key := &l.jwks.Keys[index]
		if !keyCompatible(key, alg, kid, hasKid) {
			continue
		}
		publicKey, err := key.ecdsaPublicKey()
		if err != nil {
			continue
		}
		match = publicKey
		matches++
	}
	if matches == 0 {
		return nil, ErrJWKSNoMatchingKey
	}
	if matches != 1 {
		return nil, ErrJWKSMultipleMatchingKeys
	}
	return match, nil
}

func keyCompatible(key *JSONWebKey, alg, kid string, hasKid bool) bool {
	if key.Kty != "EC" || key.Crv != "P-256" {
		return false
	}
	if hasKid && key.Kid != kid {
		return false
	}
	if key.Use != "" && key.Use != "sig" {
		return false
	}
	if len(key.KeyOps) > 0 && !containsString(key.KeyOps, "verify") {
		return false
	}
	if key.Alg != "" && key.Alg != alg {
		return false
	}
	return true
}

func (key *JSONWebKey) ecdsaPublicKey() (*ecdsa.PublicKey, error) {
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return nil, err
	}
	curve := elliptic.P256()
	if len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, errors.New("invalid P-256 coordinate")
	}
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("public key is not on P-256")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
