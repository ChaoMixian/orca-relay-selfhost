package main

// Port of cloud/apps/connector-wake/src/jwks-persist.ts and the key-set half
// of jwt.ts.
//
// The Worker's colo-wide Cache API is replaced by a process-wide JWKSCache:
// the last good JWKS served by auth, for a fresh process whose fetch fails
// (30 minutes at most, the same bound as the cells' stale key set).

import (
	"bytes"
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
	"sync"
	"time"
)

// PERSISTED_JWKS_MAX_STALE_MS is the same 30 min the cells trust a stale key
// set for; it covers only processes that have no set at all.
const PERSISTED_JWKS_MAX_STALE_MS = 30 * 60 * 1000

const (
	jwksCacheMaxAge = 10 * time.Minute
	jwksCooldown    = 30 * time.Second
	jwksFetchLimit  = 5 * time.Second
	jwksBodyLimit   = 1 << 20
)

// ErrJWKSNoMatchingKey mirrors jose's JWKSNoMatchingKey: the set auth served
// is an answer, not an outage, so the persisted fallback must not hide it.
var ErrJWKSNoMatchingKey = errors.New("jwks_no_matching_key")

// ErrJWKSMultipleMatchingKeys is an ambiguous set, not a missing key.
var ErrJWKSMultipleMatchingKeys = errors.New("jwks_multiple_matching_keys")

// KeysUnavailableError means the verifier could not obtain keys to judge the
// token: not a verdict on the token.
type KeysUnavailableError struct{}

func (KeysUnavailableError) Error() string { return "relay_jwks_unavailable" }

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

// JSONWebKeySet is a parsed JWKS document.
type JSONWebKeySet struct {
	Keys []JSONWebKey
}

// ParseJSONWebKeySet parses a set. A set auth would refuse (e.g.
// {"keys":[null]}) is an error, so it can never replace the last good one.
func ParseJSONWebKeySet(raw []byte) (*JSONWebKeySet, error) {
	var document struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if document.Keys == nil {
		return nil, errors.New("jwks keys required")
	}
	set := &JSONWebKeySet{Keys: make([]JSONWebKey, 0, len(document.Keys))}
	for _, rawKey := range document.Keys {
		trimmed := bytes.TrimSpace(rawKey)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, errors.New("jwks key must be an object")
		}
		var key JSONWebKey
		if err := json.Unmarshal(trimmed, &key); err != nil {
			return nil, err
		}
		set.Keys = append(set.Keys, key)
	}
	return set, nil
}

// KeyLookup resolves a JWS protected header to a public key.
type KeyLookup func(protectedHeader map[string]any) (any, error)

func keyUsableFor(key JSONWebKey, alg string) bool {
	if key.Use != "" && key.Use != "sig" {
		return false
	}
	if len(key.KeyOps) > 0 {
		found := false
		for _, op := range key.KeyOps {
			if op == "verify" {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if key.Alg != "" && key.Alg != alg {
		return false
	}
	switch alg {
	case "ES256":
		// jose's ES256 entry requires an EC P-256 key.
		return key.Kty == "EC" && key.Crv == "P-256"
	default:
		return false
	}
}

func (set *JSONWebKeySet) publicKey(key JSONWebKey) (any, error) {
	if key.Kty != "EC" || key.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported jwks key %q", key.Kty)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil {
		return nil, err
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
	if err != nil {
		return nil, err
	}
	if len(xBytes) != 32 || len(yBytes) != 32 {
		return nil, errors.New("invalid P-256 coordinates")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xBytes)
	y := new(big.Int).SetBytes(yBytes)
	if !curve.IsOnCurve(x, y) {
		return nil, errors.New("key not on P-256")
	}
	return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
}

// Lookup implements KeyLookup with jose's key-selection rules: a kid picks one
// key; without one exactly one usable key must match.
func (set *JSONWebKeySet) Lookup(protectedHeader map[string]any) (any, error) {
	alg, _ := protectedHeader["alg"].(string)
	kid, hasKid := protectedHeader["kid"].(string)
	var candidates []JSONWebKey
	for _, key := range set.Keys {
		if !keyUsableFor(key, alg) {
			continue
		}
		if hasKid && key.Kid != kid {
			continue
		}
		candidates = append(candidates, key)
	}
	if len(candidates) == 0 {
		return nil, ErrJWKSNoMatchingKey
	}
	if len(candidates) > 1 {
		return nil, ErrJWKSMultipleMatchingKeys
	}
	return set.publicKey(candidates[0])
}

// JWKSCache stores the last good set, keyed by its URL.
type JWKSCache struct {
	mu   sync.RWMutex
	sets map[string]persistedJWKS
}

type persistedJWKS struct {
	set      *JSONWebKeySet
	storedAt time.Time
}

// NewJWKSCache builds an empty cache.
func NewJWKSCache() *JWKSCache {
	return &JWKSCache{sets: map[string]persistedJWKS{}}
}

// DefaultJWKSCache is the process's colo-wide fallback.
var DefaultJWKSCache = NewJWKSCache()

func (cache *JWKSCache) put(url string, set *JSONWebKeySet, now time.Time) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.sets == nil {
		cache.sets = map[string]persistedJWKS{}
	}
	cache.sets[url] = persistedJWKS{set: set, storedAt: now}
}

// ReadPersistedJWKS returns the cached set when it is younger than 30 minutes.
func (cache *JWKSCache) ReadPersistedJWKS(url string, now time.Time) (*JSONWebKeySet, bool) {
	cache.mu.RLock()
	defer cache.mu.RUnlock()
	stored, ok := cache.sets[url]
	if !ok {
		return nil, false
	}
	if now.Sub(stored.storedAt) > PERSISTED_JWKS_MAX_STALE_MS*time.Millisecond {
		return nil, false
	}
	return stored.set, true
}

// ReadPersistedJWKS reads from the default cache.
func ReadPersistedJWKS(url string, now time.Time) (*JSONWebKeySet, bool) {
	return DefaultJWKSCache.ReadPersistedJWKS(url, now)
}

// JWKSFetchFunc fetches a JWKS document (matching the injectable fetch surface).
type JWKSFetchFunc func(*http.Request) (*http.Response, error)

// PersistingFetch is the key set's fetch, plus a copy of every 200 answer into
// the cache (best effort; never fails a fetch).
func PersistingFetch(cache *JWKSCache, url string, fetch JWKSFetchFunc, now func() time.Time) JWKSFetchFunc {
	if now == nil {
		now = time.Now
	}
	return func(request *http.Request) (*http.Response, error) {
		response, err := fetch(request)
		if err != nil {
			return nil, err
		}
		if response.StatusCode != http.StatusOK {
			return response, nil
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, jwksBodyLimit))
		closeErr := response.Body.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		if set, parseErr := ParseJSONWebKeySet(body); parseErr == nil {
			cache.put(url, set, now())
		}
		response.Body = io.NopCloser(bytes.NewReader(body))
		response.ContentLength = int64(len(body))
		return response, nil
	}
}

// RemoteJWKS is the stale-if-error remote key set.
type RemoteJWKS struct {
	URL      string
	Cache    *JWKSCache
	Fetch    JWKSFetchFunc
	Client   *http.Client
	Now      func() time.Time
	MaxStale time.Duration

	mu        sync.Mutex
	set       *JSONWebKeySet
	fetchedAt time.Time
	failedAt  time.Time
}

// NewRemoteJWKS builds the remote set. URL must be absolute.
func NewRemoteJWKS(rawURL string, client *http.Client, now func() time.Time) *RemoteJWKS {
	if now == nil {
		now = time.Now
	}
	if client == nil {
		client = http.DefaultClient
	}
	return &RemoteJWKS{URL: rawURL, Client: client, Now: now, MaxStale: PERSISTED_JWKS_MAX_STALE_MS * time.Millisecond}
}

func (remote *RemoteJWKS) now() time.Time {
	if remote.Now != nil {
		return remote.Now()
	}
	return time.Now()
}

func (remote *RemoteJWKS) fetchSet() (*JSONWebKeySet, error) {
	request, err := http.NewRequest(http.MethodGet, remote.URL, nil)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), jwksFetchLimit)
	defer cancel()
	request = request.WithContext(ctx)
	response, err := func() (*http.Response, error) {
		if remote.Fetch != nil {
			return remote.Fetch(request)
		}
		return remote.Client.Do(request)
	}()
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks fetch answered %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, jwksBodyLimit))
	if err != nil {
		return nil, err
	}
	return ParseJSONWebKeySet(body)
}

// Lookup implements KeyLookup with a bounded stale-key fallback.
func (remote *RemoteJWKS) Lookup(protectedHeader map[string]any) (any, error) {
	now := remote.now()
	remote.mu.Lock()
	set := remote.set
	fetchedAt := remote.fetchedAt
	failedAt := remote.failedAt
	if set != nil && now.Sub(fetchedAt) < jwksCacheMaxAge {
		remote.mu.Unlock()
		return set.Lookup(protectedHeader)
	}
	if set != nil && now.Sub(fetchedAt) <= remote.MaxStale && !failedAt.IsZero() && now.Sub(failedAt) < jwksCooldown {
		remote.mu.Unlock()
		return set.Lookup(protectedHeader)
	}
	remote.mu.Unlock()

	fresh, err := remote.fetchSet()
	if err == nil {
		remote.mu.Lock()
		remote.set = fresh
		remote.fetchedAt = now
		remote.failedAt = time.Time{}
		remote.mu.Unlock()
		return fresh.Lookup(protectedHeader)
	}

	remote.mu.Lock()
	defer remote.mu.Unlock()
	if remote.set != nil && now.Sub(remote.fetchedAt) <= remote.MaxStale {
		remote.failedAt = now
		return remote.set.Lookup(protectedHeader)
	}
	return nil, err
}

func isKeyVerdict(err error) bool {
	return errors.Is(err, ErrJWKSNoMatchingKey) || errors.Is(err, ErrJWKSMultipleMatchingKeys)
}

// WithPersistedFallback wraps the remote (stale-if-error) lookup: a set auth
// served decides; anything else (fetch error, timeout, non-200, unparsable
// set) tries the persisted set and otherwise reports keys unavailable.
func WithPersistedFallback(url string, remote KeyLookup, cache *JWKSCache, now func() time.Time) KeyLookup {
	if now == nil {
		now = time.Now
	}
	return func(protectedHeader map[string]any) (any, error) {
		key, err := remote(protectedHeader)
		if err == nil {
			return key, nil
		}
		if isKeyVerdict(err) {
			return nil, err
		}
		persisted, ok := cache.ReadPersistedJWKS(url, now())
		if !ok {
			return nil, KeysUnavailableError{}
		}
		key, err = persisted.Lookup(protectedHeader)
		if err != nil {
			// An old stored set lacking a rotated key is not an answer from auth.
			return nil, KeysUnavailableError{}
		}
		return key, nil
	}
}
