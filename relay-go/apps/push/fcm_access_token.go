package main

// Runtime substitution for cloud/apps/push/src/providers/fcm/fcm-access-token.ts:
// google-auth-library is not a pinned dependency, so Application Default
// Credentials are read directly (service-account JSON via
// GOOGLE_APPLICATION_CREDENTIALS, else the GCE metadata server) with local
// caching/refresh.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	fcmMetadataTokenURL   = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
	fcmTokenRefreshSkewMs = int64(60_000)
)

type serviceAccountCredentials struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

type cachedAccessToken struct {
	token     string
	expiresAt int64
}

type fcmAccessTokenProvider struct {
	mu     sync.Mutex
	cached cachedAccessToken
	now    func() int64
	client *http.Client
}

// CreateFcmAccessTokenProvider returns a cached ADC access-token source.
func CreateFcmAccessTokenProvider() func(ctx context.Context) (string, error) {
	provider := &fcmAccessTokenProvider{
		now:    func() int64 { return time.Now().UnixMilli() },
		client: &http.Client{Timeout: 10 * time.Second},
	}
	return provider.token
}

func (p *fcmAccessTokenProvider) token(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if p.cached.token != "" && now < p.cached.expiresAt-fcmTokenRefreshSkewMs {
		return p.cached.token, nil
	}
	token, lifetimeMs, err := p.fetch(ctx, now)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", errors.New("fcm_access_token_unavailable")
	}
	p.cached = cachedAccessToken{token: token, expiresAt: now + lifetimeMs}
	return token, nil
}

func (p *fcmAccessTokenProvider) fetch(ctx context.Context, now int64) (string, int64, error) {
	if path := os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"); path != "" {
		return p.fetchServiceAccount(ctx, path, now)
	}
	return p.fetchMetadata(ctx)
}

func (p *fcmAccessTokenProvider) fetchServiceAccount(ctx context.Context, path string, now int64) (string, int64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", 0, err
	}
	var credentials serviceAccountCredentials
	if err := json.Unmarshal(raw, &credentials); err != nil {
		return "", 0, err
	}
	tokenURI := credentials.TokenURI
	if tokenURI == "" {
		tokenURI = "https://oauth2.googleapis.com/token"
	}
	assertion, err := signServiceAccountJWT(credentials, tokenURI, now)
	if err != nil {
		return "", 0, err
	}
	form := url.Values{}
	form.Set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
	form.Set("assertion", assertion)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURI, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	request.Header.Set("content-type", "application/x-www-form-urlencoded")
	response, err := p.client.Do(request)
	if err != nil {
		return "", 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", 0, err
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 || parsed.AccessToken == "" {
		return "", 0, errors.New("fcm_access_token_unavailable")
	}
	expiresIn := parsed.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	return parsed.AccessToken, expiresIn * 1000, nil
}

func (p *fcmAccessTokenProvider) fetchMetadata(ctx context.Context) (string, int64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, fcmMetadataTokenURL, nil)
	if err != nil {
		return "", 0, err
	}
	request.Header.Set("Metadata-Flavor", "Google")
	response, err := p.client.Do(request)
	if err != nil {
		return "", 0, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return "", 0, err
	}
	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, err
	}
	if response.StatusCode != http.StatusOK || parsed.AccessToken == "" {
		return "", 0, errors.New("fcm_access_token_unavailable")
	}
	expiresIn := parsed.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = 3600
	}
	return parsed.AccessToken, expiresIn * 1000, nil
}

func signServiceAccountJWT(credentials serviceAccountCredentials, audience string, now int64) (string, error) {
	block, _ := pem.Decode([]byte(credentials.PrivateKey))
	if block == nil {
		return "", errors.New("service_account_key_not_pem")
	}
	var key *rsa.PrivateKey
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return "", errors.New("service_account_key_not_rsa")
		}
		key = rsaKey
	} else if rsaKey, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = rsaKey
	} else {
		return "", errors.New("service_account_key_unparseable")
	}
	header := base64.RawURLEncoding.EncodeToString(marshalJSONNoEscape(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{"RS256", "JWT"}))
	seconds := now / 1000
	claims := base64.RawURLEncoding.EncodeToString(marshalJSONNoEscape(struct {
		Iss   string `json:"iss"`
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
		Iat   int64  `json:"iat"`
		Exp   int64  `json:"exp"`
	}{credentials.ClientEmail, FCMScope, audience, seconds, seconds + 3600}))
	signingInput := header + "." + claims
	digest := sha256.Sum256([]byte(signingInput))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s.%s", signingInput, base64.RawURLEncoding.EncodeToString(signature)), nil
}
