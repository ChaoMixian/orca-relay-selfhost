package main

// Port of cloud/apps/push/src/providers/apns/apns-authentication-token.ts.

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"time"
)

// APNSTokenRotationMs is Apple's safe provider-token rotation point.
const APNSTokenRotationMs = int64(50 * 60 * 1000)

func base64URLJSON(value any) string {
	encoded := marshalJSONNoEscape(value)
	return base64.RawURLEncoding.EncodeToString(encoded)
}

func parseAPNSPrivateKey(keyPEM string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, errors.New("apns_key_not_pem")
	}
	if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if key, ok := parsed.(*ecdsa.PrivateKey); ok {
			return key, nil
		}
		return nil, errors.New("apns_key_not_ecdsa")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	return nil, errors.New("apns_key_unparseable")
}

// ApnsAuthenticationToken caches the ES256 provider token.
type ApnsAuthenticationToken struct {
	credentials *ApnsCredentials
	now         func() int64
	rotationMs  int64
	privateKey  *ecdsa.PrivateKey

	mu         sync.Mutex
	cached     string
	issuedAtMs int64
	hasCached  bool
}

// NewApnsAuthenticationToken parses the credential key.
func NewApnsAuthenticationToken(credentials *ApnsCredentials, now func() int64, rotationMs int64) (*ApnsAuthenticationToken, error) {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	if rotationMs == 0 {
		rotationMs = APNSTokenRotationMs
	}
	key, err := parseAPNSPrivateKey(credentials.KeyPEM)
	if err != nil {
		return nil, err
	}
	return &ApnsAuthenticationToken{
		credentials: credentials,
		now:         now,
		rotationMs:  rotationMs,
		privateKey:  key,
	}, nil
}

// Value returns a cached or freshly signed provider token.
func (t *ApnsAuthenticationToken) Value() (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	nowMs := t.now()
	if t.hasCached && nowMs-t.issuedAtMs < t.rotationMs {
		return t.cached, nil
	}
	header := base64URLJSON(struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}{"ES256", t.credentials.KeyID})
	payload := base64URLJSON(struct {
		Iss string `json:"iss"`
		Iat int64  `json:"iat"`
	}{t.credentials.TeamID, nowMs / 1000})
	signingInput := header + "." + payload
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, t.privateKey, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	fillBigInt(signature[:32], r)
	fillBigInt(signature[32:], s)
	token := signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
	t.cached = token
	t.issuedAtMs = nowMs
	t.hasCached = true
	return token, nil
}

func fillBigInt(target []byte, value *big.Int) {
	encoded := value.Bytes()
	copy(target[len(target)-len(encoded):], encoded)
}
