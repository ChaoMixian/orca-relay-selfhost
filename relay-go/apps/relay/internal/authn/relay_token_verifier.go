package authn

// Port of cloud/apps/relay/src/authentication/relay-token-verifier.ts.

import (
	"encoding/json"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
)

// RelayTokenClaims is the host-control token payload after validation.
type RelayTokenClaims struct {
	Sub         string  `json:"sub"`
	Prof        string  `json:"prof"`
	Org         *string `json:"org,omitempty"`
	RelayHostID string  `json:"relayHostId"`
	Purpose     string  `json:"purpose"`
	Exp         int64   `json:"exp"`
}

var relayHostIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)

// CreateRelayTokenVerifier verifies host-control tokens against the auth
// issuer's ES256 keys. A nil jwks uses the stale-if-error set for cfg.JwksURL.
func CreateRelayTokenVerifier(
	cfg config.RelayConfig,
	jwks RelayJWKSet,
) func(token string) (RelayTokenClaims, bool) {
	if jwks == nil {
		created, err := NewStaleIfErrorJWKSet(cfg.JwksURL, nil)
		if err != nil {
			return func(string) (RelayTokenClaims, bool) { return RelayTokenClaims{}, false }
		}
		jwks = created
	}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithIssuer(cfg.AuthIssuer),
		jwt.WithAudience(cfg.AuthAudience),
		jwt.WithExpirationRequired(),
	)
	return func(token string) (RelayTokenClaims, bool) {
		claims := &relayJWTClaims{}
		parsed, err := parser.ParseWithClaims(token, claims, jwks.Keyfunc)
		if err != nil || !parsed.Valid {
			return RelayTokenClaims{}, false
		}
		return validateRelayTokenClaims(claims)
	}
}

// ReadBearer extracts the token from `Bearer <token>`.
func ReadBearer(value string) (string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(value, prefix) {
		return "", false
	}
	token := value[len(prefix):]
	if token == "" || strings.IndexFunc(token, unicode.IsSpace) >= 0 {
		return "", false
	}
	return token, true
}

// relayJWTClaims carries the registered claims the parser validates plus the
// schema fields returned to callers.
type relayJWTClaims struct {
	Sub         string           `json:"sub"`
	Prof        string           `json:"prof"`
	Org         json.RawMessage  `json:"org"`
	RelayHostID string           `json:"relayHostId"`
	Purpose     string           `json:"purpose"`
	Exp         *json.Number     `json:"exp"`
	Issuer      string           `json:"iss"`
	Audience    jwt.ClaimStrings `json:"aud"`
}

func (c *relayJWTClaims) GetExpirationTime() (*jwt.NumericDate, error) {
	if c.Exp == nil {
		return nil, nil
	}
	seconds, err := strconv.ParseFloat(c.Exp.String(), 64)
	if err != nil {
		return nil, err
	}
	whole, fraction := math.Modf(seconds)
	return jwt.NewNumericDate(time.Unix(int64(whole), int64(fraction*1e9))), nil
}

func (c *relayJWTClaims) GetIssuedAt() (*jwt.NumericDate, error) { return nil, nil }

func (c *relayJWTClaims) GetNotBefore() (*jwt.NumericDate, error) { return nil, nil }

func (c *relayJWTClaims) GetIssuer() (string, error) { return c.Issuer, nil }

func (c *relayJWTClaims) GetSubject() (string, error) { return c.Sub, nil }

func (c *relayJWTClaims) GetAudience() (jwt.ClaimStrings, error) { return c.Audience, nil }

func validateRelayTokenClaims(claims *relayJWTClaims) (RelayTokenClaims, bool) {
	if claims.Sub == "" || claims.Prof == "" {
		return RelayTokenClaims{}, false
	}
	var org *string
	if len(claims.Org) > 0 {
		var value string
		if err := json.Unmarshal(claims.Org, &value); err != nil || value == "" {
			return RelayTokenClaims{}, false
		}
		org = &value
	}
	if !relayHostIDPattern.MatchString(claims.RelayHostID) {
		return RelayTokenClaims{}, false
	}
	if claims.Purpose != "host-control" || claims.Exp == nil {
		return RelayTokenClaims{}, false
	}
	expiration, err := strconv.ParseFloat(claims.Exp.String(), 64)
	if err != nil || math.IsNaN(expiration) || math.IsInf(expiration, 0) ||
		expiration <= 0 || math.Trunc(expiration) != expiration ||
		expiration > math.MaxInt64 {
		return RelayTokenClaims{}, false
	}
	return RelayTokenClaims{
		Sub:         claims.Sub,
		Prof:        claims.Prof,
		Org:         org,
		RelayHostID: claims.RelayHostID,
		Purpose:     claims.Purpose,
		Exp:         int64(expiration),
	}, true
}
