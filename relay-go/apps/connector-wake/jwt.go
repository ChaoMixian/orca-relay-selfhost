package main

// Port of cloud/apps/connector-wake/src/jwt.ts.
//
// Wake token verification, checked at upgrade only: a wake-scoped token from
// auth, never the connector token. Same stale-if-error key cache as the edge,
// plus the process's last good set; "could not get keys" is reported apart
// from "token invalid".

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
	"github.com/golang-jwt/jwt/v5"
)

var wakeMidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// WakeRefuseCode names the check a refused token failed; never anything read
// from the token.
type WakeRefuseCode string

const (
	WakeRefuseMissing   WakeRefuseCode = "missing"
	WakeRefuseExp       WakeRefuseCode = "exp"
	WakeRefuseNbf       WakeRefuseCode = "nbf"
	WakeRefuseIat       WakeRefuseCode = "iat"
	WakeRefuseAud       WakeRefuseCode = "aud"
	WakeRefuseIss       WakeRefuseCode = "iss"
	WakeRefuseSub       WakeRefuseCode = "sub"
	WakeRefuseClaims    WakeRefuseCode = "claims"
	WakeRefuseSignature WakeRefuseCode = "signature"
	WakeRefuseKid       WakeRefuseCode = "kid"
	WakeRefuseAlg       WakeRefuseCode = "alg"
	WakeRefuseMalformed WakeRefuseCode = "malformed"
	WakeRefuseHost      WakeRefuseCode = "host"
	WakeRefuseOther     WakeRefuseCode = "other"
)

// WakeRefuseCodes is the fixed set a refusal's detail comes from.
var WakeRefuseCodes = []WakeRefuseCode{
	WakeRefuseMissing, WakeRefuseExp, WakeRefuseNbf, WakeRefuseIat, WakeRefuseAud,
	WakeRefuseIss, WakeRefuseSub, WakeRefuseClaims, WakeRefuseSignature, WakeRefuseKid,
	WakeRefuseAlg, WakeRefuseMalformed, WakeRefuseHost, WakeRefuseOther,
}

// WakeTokenResult is the verdict on a wake token.
type WakeTokenResult struct {
	OK     bool
	HostID string
	Reason string // "invalid" | "keys_unavailable" when OK is false
	Code   WakeRefuseCode
}

type wakeVerifier struct {
	mu   sync.Mutex
	keys map[string]KeyLookup
	errs map[string]error
}

var wakeVerifiers sync.Map // *Env -> *wakeVerifier

func verifierFor(env *Env) *wakeVerifier {
	if existing, ok := wakeVerifiers.Load(env); ok {
		return existing.(*wakeVerifier)
	}
	verifier := &wakeVerifier{keys: map[string]KeyLookup{}, errs: map[string]error{}}
	actual, _ := wakeVerifiers.LoadOrStore(env, verifier)
	return actual.(*wakeVerifier)
}

func (verifier *wakeVerifier) keysFor(env *Env) (KeyLookup, error) {
	source := env.WakeJWKSURL
	if source == "" {
		source = "inline:" + env.WakeJWKS
	}
	verifier.mu.Lock()
	defer verifier.mu.Unlock()
	if keys, ok := verifier.keys[source]; ok {
		return keys, nil
	}
	if err, ok := verifier.errs[source]; ok {
		return nil, err
	}
	var keys KeyLookup
	var err error
	if url := env.WakeJWKSURL; url != "" {
		remote := NewRemoteJWKS(url, env.httpClient(), env.now)
		remote.Fetch = PersistingFetch(DefaultJWKSCache, url, func(request *http.Request) (*http.Response, error) {
			return env.httpClient().Do(request)
		}, env.now)
		keys = WithPersistedFallback(url, remote.Lookup, DefaultJWKSCache, env.now)
	} else {
		raw := env.WakeJWKS
		if raw == "" {
			raw = `{"keys":[]}`
		}
		var set *JSONWebKeySet
		set, err = ParseJSONWebKeySet([]byte(raw))
		if err == nil {
			keys = set.Lookup
		}
	}
	if err != nil {
		verifier.errs[source] = err
		return nil, err
	}
	verifier.keys[source] = keys
	return keys, nil
}

// VerifyWakeToken verifies a wake token.
func VerifyWakeToken(env *Env, token string) WakeTokenResult {
	keys, keysErr := verifierFor(env).keysFor(env)
	if keysErr != nil {
		return WakeTokenResult{Reason: "invalid", Code: WakeRefuseOther}
	}
	// jose refuses an algorithm it was not told to accept before it looks up keys.
	if header, err := decodeJWTHeader(token); err != nil {
		return WakeTokenResult{Reason: "invalid", Code: WakeRefuseMalformed}
	} else if alg, ok := header["alg"].(string); !ok {
		return WakeTokenResult{Reason: "invalid", Code: WakeRefuseMalformed}
	} else if alg != "ES256" {
		return WakeTokenResult{Reason: "invalid", Code: WakeRefuseAlg}
	}
	claims := jwt.MapClaims{}
	options := []jwt.ParserOption{
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithAudience(connectorcontract.CONNECTOR_WAKE_TOKEN_AUDIENCE),
		jwt.WithJSONNumber(),
	}
	if env.WakeAuthIssuer != "" {
		options = append(options, jwt.WithIssuer(env.WakeAuthIssuer))
	}
	tokenValue, err := jwt.ParseWithClaims(token, claims, func(parsed *jwt.Token) (any, error) {
		return keys(parsed.Header)
	}, options...)
	if err != nil {
		var unavailable KeysUnavailableError
		if errors.As(err, &unavailable) {
			return WakeTokenResult{Reason: "keys_unavailable"}
		}
		return WakeTokenResult{Reason: "invalid", Code: refuseCode(err)}
	}
	if !tokenValue.Valid {
		return WakeTokenResult{Reason: "invalid", Code: WakeRefuseOther}
	}
	hostID, code := hostIDFromClaims(claims)
	if code != "" {
		return WakeTokenResult{Reason: "invalid", Code: code}
	}
	if !connectorcontract.IsHostID(hostID) {
		return WakeTokenResult{Reason: "invalid", Code: WakeRefuseHost}
	}
	return WakeTokenResult{OK: true, HostID: hostID}
}

func decodeJWTHeader(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	header := map[string]any{}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	return header, nil
}

func hostIDFromClaims(claims jwt.MapClaims) (string, WakeRefuseCode) {
	sub, subOK := claims["sub"].(string)
	if !subOK || sub == "" {
		return "", WakeRefuseClaims
	}
	mid, midOK := claims["mid"].(string)
	if !midOK || !wakeMidPattern.MatchString(mid) {
		return "", WakeRefuseClaims
	}
	purpose, purposeOK := claims["purpose"].(string)
	if !purposeOK || purpose != connectorcontract.CONNECTOR_WAKE_TOKEN_PURPOSE {
		return "", WakeRefuseClaims
	}
	if !positiveIntegerClaim(claims["exp"]) {
		return "", WakeRefuseClaims
	}
	return sub + ":" + mid, ""
}

func positiveIntegerClaim(value any) bool {
	var number float64
	switch typed := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseFloat(string(typed), 64)
		if err != nil {
			return false
		}
		number = parsed
	case float64:
		number = typed
	default:
		return false
	}
	if math.IsNaN(number) || math.IsInf(number, 0) || number <= 0 {
		return false
	}
	return number == math.Trunc(number)
}

// refuseCode maps a verification failure to the fixed refusal codes.
func refuseCode(err error) WakeRefuseCode {
	switch {
	case errors.Is(err, ErrJWKSNoMatchingKey), errors.Is(err, ErrJWKSMultipleMatchingKeys):
		return WakeRefuseKid
	case errors.Is(err, jwt.ErrTokenExpired):
		return WakeRefuseExp
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return WakeRefuseNbf
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return WakeRefuseAud
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return WakeRefuseIss
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return WakeRefuseSignature
	case errors.Is(err, jwt.ErrTokenMalformed):
		return WakeRefuseMalformed
	case errors.Is(err, jwt.ErrTokenInvalidClaims):
		return WakeRefuseClaims
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		return WakeRefuseMalformed
	default:
		return WakeRefuseOther
	}
}

var bearerPattern = regexp.MustCompile(`^Bearer ([^\s]+)$`)

// ReadBearer reads a Bearer token from an Authorization header.
func ReadBearer(value string) string {
	matches := bearerPattern.FindStringSubmatch(value)
	if matches == nil {
		return ""
	}
	return matches[1]
}
