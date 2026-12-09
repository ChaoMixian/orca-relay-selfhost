package main

// Port of cloud/apps/connector-wake/src/admin.ts.
//
// Connector -> Worker admin call. The request carries an HS256 token signed
// with the connector's wake admin key, with its own purpose and audience
// (desktops never receive one) and the SHA-256 of the exact request body, so a
// token cannot authorise a different payload.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
	"github.com/golang-jwt/jwt/v5"
)

// AdminOp is one admin operation.
type AdminOp string

// AdminWakeOp is the only admin op the wake Worker serves.
const AdminWakeOp AdminOp = connectorcontract.CONNECTOR_WAKE_ADMIN_OP

// ADMIN_TOKEN_MAX_AGE_S bounds how old a publisher token may be.
const ADMIN_TOKEN_MAX_AGE_S = 120

// AdminVerification is a verified admin request: the exact body it signed.
type AdminVerification struct {
	Body []byte
}

// AdminBodySHA256 is the base64url SHA-256 of the exact body.
func AdminBodySHA256(body []byte) string {
	digest := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// SigningKeys filters out keys shorter than 32 characters; wakeConfig refuses
// them anyway.
func SigningKeys(keys ...string) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if key != "" && len(key) >= 32 {
			out = append(out, key)
		}
	}
	return out
}

// VerifyAdminRequest verifies the bearer token for op over the body.
func VerifyAdminRequest(env *Env, request *http.Request, op AdminOp) (*AdminVerification, bool) {
	issuer := env.WakeAdminIssuer
	if env.WakeAdminKey == "" || issuer == "" {
		return nil, false
	}
	auth := request.Header.Get("authorization")
	token := ""
	if strings.HasPrefix(auth, "Bearer ") {
		token = auth[len("Bearer "):]
	}
	if token == "" {
		return nil, false
	}
	declaredRaw := request.Header.Get("content-length")
	var declared float64
	if declaredRaw != "" {
		parsed, err := strconv.ParseFloat(strings.TrimSpace(declaredRaw), 64)
		if err != nil {
			return nil, false
		}
		declared = parsed
	} else {
		// net/http keeps Content-Length out of Header and in ContentLength;
		// -1 means it was not declared.
		declared = float64(request.ContentLength)
	}
	if !(declared >= 0 && declared <= connectorcontract.CONNECTOR_WAKE_ADMIN_BODY_MAX_BYTES) {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, connectorcontract.CONNECTOR_WAKE_ADMIN_BODY_MAX_BYTES+1))
	if err != nil || len(raw) > connectorcontract.CONNECTOR_WAKE_ADMIN_BODY_MAX_BYTES {
		return nil, false
	}
	for _, key := range SigningKeys(env.WakeAdminKey, env.WakeAdminKeyNext) {
		if verified, ok := VerifyWith(env, token, key, issuer, op, raw); ok {
			return verified, true
		}
	}
	return nil, false
}

// VerifyWith verifies one signing key.
func VerifyWith(env *Env, token, key, issuer string, op AdminOp, raw []byte) (*AdminVerification, bool) {
	claims := jwt.MapClaims{}
	parsed, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return []byte(key), nil
	}, jwt.WithValidMethods([]string{"HS256"}), jwt.WithAudience(connectorcontract.CONNECTOR_WAKE_ADMIN_AUDIENCE), jwt.WithIssuer(issuer), jwt.WithJSONNumber())
	if err != nil || !parsed.Valid {
		return nil, false
	}
	iat, ok := numericClaim(claims["iat"])
	if !ok {
		return nil, false
	}
	// maxTokenAge: iat must be present, no more than 120 seconds old, and not
	// in the future.
	age := float64(env.now().Unix()) - iat
	if age > ADMIN_TOKEN_MAX_AGE_S || age < 0 {
		return nil, false
	}
	purpose, _ := claims["purpose"].(string)
	if purpose != connectorcontract.CONNECTOR_WAKE_ADMIN_PURPOSE {
		return nil, false
	}
	claimOp, _ := claims["op"].(string)
	if claimOp != string(op) {
		return nil, false
	}
	bodySHA, _ := claims["bodySha256"].(string)
	if bodySHA != AdminBodySHA256(raw) {
		return nil, false
	}
	var body any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, false
	}
	return &AdminVerification{Body: raw}, true
}

func numericClaim(value any) (float64, bool) {
	switch typed := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseFloat(string(typed), 64)
		if err != nil {
			return 0, false
		}
		return parsed, true
	case float64:
		return typed, true
	default:
		return 0, false
	}
}
