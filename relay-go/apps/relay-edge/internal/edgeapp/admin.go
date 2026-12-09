package edgeapp

// Port of cloud/apps/relay-edge/src/admin.ts.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// ADMIN_AUDIENCE / ADMIN_PURPOSE / ADMIN_TOKEN_MAX_AGE_S.
const (
	ADMIN_AUDIENCE        = "orca-relay-edge-admin"
	ADMIN_PURPOSE         = "edge-admin"
	ADMIN_TOKEN_MAX_AGE_S = 120
	adminBodyMax          = 256 * 1024
	jtiMin                = 16
	jtiMax                = 128
)

// AdminOp is one signed admin operation.
type AdminOp string

const (
	AdminAssign         AdminOp = "assign"
	AdminExport         AdminOp = "export"
	AdminErase          AdminOp = "erase"
	AdminDrain          AdminOp = "drain"
	AdminVerify         AdminOp = "verify"
	AdminListHosts      AdminOp = "list-hosts"
	AdminIndexHost      AdminOp = "index-host"
	AdminEraseUserIndex AdminOp = "erase-user-index"
)

// USER_INDEX_ADMIN_OPS mirrors the list.
var USER_INDEX_ADMIN_OPS = []AdminOp{AdminListHosts, AdminIndexHost, AdminEraseUserIndex}

var eraserOps = map[AdminOp]struct{}{AdminErase: {}, AdminListHosts: {}, AdminEraseUserIndex: {}}

func isUserIndexOp(op AdminOp) bool {
	for _, candidate := range USER_INDEX_ADMIN_OPS {
		if candidate == op {
			return true
		}
	}
	return false
}

// DeviceRow is one relay_devices row.
type DeviceRow struct {
	UserID           string  `json:"user_id"`
	RelayHostID      string  `json:"relay_host_id"`
	RelayDeviceID    string  `json:"relay_device_id"`
	CurrentHash      string  `json:"current_hash"`
	CurrentVersion   int64   `json:"current_version"`
	CurrentExpiresAt int64   `json:"current_expires_at"`
	GraceHash        *string `json:"grace_hash"`
	GraceVersion     *int64  `json:"grace_version"`
	GraceExpiresAt   *int64  `json:"grace_expires_at"`
	RevokedAt        *int64  `json:"revoked_at"`
	UpdatedAt        int64   `json:"updated_at"`
}

// AssignBody is the signed assign payload.
type AssignBody struct {
	UserID          string
	RelayHostID     string
	CellID          string
	AssignmentEpoch int64
	Devices         *[]DeviceRow
	LocationHint    *string
}

// AssignResult is the object's answer.
type AssignResult struct {
	Outcome         string `json:"outcome"`
	AssignmentEpoch int64  `json:"assignmentEpoch"`
}

// VerifyBody is the signed verify payload.
type VerifyBody struct {
	RelayHostID string
	Kind        string
	TokenHash   string
}

// VerifyResult is one of three answers.
type VerifyResult struct {
	Outcome         string `json:"outcome"`
	UserID          string `json:"userId,omitempty"`
	RelayDeviceID   string `json:"relayDeviceId,omitempty"`
	AssignmentEpoch int64  `json:"assignmentEpoch,omitempty"`
}

// ReplayRefusal is the 409 answer for a reused or overflowing jti.
type ReplayRefusal struct {
	Outcome string `json:"outcome"`
}

// AdminReplayGuard is one token's single-use identity.
type AdminReplayGuard struct {
	Jti       string
	ExpiresAt int64
}

// VerifiedAdmin is a verified request: parsed body plus optional replay guard.
type VerifiedAdmin struct {
	Body   any
	Replay *AdminReplayGuard
}

var (
	hostIDPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)
	tokenHashPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	locationHints    = []string{"wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me"}
)

// parseDeviceRow validates DeviceRowSchema (strict).
func parseDeviceRow(raw json.RawMessage) (DeviceRow, error) {
	object, err := decodeObject(raw,
		"user_id", "relay_host_id", "relay_device_id", "current_hash", "current_version",
		"current_expires_at", "grace_hash", "grace_version", "grace_expires_at", "revoked_at", "updated_at")
	if err != nil {
		return DeviceRow{}, err
	}
	var row DeviceRow
	if row.UserID, err = requireString(object, "user_id", minLength(1)); err != nil {
		return row, err
	}
	if row.RelayHostID, err = requireString(object, "relay_host_id", pattern(hostIDPattern)); err != nil {
		return row, err
	}
	if row.RelayDeviceID, err = requireString(object, "relay_device_id", lengthBetween(1, 128)); err != nil {
		return row, err
	}
	if row.CurrentHash, err = requireString(object, "current_hash", lengthBetween(1, 256)); err != nil {
		return row, err
	}
	if row.CurrentVersion, err = requireInt(object, "current_version", nonNegative); err != nil {
		return row, err
	}
	if row.CurrentExpiresAt, err = requireInt(object, "current_expires_at", nonNegative); err != nil {
		return row, err
	}
	if row.GraceHash, err = nullableString(object, "grace_hash", lengthBetween(1, 256)); err != nil {
		return row, err
	}
	if row.GraceVersion, err = nullableInt(object, "grace_version", nonNegative); err != nil {
		return row, err
	}
	if row.GraceExpiresAt, err = nullableInt(object, "grace_expires_at", nonNegative); err != nil {
		return row, err
	}
	if row.RevokedAt, err = nullableInt(object, "revoked_at", nonNegative); err != nil {
		return row, err
	}
	if row.UpdatedAt, err = requireInt(object, "updated_at", nonNegative); err != nil {
		return row, err
	}
	return row, nil
}

func nullableString(object map[string]json.RawMessage, name string, validate func(string) error) (*string, error) {
	raw, ok := object[name]
	if !ok {
		return nil, errSchema
	}
	if isNull(raw) {
		return nil, nil
	}
	value, err := rawString(raw)
	if err != nil {
		return nil, err
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return nil, err
		}
	}
	return &value, nil
}

func nullableInt(object map[string]json.RawMessage, name string, validate func(int64) error) (*int64, error) {
	raw, ok := object[name]
	if !ok {
		return nil, errSchema
	}
	if isNull(raw) {
		return nil, nil
	}
	value, err := rawInt(raw)
	if err != nil {
		return nil, err
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return nil, err
		}
	}
	return &value, nil
}

// parseAssignBody validates AssignBodySchema.
func parseAssignBody(raw []byte) (AssignBody, error) {
	object, err := decodeObject(raw, "userId", "relayHostId", "cellId", "assignmentEpoch", "devices", "locationHint")
	if err != nil {
		return AssignBody{}, err
	}
	var body AssignBody
	if body.UserID, err = requireString(object, "userId", minLength(1)); err != nil {
		return body, err
	}
	if body.RelayHostID, err = requireString(object, "relayHostId", pattern(hostIDPattern)); err != nil {
		return body, err
	}
	if body.CellID, err = requireString(object, "cellId", lengthBetween(1, 64)); err != nil {
		return body, err
	}
	if body.AssignmentEpoch, err = requireInt(object, "assignmentEpoch", positive); err != nil {
		return body, err
	}
	if rawDevices, ok := object["devices"]; ok {
		var items []json.RawMessage
		if err := json.Unmarshal(rawDevices, &items); err != nil || items == nil || len(items) > 64 {
			return body, errSchema
		}
		devices := make([]DeviceRow, 0, len(items))
		for _, item := range items {
			device, err := parseDeviceRow(item)
			if err != nil {
				return body, err
			}
			if device.UserID != body.UserID || device.RelayHostID != body.RelayHostID {
				return body, errSchema
			}
			devices = append(devices, device)
		}
		body.Devices = &devices
	}
	if hint, err := optionalString(object, "locationHint", oneOf(locationHints...)); err != nil {
		return body, err
	} else {
		body.LocationHint = hint
	}
	return body, nil
}

func parseExportBody(raw []byte) (string, error) {
	object, err := decodeObject(raw, "relayHostId")
	if err != nil {
		return "", err
	}
	return requireString(object, "relayHostId", pattern(hostIDPattern))
}

func parseVerifyBody(raw []byte) (VerifyBody, error) {
	object, err := decodeObject(raw, "relayHostId", "kind", "tokenHash")
	if err != nil {
		return VerifyBody{}, err
	}
	var body VerifyBody
	if body.RelayHostID, err = requireString(object, "relayHostId", pattern(hostIDPattern)); err != nil {
		return body, err
	}
	if body.Kind, err = requireString(object, "kind", oneOf("resume", "invite")); err != nil {
		return body, err
	}
	if body.TokenHash, err = requireString(object, "tokenHash", pattern(tokenHashPattern)); err != nil {
		return body, err
	}
	return body, nil
}

func parseEraseBody(raw []byte) (string, string, error) {
	object, err := decodeObject(raw, "userId", "relayHostId")
	if err != nil {
		return "", "", err
	}
	userID, err := requireString(object, "userId", minLength(1))
	if err != nil {
		return "", "", err
	}
	relayHostID, err := requireString(object, "relayHostId", pattern(hostIDPattern))
	return userID, relayHostID, err
}

func parseUserBody(raw []byte) (string, error) {
	object, err := decodeObject(raw, "userId")
	if err != nil {
		return "", err
	}
	return requireString(object, "userId", lengthBetween(1, 256))
}

func parseIndexHostBody(raw []byte) (string, string, error) {
	object, err := decodeObject(raw, "userId", "relayHostId")
	if err != nil {
		return "", "", err
	}
	userID, err := requireString(object, "userId", lengthBetween(1, 256))
	if err != nil {
		return "", "", err
	}
	relayHostID, err := requireString(object, "relayHostId", pattern(hostIDPattern))
	return userID, relayHostID, err
}

func signingKeys(keys ...string) []string {
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if len(key) >= 32 {
			out = append(out, key)
		}
	}
	return out
}

// verifyAdminRequest verifies the bearer token for op over the raw request body.
func verifyAdminRequest(env *Env, authorization string, contentLength int64, hasContentLength bool, raw []byte, op AdminOp) *VerifiedAdmin {
	adminIssuer := env.AdminIssuer
	if env.AdminSigningKey == "" || adminIssuer == "" {
		return nil
	}
	token, ok := ReadBearer(authorization)
	if !ok || token == "" {
		return nil
	}
	if !hasContentLength || contentLength < 0 || contentLength > adminBodyMax {
		return nil
	}
	if len(raw) > adminBodyMax {
		return nil
	}
	type signer struct{ key, issuer string }
	signers := []signer{}
	for _, key := range signingKeys(env.AdminSigningKey, env.AdminSigningKeyNext) {
		signers = append(signers, signer{key, adminIssuer})
	}
	if _, eraser := eraserOps[op]; eraser && env.EraseIssuer != "" {
		for _, key := range signingKeys(env.EraseSigningKey, env.EraseSigningKeyNext) {
			signers = append(signers, signer{key, env.EraseIssuer})
		}
	}
	requireJti := env.AdminRequireJTI == "1"
	for _, candidate := range signers {
		if verified := verifyWith(token, candidate.key, candidate.issuer, op, raw, requireJti); verified != nil {
			return verified
		}
	}
	return nil
}

func verifyWith(token, key, issuer string, op AdminOp, raw []byte, requireJti bool) *VerifiedAdmin {
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"HS256"}),
		jwt.WithAudience(ADMIN_AUDIENCE),
		jwt.WithIssuer(issuer),
		jwt.WithJSONNumber(),
		jwt.WithIssuedAt(),
	)
	claims := jwt.MapClaims{}
	parsed, err := parser.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) {
		return []byte(key), nil
	})
	if err != nil || !parsed.Valid {
		return nil
	}
	if purpose, _ := claims["purpose"].(string); purpose != ADMIN_PURPOSE {
		return nil
	}
	if claimOp, _ := claims["op"].(string); claimOp != string(op) {
		return nil
	}
	digest := sha256.Sum256(raw)
	expected := base64.RawURLEncoding.EncodeToString(digest[:])
	if claimBody, _ := claims["bodySha256"].(string); claimBody != expected {
		return nil
	}
	iatValue, ok := numberClaim(claims["iat"])
	if !ok {
		return nil
	}
	expValue, hasExp := numberClaim(claims["exp"])
	if hasExp && !expValue.Valid() {
		return nil
	}
	now := float64(nowMs()) / 1000
	if now-iatValue.Float() > ADMIN_TOKEN_MAX_AGE_S || iatValue.Float() > now {
		return nil
	}
	lastValid := float64(0)
	if hasExp {
		lastValid = expValue.Float()
	} else {
		lastValid = 1e18
	}
	if maxAge := iatValue.Float() + ADMIN_TOKEN_MAX_AGE_S; maxAge < lastValid {
		lastValid = maxAge
	}
	if now > lastValid {
		return nil
	}
	rawJti, hasJti := claims["jti"]
	var replay *AdminReplayGuard
	if !hasJti {
		if requireJti {
			return nil
		}
	} else {
		jti, ok := rawJti.(string)
		if !ok || len(jti) < jtiMin || len(jti) > jtiMax {
			return nil
		}
		replay = &AdminReplayGuard{Jti: jti, ExpiresAt: int64(lastValid * 1000)}
	}
	var body any
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&body); err != nil {
		return nil
	}
	return &VerifiedAdmin{Body: body, Replay: replay}
}

type numeric interface {
	Float() float64
	Valid() bool
}

type floatClaim float64

func (f floatClaim) Float() float64 { return float64(f) }
func (f floatClaim) Valid() bool    { return true }

type invalidClaim struct{}

func (invalidClaim) Float() float64 { return 0 }
func (invalidClaim) Valid() bool    { return false }

func numberClaim(value any) (numeric, bool) {
	switch typed := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseFloat(typed.String(), 64)
		if err != nil {
			return invalidClaim{}, true
		}
		return floatClaim(parsed), true
	case float64:
		return floatClaim(typed), true
	default:
		if raw, ok := value.(json.RawMessage); ok {
			parsed, err := strconv.ParseFloat(string(raw), 64)
			if err != nil {
				return invalidClaim{}, true
			}
			return floatClaim(parsed), true
		}
		return nil, false
	}
}

// jsonBody parses verified.Body into raw JSON again for schema parsing.
func jsonBody(body any) []byte {
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil
	}
	return encoded
}

// bodyObject returns the JSON object behind a verified body.
func bodyObject(body any) (map[string]any, bool) {
	object, ok := body.(map[string]any)
	return object, ok
}

var errNotObject = errors.New("not an object")
