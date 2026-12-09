// Package connectorcontract ports the wake channel of
// cloud/packages/connector-contract/src/wake-messages.ts.
package connectorcontract

// Port of cloud/packages/connector-contract/src/wake-messages.ts.

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"unicode/utf16"
)

// CONNECTOR_WAKE_FEATURE: a socket that only says "poll now". A machine lists
// this feature in its hello; only then may the hello answer carry a wake offer.
const CONNECTOR_WAKE_FEATURE = "connector-wake-v1"

const (
	CONNECTOR_WAKE_PATH = "/v1/connector/wake"
	// CONNECTOR_WAKE_GAP_HEADER is the milliseconds since the machine's previous
	// wake socket closed.
	CONNECTOR_WAKE_GAP_HEADER = "x-orca-wake-gap-ms"
	// CONNECTOR_WAKE_TOKEN_AUDIENCE and CONNECTOR_WAKE_TOKEN_PURPOSE identify a
	// wake token minted by auth beside the connector token.
	CONNECTOR_WAKE_TOKEN_AUDIENCE = "orca-connector-wake"
	CONNECTOR_WAKE_TOKEN_PURPOSE  = "connector-wake"
)

// Exact frames, so the server can answer a keepalive without waking the
// host's object. They match the relay's client keepalive frames.
const (
	CONNECTOR_WAKE_FRAME                   = `{"type":"wake"}`
	CONNECTOR_SHARES_CHANGED_FRAME         = `{"type":"shares_changed"}`
	CONNECTOR_WAKE_KEEPALIVE_FRAME         = `{"type":"keepalive"}`
	CONNECTOR_WAKE_KEEPALIVE_ACK_FRAME     = `{"type":"keepalive-ack"}`
	CONNECTOR_WAKE_KEEPALIVE_INTERVAL_MS   = 25_000
	CONNECTOR_WAKE_MAX_INBOUND_FRAME_BYTES = 1024
	CONNECTOR_WAKE_MAX_HOLD_MS             = 5_000
)

// CONNECTOR_WAKE_CLOSE_CODE holds the close codes of the wake socket (relay
// values where the meaning matches).
var CONNECTOR_WAKE_CLOSE_CODE = struct {
	FRAME_TOO_BIG   int
	BAD_TOKEN       int
	COUNTRY_REFUSED int
	REPLACED        int
	LIMITED         int
}{
	FRAME_TOO_BIG:   1009,
	BAD_TOKEN:       4401,
	COUNTRY_REFUSED: 4403,
	REPLACED:        4409,
	LIMITED:         4429,
}

// ConnectorWakeCloseAction is what the machine does after the socket closes.
type ConnectorWakeCloseAction string

const (
	ConnectorWakeCloseRefreshToken ConnectorWakeCloseAction = "refresh-token"
	ConnectorWakeCloseUntilHello   ConnectorWakeCloseAction = "until-hello"
	ConnectorWakeCloseBackoff      ConnectorWakeCloseAction = "backoff"
)

// ConnectorWakeCloseActionFor maps a close code to the machine's action.
func ConnectorWakeCloseActionFor(code int) ConnectorWakeCloseAction {
	switch code {
	case CONNECTOR_WAKE_CLOSE_CODE.BAD_TOKEN:
		return ConnectorWakeCloseRefreshToken
	case CONNECTOR_WAKE_CLOSE_CODE.COUNTRY_REFUSED,
		CONNECTOR_WAKE_CLOSE_CODE.REPLACED,
		CONNECTOR_WAKE_CLOSE_CODE.FRAME_TOO_BIG:
		return ConnectorWakeCloseUntilHello
	default:
		return ConnectorWakeCloseBackoff
	}
}

// Cloud -> wake service: POST /__admin/wake, authenticated by an HS256 token
// with this audience, purpose and op, and the SHA-256 of the exact body.
const (
	CONNECTOR_WAKE_ADMIN_PATH           = "/__admin/wake"
	CONNECTOR_WAKE_ADMIN_AUDIENCE       = "orca-connector-wake-admin"
	CONNECTOR_WAKE_ADMIN_PURPOSE        = "connector-wake-admin"
	CONNECTOR_WAKE_ADMIN_OP             = "wake"
	CONNECTOR_WAKE_ADMIN_MAX_HOSTS      = 500
	CONNECTOR_WAKE_ADMIN_BODY_MAX_BYTES = 256 * 1024
)

// ConnectorWakeKind selects the frame an admin wake delivers.
type ConnectorWakeKind string

const ConnectorWakeKindSharesChanged ConnectorWakeKind = "shares_changed"

// ConnectorWakeOffer is a hello answer's wake offer.
type ConnectorWakeOffer struct {
	WakeURL      string `json:"wakeUrl"`
	SafetyPollMs int64  `json:"safetyPollMs"`
}

// ConnectorWakeAdminRequest is POST /__admin/wake's body.
type ConnectorWakeAdminRequest struct {
	Hosts []string
	// Kind is empty when the body had no kind (the plain wake frame).
	Kind ConnectorWakeKind
}

// ConnectorWakeAdminResponse is the admin answer: counts only, never host ids.
type ConnectorWakeAdminResponse struct {
	Delivered int `json:"delivered"`
	NoSocket  int `json:"noSocket"`
	Error     int `json:"error"`
}

// ConnectorHostIDPattern mirrors ConnectorWakeHostIdSchema's regexp.
var ConnectorHostIDPattern = regexp.MustCompile(`^[^:].*:[A-Za-z0-9_-]{16,64}$`)

// ConnectorHostIDMaxUTF16 mirrors ConnectorWakeHostIdSchema's 256-character cap
// (JavaScript string length counts UTF-16 code units).
const ConnectorHostIDMaxUTF16 = 256

// IsHostID reports whether value is a connector host id (the token's
// `${sub}:${mid}`; mid's alphabet has no ':').
func IsHostID(value string) bool {
	if len(utf16.Encode([]rune(value))) > ConnectorHostIDMaxUTF16 {
		return false
	}
	return ConnectorHostIDPattern.MatchString(value)
}

// IsConnectorWakeKind reports whether kind is the only kind the schema takes.
func IsConnectorWakeKind(kind string) bool {
	return kind == string(ConnectorWakeKindSharesChanged)
}

// ParseConnectorWakeAdminRequest parses and strictly validates an admin body:
// unknown keys, a missing/empty/oversized hosts list, malformed host ids and
// any kind but shares_changed are refused.
func ParseConnectorWakeAdminRequest(raw []byte) (ConnectorWakeAdminRequest, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ConnectorWakeAdminRequest{}, fmt.Errorf("invalid wake admin body: %w", err)
	}
	if fields == nil {
		return ConnectorWakeAdminRequest{}, errors.New("invalid wake admin body: not an object")
	}
	for key := range fields {
		if key != "hosts" && key != "kind" {
			return ConnectorWakeAdminRequest{}, fmt.Errorf("invalid wake admin body: unknown key %q", key)
		}
	}
	rawHosts, ok := fields["hosts"]
	if !ok {
		return ConnectorWakeAdminRequest{}, errors.New("invalid wake admin body: hosts required")
	}
	var hosts []string
	if err := json.Unmarshal(rawHosts, &hosts); err != nil || hosts == nil {
		return ConnectorWakeAdminRequest{}, errors.New("invalid wake admin body: hosts must be an array")
	}
	if len(hosts) < 1 || len(hosts) > CONNECTOR_WAKE_ADMIN_MAX_HOSTS {
		return ConnectorWakeAdminRequest{}, fmt.Errorf("invalid wake admin body: hosts length %d", len(hosts))
	}
	for _, host := range hosts {
		if !IsHostID(host) {
			return ConnectorWakeAdminRequest{}, fmt.Errorf("invalid wake admin body: host id %q", host)
		}
	}
	request := ConnectorWakeAdminRequest{Hosts: hosts}
	if rawKind, ok := fields["kind"]; ok {
		var kind string
		if err := json.Unmarshal(rawKind, &kind); err != nil {
			return ConnectorWakeAdminRequest{}, errors.New("invalid wake admin body: kind must be a string")
		}
		if !IsConnectorWakeKind(kind) {
			return ConnectorWakeAdminRequest{}, fmt.Errorf("invalid wake admin body: kind %q", kind)
		}
		request.Kind = ConnectorWakeKind(kind)
	}
	return request, nil
}

// ParseConnectorWakeOffer validates a wake offer. Extra keys are ignored, as
// the TS object schema is not strict.
func ParseConnectorWakeOffer(raw []byte) (ConnectorWakeOffer, error) {
	var fields struct {
		WakeURL      *string      `json:"wakeUrl"`
		SafetyPollMs *json.Number `json:"safetyPollMs"`
	}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return ConnectorWakeOffer{}, fmt.Errorf("invalid wake offer: %w", err)
	}
	if fields.WakeURL == nil {
		return ConnectorWakeOffer{}, errors.New("invalid wake offer: wakeUrl required")
	}
	if !ValidWakeURL(*fields.WakeURL) {
		return ConnectorWakeOffer{}, errors.New("invalid wake offer: wakeUrl")
	}
	if fields.SafetyPollMs == nil {
		return ConnectorWakeOffer{}, errors.New("invalid wake offer: safetyPollMs required")
	}
	value, err := strconv.ParseFloat(string(*fields.SafetyPollMs), 64)
	if err != nil || value != math.Trunc(value) || value < 30_000 || value > 240_000 {
		return ConnectorWakeOffer{}, errors.New("invalid wake offer: safetyPollMs")
	}
	return ConnectorWakeOffer{WakeURL: *fields.WakeURL, SafetyPollMs: int64(value)}, nil
}

// ParseConnectorHelloWakeOffer reads an offer leniently: one this machine
// cannot read is dropped (nil), so it long-polls instead of failing the hello.
func ParseConnectorHelloWakeOffer(raw []byte) *ConnectorWakeOffer {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	offer, err := ParseConnectorWakeOffer(raw)
	if err != nil {
		return nil
	}
	return &offer
}

// ValidWakeURL mirrors WakeUrlSchema: wss only; plain ws only to loopback.
func ValidWakeURL(value string) bool {
	if len(utf16.Encode([]rune(value))) > 2048 {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" {
		return false
	}
	// WHATWG URL accepts only URLs with a host for these schemes.
	if parsed.Host == "" {
		return false
	}
	if parsed.Scheme == "wss" {
		return true
	}
	if parsed.Scheme != "ws" {
		return false
	}
	host := parsed.Hostname()
	switch host {
	case "localhost", "127.0.0.1", "::1", "[::1]":
		return true
	}
	return false
}

// ConnectorWakeFrame returns the frame an admin wake of kind delivers.
func ConnectorWakeFrame(kind ConnectorWakeKind) string {
	if kind == ConnectorWakeKindSharesChanged {
		return CONNECTOR_SHARES_CHANGED_FRAME
	}
	return CONNECTOR_WAKE_FRAME
}
