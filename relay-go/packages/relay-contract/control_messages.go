package relaycontract

// Port of cloud/packages/relay-contract/src/control-messages.ts.

import (
	"errors"
	"fmt"
	"strings"
)

// RELAY_HOST_CAPABILITIES_HEADER advertises capabilities via the upgrade
// header: strict deployed HostHelloSchema rejects new hello keys.
const RELAY_HOST_CAPABILITIES_HEADER = "x-orca-host-capabilities"

// RELAY_ASSIGNMENT_LEASE_HEADER echoes the director assignment lease on
// upgrade; older cells ignore unknown headers, current cells shadow-check.
const RELAY_ASSIGNMENT_LEASE_HEADER = "x-orca-relay-assignment-lease"

// RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS is advertised before sending
// pendingConns details: legacy strict parsers would reject the entire ack.
const RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS = "pending-conn-details"

// RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME advertises idle regional rehome.
const RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME = "idle-regional-rehome-v1"

// RELAY_HOST_CAPABILITY_CLIENT_KEEPALIVE: the host can send the keepalive below.
// A relay that supports it says so with a keepalive-offer after the hello-ack;
// only then does the host send it. Relays that never offer keep pinging.
const RELAY_HOST_CAPABILITY_CLIENT_KEEPALIVE = "client-keepalive-v1"

// RELAY_CLIENT_KEEPALIVE_FRAME and RELAY_CLIENT_KEEPALIVE_ACK_FRAME are exact
// frames: the edge answers the request without waking the host's object, so
// they never vary.
const (
	RELAY_CLIENT_KEEPALIVE_FRAME     = `{"type":"keepalive"}`
	RELAY_CLIENT_KEEPALIVE_ACK_FRAME = `{"type":"keepalive-ack"}`
)

const connectionKindInvite = "invite"
const connectionKindResume = "resume"

func validConnectionKind(value string) error {
	if value != connectionKindInvite && value != connectionKindResume {
		return errors.New("invalid connection kind")
	}
	return nil
}

// ParseRelayHostCapabilities mirrors parseRelayHostCapabilities. Pass the
// header values (none, one, or many); they are joined with commas like the TS
// string|string[]|undefined input.
func ParseRelayHostCapabilities(header ...string) map[string]struct{} {
	raw := ""
	if len(header) == 1 {
		raw = header[0]
	} else if len(header) > 1 {
		joined := ""
		for i, value := range header {
			if i > 0 {
				joined += ","
			}
			joined += value
		}
		raw = joined
	}
	capabilities := make(map[string]struct{})
	taken := 0
	for token := range strings.SplitSeq(raw, ",") {
		token = strings.TrimSpace(token)
		if len(token) == 0 || len(token) > 64 {
			continue
		}
		if taken >= 16 {
			break
		}
		capabilities[token] = struct{}{}
		taken++
	}
	return capabilities
}

// HostHello is the host's hello frame.
type HostHello struct {
	V                   int64
	RelayHostID         string
	AssignmentEpoch     int64
	HostPublicKeyB64    string
	AppVersion          string
	PreviousGeneration  *int64
	ControlResumeSecret *string
}

func validateStringLength(min, max int) func(string) error {
	return func(value string) error {
		n := utf16Length(value)
		if n < min || n > max {
			return fmt.Errorf("expected length %d..%d", min, max)
		}
		return nil
	}
}

// ParseHostHello parses HostHelloSchema.
func ParseHostHello(raw []byte) (HostHello, error) {
	var out HostHello
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"v", "relayHostId", "assignmentEpoch", "hostPublicKeyB64", "appVersion",
		"previousGeneration", "controlResumeSecret",
	); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.RelayHostID, err = obj.requiredString("relayHostId", validateRelayHostID); err != nil {
		return out, err
	}
	if out.AssignmentEpoch, err = obj.requiredInt("assignmentEpoch", validateGeneration); err != nil {
		return out, err
	}
	if out.HostPublicKeyB64, err = obj.requiredString("hostPublicKeyB64", func(value string) error {
		if !ValidBase6432Byte(value) {
			return errors.New("invalid base64 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.AppVersion, err = obj.requiredString("appVersion", validateStringLength(1, 128)); err != nil {
		return out, err
	}
	if previous, ok, err := obj.optionalInt("previousGeneration", validateGeneration); err != nil {
		return out, err
	} else if ok {
		out.PreviousGeneration = &previous
	}
	if secret, ok, err := obj.optionalString("controlResumeSecret", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	} else if ok {
		out.ControlResumeSecret = &secret
	}
	return out, nil
}

// HostChallenge is the host challenge frame.
type HostChallenge struct {
	ChallengeID                string
	RelayEphemeralPublicKeyB64 string
	NonceB64                   string
	CiphertextB64              string
	ExpiresAt                  int64
}

// ParseHostChallenge parses HostChallengeSchema.
func ParseHostChallenge(raw []byte) (HostChallenge, error) {
	var out HostChallenge
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"challengeId", "relayEphemeralPublicKeyB64", "nonceB64", "ciphertextB64", "expiresAt",
	); err != nil {
		return out, err
	}
	if out.ChallengeID, err = obj.requiredString("challengeId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.RelayEphemeralPublicKeyB64, err = obj.requiredString("relayEphemeralPublicKeyB64", func(value string) error {
		if !ValidBase6432Byte(value) {
			return errors.New("invalid base64 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.NonceB64, err = obj.requiredString("nonceB64", func(value string) error {
		if !ValidBase64Raw24Byte(value) {
			return errors.New("invalid raw base64 24-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.CiphertextB64, err = obj.requiredString("ciphertextB64", validateBoundedCiphertext); err != nil {
		return out, err
	}
	if out.ExpiresAt, err = obj.requiredInt("expiresAt", validateEpochMs); err != nil {
		return out, err
	}
	return out, nil
}

// HostChallengeAck is the host challenge acknowledgement frame.
type HostChallengeAck struct {
	ChallengeID string
	ProofB64    string
}

// ParseHostChallengeAck parses HostChallengeAckSchema.
func ParseHostChallengeAck(raw []byte) (HostChallengeAck, error) {
	var out HostChallengeAck
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("challengeId", "proofB64"); err != nil {
		return out, err
	}
	if out.ChallengeID, err = obj.requiredString("challengeId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.ProofB64, err = obj.requiredString("proofB64", func(value string) error {
		if !ValidBase6432Byte(value) {
			return errors.New("invalid base64 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// KeepaliveOffer is the relay's keepalive offer frame.
type KeepaliveOffer struct {
	Type       string
	V          int64
	IntervalMs int64
}

// ParseKeepaliveOffer parses KeepaliveOfferSchema.
func ParseKeepaliveOffer(raw []byte) (KeepaliveOffer, error) {
	var out KeepaliveOffer
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("type", "v", "intervalMs"); err != nil {
		return out, err
	}
	if out.Type, err = obj.requiredString("type", func(value string) error {
		if value != "keepalive-offer" {
			return errors.New("expected keepalive-offer")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.IntervalMs, err = obj.requiredInt("intervalMs", func(value int64) error {
		if value < 1_000 || value > 60_000 {
			return errors.New("interval out of range")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// PendingConnection is a pending connection detail in the hello ack.
type PendingConnection struct {
	ConnID        string
	ConnTicket    string
	Kind          *string
	RelayDeviceID *string
}

func parsePendingConnection(raw []byte) (PendingConnection, error) {
	var out PendingConnection
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("connId", "connTicket", "kind", "relayDeviceId"); err != nil {
		return out, err
	}
	if out.ConnID, err = obj.requiredString("connId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.ConnTicket, err = obj.requiredString("connTicket", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if kind, ok, err := obj.optionalString("kind", validConnectionKind); err != nil {
		return out, err
	} else if ok {
		out.Kind = &kind
	}
	if device, ok, err := obj.optionalString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	} else if ok {
		out.RelayDeviceID = &device
	}
	return out, nil
}

// HostHelloAck is the relay's hello acknowledgement frame.
type HostHelloAck struct {
	V                   int64
	Generation          int64
	ControlResumeSecret string
	LeaseExpiresAt      int64
	ActiveConnIDs       []string
	PendingConns        []PendingConnection
}

// ParseHostHelloAck parses HostHelloAckSchema.
func ParseHostHelloAck(raw []byte) (HostHelloAck, error) {
	var out HostHelloAck
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown(
		"v", "generation", "controlResumeSecret", "leaseExpiresAt", "activeConnIds", "pendingConns",
	); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.Generation, err = obj.requiredInt("generation", validateGeneration); err != nil {
		return out, err
	}
	if out.ControlResumeSecret, err = obj.requiredString("controlResumeSecret", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.LeaseExpiresAt, err = obj.requiredInt("leaseExpiresAt", validateEpochMs); err != nil {
		return out, err
	}
	activeRaw, err := obj.requiredArray("activeConnIds", 0, 8)
	if err != nil {
		return out, err
	}
	out.ActiveConnIDs = make([]string, 0, len(activeRaw))
	for i, element := range activeRaw {
		connID, err := parseStringValue(element, validateOpaqueID)
		if err != nil {
			return out, fmt.Errorf("activeConnIds.%d: %w", i, err)
		}
		out.ActiveConnIDs = append(out.ActiveConnIDs, connID)
	}
	pendingRaw, err := obj.requiredArray("pendingConns", 0, 8)
	if err != nil {
		return out, err
	}
	out.PendingConns = make([]PendingConnection, 0, len(pendingRaw))
	for i, element := range pendingRaw {
		pending, err := parsePendingConnection(element)
		if err != nil {
			return out, fmt.Errorf("pendingConns.%d: %w", i, err)
		}
		out.PendingConns = append(out.PendingConns, pending)
	}
	return out, nil
}

// ConnectionOpen is the connection-open frame.
type ConnectionOpen struct {
	ConnID           string
	ConnTicket       string
	Kind             string
	RelayDeviceID    string
	AttachDeadlineMs int64
}

// ParseConnectionOpen parses ConnectionOpenSchema.
func ParseConnectionOpen(raw []byte) (ConnectionOpen, error) {
	var out ConnectionOpen
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("connId", "connTicket", "kind", "relayDeviceId", "attachDeadlineMs"); err != nil {
		return out, err
	}
	if out.ConnID, err = obj.requiredString("connId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.ConnTicket, err = obj.requiredString("connTicket", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.Kind, err = obj.requiredString("kind", validConnectionKind); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.AttachDeadlineMs, err = obj.requiredInt("attachDeadlineMs", validatePositiveDurationMs); err != nil {
		return out, err
	}
	return out, nil
}

// HostDataAuth is the host data-socket authentication frame.
type HostDataAuth struct {
	V          int64
	ConnTicket string
	Generation int64
}

// ParseHostDataAuth parses HostDataAuthSchema.
func ParseHostDataAuth(raw []byte) (HostDataAuth, error) {
	var out HostDataAuth
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("v", "connTicket", "generation"); err != nil {
		return out, err
	}
	if out.V, err = obj.requiredInt("v", literalOne); err != nil {
		return out, err
	}
	if out.ConnTicket, err = obj.requiredString("connTicket", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.Generation, err = obj.requiredInt("generation", validateGeneration); err != nil {
		return out, err
	}
	return out, nil
}

// InviteCreate is the invite-create request.
type InviteCreate struct {
	ReqID         string
	RelayDeviceID string
}

// ParseInviteCreate parses InviteCreateSchema.
func ParseInviteCreate(raw []byte) (InviteCreate, error) {
	var out InviteCreate
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("reqId", "relayDeviceId"); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	return out, nil
}

// InviteCreated is the invite-created response.
type InviteCreated struct {
	ReqID       string
	InviteToken string
	ExpiresAt   int64
	MaxAttempts int64
}

// ParseInviteCreated parses InviteCreatedSchema.
func ParseInviteCreated(raw []byte) (InviteCreated, error) {
	var out InviteCreated
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("reqId", "inviteToken", "expiresAt", "maxAttempts"); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.InviteToken, err = obj.requiredString("inviteToken", func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.ExpiresAt, err = obj.requiredInt("expiresAt", validateEpochMs); err != nil {
		return out, err
	}
	if out.MaxAttempts, err = obj.requiredInt("maxAttempts", func(value int64) error {
		if value <= 0 || value > 16 {
			return errors.New("maxAttempts out of range")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// DeviceRevoke is the device-revoke request.
type DeviceRevoke struct {
	ReqID         string
	RelayDeviceID string
}

// ParseDeviceRevoke parses DeviceRevokeSchema.
func ParseDeviceRevoke(raw []byte) (DeviceRevoke, error) {
	var out DeviceRevoke
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("reqId", "relayDeviceId"); err != nil {
		return out, err
	}
	if out.ReqID, err = obj.requiredString("reqId", validateOpaqueID); err != nil {
		return out, err
	}
	if out.RelayDeviceID, err = obj.requiredString("relayDeviceId", validateOpaqueID); err != nil {
		return out, err
	}
	return out, nil
}

// AuthRefresh is the auth-refresh frame.
type AuthRefresh struct {
	RelayJWT string
}

// ParseAuthRefresh parses AuthRefreshSchema.
func ParseAuthRefresh(raw []byte) (AuthRefresh, error) {
	var out AuthRefresh
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("relayJwt"); err != nil {
		return out, err
	}
	if out.RelayJWT, err = obj.requiredString("relayJwt", validateStringLength(1, 8*1024)); err != nil {
		return out, err
	}
	return out, nil
}

// Drain is the drain frame.
type Drain struct {
	GraceMs  int64
	Recovery string
}

// ParseDrain parses DrainSchema.
func ParseDrain(raw []byte) (Drain, error) {
	var out Drain
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("graceMs", "recovery"); err != nil {
		return out, err
	}
	if out.GraceMs, err = obj.requiredInt("graceMs", func(value int64) error {
		if value < 0 || value > 60*60*1000 {
			return errors.New("graceMs out of range")
		}
		return nil
	}); err != nil {
		return out, err
	}
	if out.Recovery, err = obj.requiredString("recovery", func(value string) error {
		if value != "resolve-director" {
			return errors.New("expected resolve-director")
		}
		return nil
	}); err != nil {
		return out, err
	}
	return out, nil
}

// Heartbeat is the heartbeat frame.
type Heartbeat struct {
	T int64
}

// ParseHeartbeat parses HeartbeatSchema.
func ParseHeartbeat(raw []byte) (Heartbeat, error) {
	var out Heartbeat
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return out, err
	}
	if err := obj.rejectUnknown("t"); err != nil {
		return out, err
	}
	if out.T, err = obj.requiredInt("t", validateEpochMs); err != nil {
		return out, err
	}
	return out, nil
}
