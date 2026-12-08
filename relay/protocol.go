package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Wire protocol constants, mirrored from the vendored TypeScript relay
// (cloud/packages/relay-contract/src).
const (
	closeBadOuterCredential = 4401
	closeHostOffline        = 4404
	closePeerDropped        = 4408
	closeWrongCell          = 4409
	closeLimitExceeded      = 4429
	closeDraining           = 4503

	firstFrameDeadlineMs = 2_000
	maxControlFrameBytes = 1 << 20
	maxFrameBytes        = 8 << 20
	maxConnsPerHost      = 8
	attachDeadlineMs     = 10_000
	idleTimeoutMs        = 10 * 60 * 1000

	controlPingIntervalMs = 15_000
	controlSilenceMs      = 75_000
	orphanGraceMs         = 30_000
	expiredAuthGraceMs    = 60_000
	controlLeaseMs        = 6 * 60 * 60 * 1000
	controlLeaseJitterMs  = 30 * 60 * 1000

	inviteTTLMs            = 10 * 60 * 1000
	inviteIssueSkewMs      = 30_000
	inviteMaxAttempts      = 5
	inviteReservationLease = 15_000
	inviteAttemptCooldown  = 2_000

	resumeTTLMs        = 30 * 24 * 60 * 60 * 1000
	credentialGraceMs  = 24 * 60 * 60 * 1000
	resumeConfirmMs    = 30_000
	inviteMintPerMin   = 30
	inviteMintWindowMs = 60_000

	hostCapabilityPendingConnDetails = "pending-conn-details"
)

const (
	hostChallengePlaintextDomain = "orca-relay-host-challenge/v1"
	hostProofTranscriptDomain    = "orca-relay-host-proof/v1"
	hostProofAlg                 = "HMAC-SHA-256"
)

// Error type that carries a close code outward.
var errInvalidCredential = errors.New("invalid credential")

// ---- inbound control frames -------------------------------------------------

type hostHello struct {
	V                   int     `json:"v"`
	RelayHostID         string  `json:"relayHostId"`
	AssignmentEpoch     uint64  `json:"assignmentEpoch"`
	HostPublicKeyB64    string  `json:"hostPublicKeyB64"`
	AppVersion          string  `json:"appVersion"`
	PreviousGeneration  *uint64 `json:"previousGeneration,omitempty"`
	ControlResumeSecret string  `json:"controlResumeSecret,omitempty"`
}

type hostChallengeAck struct {
	ChallengeID string `json:"challengeId"`
	ProofB64    string `json:"proofB64"`
}

type hostDataAuth struct {
	V          int    `json:"v"`
	ConnTicket string `json:"connTicket"`
	Generation uint64 `json:"generation"`
}

type relayAuth struct {
	V          int    `json:"v"`
	Mode       string `json:"mode"`
	Credential string `json:"credential"`
}

type inviteCreate struct {
	ReqID         string `json:"reqId"`
	RelayDeviceID string `json:"relayDeviceId"`
}

type deviceRevoke struct {
	ReqID         string `json:"reqId"`
	RelayDeviceID string `json:"relayDeviceId"`
}

type deviceCredentialInstall struct {
	V                   int                  `json:"v"`
	ReqID               string               `json:"reqId"`
	RelayDeviceID       string               `json:"relayDeviceId"`
	NewResumeTokenHash  string               `json:"newResumeTokenHash"`
	ExpectedCurrentHash string               `json:"expectedCurrentHash,omitempty"`
	Authorization       installAuthorization `json:"authorization"`
}

type installAuthorization struct {
	Mode         string `json:"mode"`
	BasisConnID  string `json:"basisConnId,omitempty"`
	DirectAuthID string `json:"directAuthId,omitempty"`
}

type deviceCredentialInstallStatus struct {
	V             int    `json:"v"`
	ReqID         string `json:"reqId"`
	RelayDeviceID string `json:"relayDeviceId"`
}

type deviceResumeConfirm struct {
	V           int    `json:"v"`
	ReqID       string `json:"reqId"`
	BasisConnID string `json:"basisConnId"`
}

type authRefresh struct {
	RelayJWT string `json:"relayJwt"`
}

// ---- outbound control frames ------------------------------------------------

type hostChallenge struct {
	Type                       string `json:"type"`
	ChallengeID                string `json:"challengeId"`
	RelayEphemeralPublicKeyB64 string `json:"relayEphemeralPublicKeyB64"`
	NonceB64                   string `json:"nonceB64"`
	CiphertextB64              string `json:"ciphertextB64"`
	ExpiresAt                  int64  `json:"expiresAt"`
}

type pendingConnView struct {
	ConnID        string `json:"connId"`
	ConnTicket    string `json:"connTicket"`
	Kind          string `json:"kind,omitempty"`
	RelayDeviceID string `json:"relayDeviceId,omitempty"`
}

type hostHelloAck struct {
	Type                string            `json:"type"`
	V                   int               `json:"v"`
	Generation          uint64            `json:"generation"`
	ControlResumeSecret string            `json:"controlResumeSecret"`
	LeaseExpiresAt      int64             `json:"leaseExpiresAt"`
	ActiveConnIDs       []string          `json:"activeConnIds"`
	PendingConns        []pendingConnView `json:"pendingConns"`
}

type connectionOpen struct {
	Type             string `json:"type"`
	ConnID           string `json:"connId"`
	ConnTicket       string `json:"connTicket"`
	Kind             string `json:"kind"`
	RelayDeviceID    string `json:"relayDeviceId"`
	AttachDeadlineMs int64  `json:"attachDeadlineMs"`
}

type relayHelloOK struct {
	Type                      string `json:"type"`
	OK                        bool   `json:"ok"`
	CredentialKind            string `json:"credentialKind"`
	LeaseExpiresAt            int64  `json:"leaseExpiresAt"`
	AcceptedCredentialVersion uint   `json:"acceptedCredentialVersion,omitempty"`
	AcceptedAs                string `json:"acceptedAs,omitempty"`
	ResumeExpiresAt           int64  `json:"resumeExpiresAt,omitempty"`
	GraceExpiresAt            int64  `json:"graceExpiresAt,omitempty"`
}

type relayHelloFail struct {
	Type string `json:"type"`
	OK   bool   `json:"ok"`
	Code int    `json:"code"`
}

type inviteCreated struct {
	Type        string `json:"type"`
	ReqID       string `json:"reqId"`
	InviteToken string `json:"inviteToken"`
	ExpiresAt   int64  `json:"expiresAt"`
	MaxAttempts int    `json:"maxAttempts"`
}

type controlError struct {
	Type  string `json:"type"`
	ReqID string `json:"reqId,omitempty"`
	Code  string `json:"code"`
}

type drainMessage struct {
	Type     string `json:"type"`
	GraceMs  int64  `json:"graceMs"`
	Recovery string `json:"recovery"`
}

type pingMessage struct {
	Type string `json:"type"`
	T    int64  `json:"t"`
}

type deviceCredentialInstalled struct {
	Type              string `json:"type"`
	V                 int    `json:"v"`
	ReqID             string `json:"reqId"`
	AuthorizationMode string `json:"authorizationMode"`
	CurrentVersion    uint   `json:"currentVersion"`
	ResumeExpiresAt   int64  `json:"resumeExpiresAt"`
	GraceExpiresAt    int64  `json:"graceExpiresAt,omitempty"`
}

type deviceCredentialInstallStatusResult struct {
	Type   string                     `json:"type"`
	V      int                        `json:"v"`
	ReqID  string                     `json:"reqId"`
	State  string                     `json:"state"`
	Result *deviceCredentialInstalled `json:"result,omitempty"`
}

type deviceResumeConfirmed struct {
	Type            string `json:"type"`
	V               int    `json:"v"`
	ReqID           string `json:"reqId"`
	CurrentVersion  uint   `json:"currentVersion"`
	AcceptedAs      string `json:"acceptedAs"`
	Renewed         bool   `json:"renewed"`
	ResumeExpiresAt int64  `json:"resumeExpiresAt"`
	GraceExpiresAt  int64  `json:"graceExpiresAt,omitempty"`
}

type deviceRevoked struct {
	Type  string `json:"type"`
	ReqID string `json:"reqId"`
}

// ---- helpers ----------------------------------------------------------------

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// decodeCanonical decodes padded standard base64 only if it re-encodes identically,
// matching the strict zod regexes used by the TypeScript relay.
func decodeCanonical(value string, expected int) ([]byte, bool) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != expected {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	return decoded, true
}

func decodeRawURL32(value string) ([]byte, bool) {
	if len(value) != 43 {
		return nil, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return nil, false
	}
	if base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	return decoded, true
}

func sha256Bytes(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func hashCredential(token string) string {
	return b64url(sha256Bytes([]byte(token)))
}

// relayHostID derives the public host id from the 32-byte X25519 public key.
func relayHostID(publicKey []byte) string {
	return b64url(sha256Bytes(publicKey))[:16]
}

func uint32be(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func uint64be(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func concat(parts ...[]byte) []byte {
	total := 0
	for _, p := range parts {
		total += len(p)
	}
	out := make([]byte, 0, total)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func field(name string, value []byte) []byte {
	return concat(uint32be(uint32(len(name))), []byte(name), uint32be(uint32(len(value))), value)
}

type proofTranscriptInput struct {
	RelayOrigin             string
	RelayEphemeralPublicKey []byte
	ChallengeNonce          []byte
	ChallengeID             string
	IssuedAt                int64
	ExpiresAt               int64
	UserID                  string
	ProfileID               string
	OrganizationID          string
	RelayHostID             string
	HostPublicKey           []byte
	AssignmentEpoch         uint64
	PreviousGeneration      *uint64
	ResumeRequested         bool
}

// buildHostProofTranscript mirrors host-proof-transcript.ts byte for byte.
func buildHostProofTranscript(in proofTranscriptInput) []byte {
	prev := []byte{}
	if in.PreviousGeneration != nil {
		prev = uint64be(*in.PreviousGeneration)
	}
	resume := byte(0)
	if in.ResumeRequested {
		resume = 1
	}
	return concat(
		field("protocol", []byte(hostProofTranscriptDomain)),
		field("version", []byte{1}),
		field("relayOrigin", []byte(in.RelayOrigin)),
		field("relayEphemeralPublicKey", in.RelayEphemeralPublicKey),
		field("challengeNonce", in.ChallengeNonce),
		field("challengeId", []byte(in.ChallengeID)),
		field("issuedAt", uint64be(uint64(in.IssuedAt))),
		field("expiresAt", uint64be(uint64(in.ExpiresAt))),
		field("userId", []byte(in.UserID)),
		field("profileId", []byte(in.ProfileID)),
		field("organizationId", []byte(in.OrganizationID)),
		field("relayHostId", []byte(in.RelayHostID)),
		field("hostPublicKey", in.HostPublicKey),
		field("assignmentEpoch", uint64be(in.AssignmentEpoch)),
		field("previousGeneration", prev),
		field("resumeRequested", []byte{resume}),
	)
}

func buildHostChallengePlaintext(transcript, secret []byte) []byte {
	return concat([]byte(hostChallengePlaintextDomain+"\x00"), uint32be(uint32(len(transcript))), transcript, secret)
}

func buildHostProofMacInput(transcript []byte) []byte {
	return concat([]byte(hostProofTranscriptDomain+"\x00ack\x00"), transcript)
}

func hostProof(secret, transcript []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(buildHostProofMacInput(transcript))
	return mac.Sum(nil)
}

func parseType(raw []byte) (string, map[string]any, error) {
	var envelope map[string]any
	if err := jsonUnmarshal(raw, &envelope); err != nil {
		return "", nil, err
	}
	typ, _ := envelope["type"].(string)
	return typ, envelope, nil
}

func parseMS(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case string:
		parsed, _ := strconv.ParseInt(strings.TrimSpace(n), 10, 64)
		return parsed
	default:
		return 0
	}
}

func formatHostIDForLog(id string) string {
	if len(id) <= 4 {
		return "****"
	}
	return id[:4] + "…"
}

func newUUID() string {
	b := randomBytes(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
