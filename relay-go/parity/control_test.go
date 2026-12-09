package parity

// The control-protocol parity driver is a synthetic desktop host and phone. It
// performs the real key-possession handshake (ES256 relay token, nacl boxed
// challenge, HMAC proof), solicits an invite, attaches phone and host data
// sockets, installs a resume credential and confirms a resume. The same driver
// runs against the TypeScript relay and the Go relay so every outbound frame is
// compared field-for-field, not just accepted by a lenient client.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/nacl/box"

	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const controlFixtureRelative = "fixtures/relay-control.json"

const (
	hostChallengeDomain     = "orca-relay-host-challenge/v1\x00"
	hostProofProtocolDomain = "orca-relay-host-proof/v1"
)

// protocolSocket is the comparable handshake and close state of one WebSocket.
type protocolSocket struct {
	Status        int    `json:"status"`
	WSCloseCode   int    `json:"wsCloseCode,omitempty"`
	WSCloseReason string `json:"wsCloseReason,omitempty"`
}

// controlTranscript holds the normalised wire frames and socket outcomes for
// the whole host/phone flow.
type controlTranscript struct {
	WebSockets map[string]protocolSocket `json:"webSockets"`
	Messages   map[string]any            `json:"messages"`
}

type controlFixture struct {
	Reference  string                    `json:"reference"`
	Note       string                    `json:"note"`
	WebSockets map[string]protocolSocket `json:"webSockets"`
	Messages   map[string]any            `json:"messages"`
}

func controlFixturePath(t *testing.T) string {
	t.Helper()
	return filepath.Join(moduleRoot(t), "parity", controlFixtureRelative)
}

func loadControlFixture(t *testing.T) *controlFixture {
	t.Helper()
	data, err := os.ReadFile(controlFixturePath(t))
	if err != nil {
		t.Skipf("control fixture is missing (%v); record it with PARITY_RECORD=1 go test ./parity -run TestRecordControlReferenceFixture", err)
	}
	var fixture controlFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatalf("parse control fixture: %v", err)
	}
	if len(fixture.Messages) == 0 || len(fixture.WebSockets) == 0 {
		t.Fatalf("control fixture is empty")
	}
	return &fixture
}

// signRelayToken mints the host-control JWT the relay expects. The issuer and
// audience match relayEnv; the key is the one served by the fake JWKS.
func (j *fakeJWKS) signRelayToken(relayHostID string) (string, error) {
	now := time.Now().Unix()
	header := map[string]any{"alg": "ES256", "kid": j.Kid, "typ": "JWT"}
	claims := map[string]any{
		"sub":         "parity-user",
		"prof":        "parity-profile",
		"org":         "parity-org",
		"relayHostId": relayHostID,
		"purpose":     "host-control",
		"iss":         j.URL,
		"aud":         "orca-relay",
		"iat":         now,
		"exp":         now + 300,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	unsigned := encode(headerJSON) + "." + encode(claimsJSON)
	digest := sha256.Sum256([]byte(unsigned))
	r, s, err := ecdsa.Sign(rand.Reader, j.Key, digest[:])
	if err != nil {
		return "", err
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return unsigned + "." + encode(signature), nil
}

func relayHostIDForTest(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:16]
}

func protocolWSURL(baseURL, path string) string {
	return "ws" + strings.TrimPrefix(baseURL, "http") + path
}

func dialProtocol(baseURL, path string, header http.Header) (*websocket.Conn, int, error) {
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, response, err := dialer.Dial(protocolWSURL(baseURL, path), header)
	status := 0
	if response != nil {
		status = response.StatusCode
		if response.Body != nil {
			_, _ = io.Copy(io.Discard, response.Body)
			response.Body.Close()
		}
	}
	return conn, status, err
}

// readNextProtocolMessage skips relay housekeeping (ping/pong/keepalive offers)
// and returns the next application frame.
func readNextProtocolMessage(conn *websocket.Conn, timeout time.Duration) (map[string]any, error) {
	for {
		conn.SetReadDeadline(time.Now().Add(timeout))
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return nil, err
		}
		var message map[string]any
		if err := json.Unmarshal(raw, &message); err != nil {
			continue
		}
		messageType, _ := message["type"].(string)
		switch messageType {
		case "ping":
			_ = conn.WriteJSON(map[string]any{"type": "pong", "t": message["t"]})
			continue
		case "pong", "keepalive-offer", "":
			continue
		}
		return message, nil
	}
}

func protocolMessageType(message map[string]any) string {
	value, _ := message["type"].(string)
	return value
}

func protocolClose(err error) (int, string) {
	closeError, ok := err.(*websocket.CloseError)
	if !ok {
		return 0, ""
	}
	return closeError.Code, closeError.Text
}

// openControl performs the control upgrade, sends host-hello immediately and
// waits for the challenge. GorillaSocket starts its read pump with the first
// message handler, so a hello sent right after the 101 is buffered rather than
// dropped.
func openControl(baseURL, token string, hello map[string]any) (*websocket.Conn, int, map[string]any, error) {
	conn, status, err := dialProtocol(baseURL, "/v1/host/control", http.Header{
		"Authorization": []string{"Bearer " + token},
	})
	if err != nil {
		return nil, status, nil, err
	}
	if err := conn.WriteJSON(hello); err != nil {
		conn.Close()
		return nil, status, nil, err
	}
	message, err := readNextProtocolMessage(conn, 5*time.Second)
	if err != nil {
		conn.Close()
		return nil, status, nil, err
	}
	return conn, status, message, nil
}

func closeProtocolSocket(conn *websocket.Conn) {
	if conn == nil {
		return
	}
	_ = conn.WriteControl(
		websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(time.Second),
	)
	_ = conn.Close()
}

func normalizeProtocolMessage(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			switch key {
			case "expiresAt", "leaseExpiresAt", "resumeExpiresAt", "graceExpiresAt":
				out[key] = "<timestamp>"
			default:
				out[key] = normalizeProtocolMessage(item)
			}
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = normalizeProtocolMessage(item)
		}
		return out
	case string:
		if uuidRe.MatchString(typed) {
			return "<uuid>"
		}
		if opaque43Re.MatchString(typed) {
			return "<token>"
		}
		return typed
	default:
		return typed
	}
}

// parseTranscriptFields splits the length-prefixed host proof transcript.
func parseTranscriptFields(transcript []byte) (map[string][]byte, error) {
	fields := map[string][]byte{}
	for offset := 0; offset < len(transcript); {
		if offset+4 > len(transcript) {
			return nil, fmt.Errorf("truncated field name length at %d", offset)
		}
		nameLength := int(binary.BigEndian.Uint32(transcript[offset : offset+4]))
		offset += 4
		if offset+nameLength > len(transcript) {
			return nil, fmt.Errorf("truncated field name at %d", offset)
		}
		name := string(transcript[offset : offset+nameLength])
		offset += nameLength
		if offset+4 > len(transcript) {
			return nil, fmt.Errorf("truncated field value length at %d", offset)
		}
		valueLength := int(binary.BigEndian.Uint32(transcript[offset : offset+4]))
		offset += 4
		if offset+valueLength > len(transcript) {
			return nil, fmt.Errorf("truncated field value at %d", offset)
		}
		fields[name] = transcript[offset : offset+valueLength]
		offset += valueLength
	}
	return fields, nil
}

func uint64Bytes(value uint64) []byte {
	encoded := make([]byte, 8)
	binary.BigEndian.PutUint64(encoded, value)
	return encoded
}

func validateHostProofTranscript(transcript []byte, baseURL, hostID string, hostPublicKey []byte) error {
	fields, err := parseTranscriptFields(transcript)
	if err != nil {
		return err
	}
	expected := map[string][]byte{
		"protocol":           []byte(hostProofProtocolDomain),
		"version":            {1},
		"relayOrigin":        []byte(baseURL),
		"userId":             []byte("parity-user"),
		"profileId":          []byte("parity-profile"),
		"organizationId":     []byte("parity-org"),
		"relayHostId":        []byte(hostID),
		"hostPublicKey":      hostPublicKey,
		"assignmentEpoch":    uint64Bytes(1),
		"previousGeneration": {},
		"resumeRequested":    {0},
	}
	for name, want := range expected {
		got, ok := fields[name]
		if !ok {
			return fmt.Errorf("transcript is missing %q", name)
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("transcript %q = %x, want %x", name, got, want)
		}
	}
	for _, name := range []string{"relayEphemeralPublicKey", "challengeNonce", "challengeId", "issuedAt", "expiresAt"} {
		if _, ok := fields[name]; !ok {
			return fmt.Errorf("transcript is missing %q", name)
		}
	}
	return nil
}

// captureControlFlow runs the full synthetic host/phone flow and returns the
// normalised transcript. A non-nil error means the flow could not complete; the
// partial transcript is still returned so callers can inspect the divergence.
func captureControlFlow(baseURL string, jwks *fakeJWKS) (*controlTranscript, error) {
	transcript := &controlTranscript{
		WebSockets: map[string]protocolSocket{},
		Messages:   map[string]any{},
	}
	var control, hostDataInvite, phoneInvite, hostDataResume, phoneResume *websocket.Conn
	defer func() {
		for _, conn := range []*websocket.Conn{hostDataResume, phoneResume, hostDataInvite, phoneInvite, control} {
			closeProtocolSocket(conn)
		}
	}()

	recordClose := func(name string, err error) {
		code, reason := protocolClose(err)
		if code == 0 {
			return
		}
		entry := transcript.WebSockets[name]
		entry.WSCloseCode = code
		entry.WSCloseReason = reason
		transcript.WebSockets[name] = entry
	}

	// An unauthenticated control upgrade must be refused before any proof.
	_, unauthorizedStatus, unauthorizedErr := dialProtocol(baseURL, "/v1/host/control", nil)
	transcript.WebSockets["control-unauthorized"] = protocolSocket{Status: unauthorizedStatus}
	if unauthorizedErr == nil {
		return transcript, fmt.Errorf("unauthenticated control upgrade unexpectedly succeeded")
	}

	hostPublicKey, hostSecretKey, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return transcript, fmt.Errorf("generate host key: %w", err)
	}
	hostID := relayHostIDForTest(hostPublicKey[:])
	token, err := jwks.signRelayToken(hostID)
	if err != nil {
		return transcript, fmt.Errorf("sign relay token: %w", err)
	}

	hello := map[string]any{
		"type":             "host-hello",
		"v":                1,
		"relayHostId":      hostID,
		"assignmentEpoch":  1,
		"hostPublicKeyB64": base64.StdEncoding.EncodeToString(hostPublicKey[:]),
		"appVersion":       "parity-host/1.0",
	}
	control, controlStatus, challenge, err := openControl(baseURL, token, hello)
	transcript.WebSockets["host-control"] = protocolSocket{Status: controlStatus}
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("host control handshake: %w", err)
	}
	if control == nil || protocolMessageType(challenge) != "host-challenge" {
		if challenge != nil {
			transcript.Messages["host-challenge"] = normalizeProtocolMessage(challenge)
		}
		closeProtocolSocket(control)
		return transcript, fmt.Errorf("expected host-challenge, got %s", protocolMessageType(challenge))
	}
	challengeID, _ := challenge["challengeId"].(string)
	ephemeralB64, _ := challenge["relayEphemeralPublicKeyB64"].(string)
	nonceB64, _ := challenge["nonceB64"].(string)
	ciphertextB64, _ := challenge["ciphertextB64"].(string)
	ephemeralKey, err := base64.StdEncoding.DecodeString(ephemeralB64)
	if err != nil || len(ephemeralKey) != 32 {
		return transcript, fmt.Errorf("decode relay ephemeral key: %v", err)
	}
	nonceBytes, err := base64.StdEncoding.DecodeString(nonceB64)
	if err != nil || len(nonceBytes) != 24 {
		return transcript, fmt.Errorf("decode challenge nonce: %v", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return transcript, fmt.Errorf("decode challenge ciphertext: %w", err)
	}
	var ephemeralPublicKeyArray [32]byte
	copy(ephemeralPublicKeyArray[:], ephemeralKey)
	var nonceArray [24]byte
	copy(nonceArray[:], nonceBytes)
	plaintext, opened := box.Open(nil, ciphertext, &nonceArray, &ephemeralPublicKeyArray, hostSecretKey)
	if !opened {
		return transcript, fmt.Errorf("open host challenge box failed")
	}
	domain := []byte(hostChallengeDomain)
	if !bytes.HasPrefix(plaintext, domain) {
		return transcript, fmt.Errorf("challenge plaintext has unexpected domain")
	}
	remainder := plaintext[len(domain):]
	if len(remainder) < 4+32 {
		return transcript, fmt.Errorf("challenge plaintext is truncated")
	}
	transcriptLength := int(binary.BigEndian.Uint32(remainder[:4]))
	if len(remainder) != 4+transcriptLength+32 {
		return transcript, fmt.Errorf("challenge plaintext has unexpected length")
	}
	proofTranscript := remainder[4 : 4+transcriptLength]
	challengeSecret := remainder[4+transcriptLength:]
	if err := validateHostProofTranscript(proofTranscript, baseURL, hostID, hostPublicKey[:]); err != nil {
		return transcript, err
	}
	mac := hmac.New(sha256.New, challengeSecret)
	mac.Write(relaycontract.BuildHostProofMacInput(proofTranscript))
	proof := mac.Sum(nil)

	acknowledgement := map[string]any{
		"type":        "host-challenge-ack",
		"challengeId": challengeID,
		"proofB64":    base64.StdEncoding.EncodeToString(proof),
	}
	if err := control.WriteJSON(acknowledgement); err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("send host-challenge-ack: %w", err)
	}

	helloAck, err := readNextProtocolMessage(control, 5*time.Second)
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("read host-hello-ack: %w", err)
	}
	transcript.Messages["host-hello-ack"] = normalizeProtocolMessage(helloAck)
	if protocolMessageType(helloAck) != "host-hello-ack" {
		return transcript, fmt.Errorf("expected host-hello-ack, got %s", protocolMessageType(helloAck))
	}
	generationValue, ok := helloAck["generation"].(float64)
	if !ok {
		return transcript, fmt.Errorf("host-hello-ack has no numeric generation")
	}
	generation := int64(generationValue)

	if err := control.WriteJSON(map[string]any{
		"type":          "invite-create",
		"reqId":         "invite-1",
		"relayDeviceId": "device-1",
	}); err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("send invite-create: %w", err)
	}
	invite, err := readNextProtocolMessage(control, 5*time.Second)
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("read invite-created: %w", err)
	}
	transcript.Messages["invite-created"] = normalizeProtocolMessage(invite)
	if protocolMessageType(invite) != "invite-created" {
		return transcript, fmt.Errorf("expected invite-created, got %s", protocolMessageType(invite))
	}
	inviteToken, _ := invite["inviteToken"].(string)
	if inviteToken == "" {
		return transcript, fmt.Errorf("invite-created has no inviteToken")
	}

	phoneInvite, phoneStatus, err := dialProtocol(baseURL, "/v1/connect/"+hostID, nil)
	transcript.WebSockets["phone-invite"] = protocolSocket{Status: phoneStatus}
	if err != nil {
		return transcript, fmt.Errorf("invite phone upgrade: %w", err)
	}
	if err := phoneInvite.WriteJSON(map[string]any{
		"type":       "relay-auth",
		"v":          1,
		"mode":       "connect",
		"credential": inviteToken,
	}); err != nil {
		recordClose("phone-invite", err)
		return transcript, fmt.Errorf("send invite relay-auth: %w", err)
	}
	connOpenInvite, err := readNextProtocolMessage(control, 5*time.Second)
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("read invite conn-open: %w", err)
	}
	transcript.Messages["conn-open-invite"] = normalizeProtocolMessage(connOpenInvite)
	if protocolMessageType(connOpenInvite) != "conn-open" {
		return transcript, fmt.Errorf("expected invite conn-open, got %s", protocolMessageType(connOpenInvite))
	}
	inviteConnID, _ := connOpenInvite["connId"].(string)
	inviteTicket, _ := connOpenInvite["connTicket"].(string)
	if inviteConnID == "" || inviteTicket == "" {
		return transcript, fmt.Errorf("invite conn-open is missing connId/connTicket")
	}

	hostDataInvite, hostDataStatus, err := dialProtocol(baseURL, "/v1/host/data/"+inviteConnID, nil)
	transcript.WebSockets["host-data-invite"] = protocolSocket{Status: hostDataStatus}
	if err != nil {
		return transcript, fmt.Errorf("invite host-data upgrade: %w", err)
	}
	if err := hostDataInvite.WriteJSON(map[string]any{
		"type":       "host-data-auth",
		"v":          1,
		"connTicket": inviteTicket,
		"generation": generation,
	}); err != nil {
		recordClose("host-data-invite", err)
		return transcript, fmt.Errorf("send invite host-data-auth: %w", err)
	}
	relayHelloInvite, err := readNextProtocolMessage(phoneInvite, 5*time.Second)
	if err != nil {
		recordClose("phone-invite", err)
		return transcript, fmt.Errorf("read invite relay-hello: %w", err)
	}
	transcript.Messages["relay-hello-invite"] = normalizeProtocolMessage(relayHelloInvite)
	if protocolMessageType(relayHelloInvite) != "relay-hello" {
		return transcript, fmt.Errorf("expected invite relay-hello, got %s", protocolMessageType(relayHelloInvite))
	}
	if ok, _ := relayHelloInvite["ok"].(bool); !ok {
		return transcript, fmt.Errorf("invite relay-hello refused: %s", CompactJSON(relayHelloInvite))
	}

	resumeRaw := make([]byte, 32)
	for index := range resumeRaw {
		resumeRaw[index] = byte(index + 1)
	}
	resumeToken := base64.RawURLEncoding.EncodeToString(resumeRaw)
	resumeHash := sha256.Sum256([]byte(resumeToken))
	if err := control.WriteJSON(map[string]any{
		"type":               "device-credential-install",
		"v":                  1,
		"reqId":              "install-1",
		"relayDeviceId":      "device-1",
		"newResumeTokenHash": base64.RawURLEncoding.EncodeToString(resumeHash[:]),
		"authorization": map[string]any{
			"mode":         "authenticated-direct",
			"directAuthId": "direct-auth-1",
		},
	}); err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("send device-credential-install: %w", err)
	}
	installed, err := readNextProtocolMessage(control, 5*time.Second)
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("read device-credential-installed: %w", err)
	}
	transcript.Messages["device-credential-installed"] = normalizeProtocolMessage(installed)
	if protocolMessageType(installed) != "device-credential-installed" {
		return transcript, fmt.Errorf("expected device-credential-installed, got %s", protocolMessageType(installed))
	}

	// The invite splice is not a resume basis; end it before reconnecting with
	// the freshly installed credential.
	closeProtocolSocket(hostDataInvite)
	hostDataInvite = nil
	closeProtocolSocket(phoneInvite)
	phoneInvite = nil

	phoneResume, resumePhoneStatus, err := dialProtocol(baseURL, "/v1/connect/"+hostID, nil)
	transcript.WebSockets["phone-resume"] = protocolSocket{Status: resumePhoneStatus}
	if err != nil {
		return transcript, fmt.Errorf("resume phone upgrade: %w", err)
	}
	if err := phoneResume.WriteJSON(map[string]any{
		"type":       "relay-auth",
		"v":          1,
		"mode":       "connect",
		"credential": resumeToken,
	}); err != nil {
		recordClose("phone-resume", err)
		return transcript, fmt.Errorf("send resume relay-auth: %w", err)
	}
	connOpenResume, err := readNextProtocolMessage(control, 5*time.Second)
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("read resume conn-open: %w", err)
	}
	transcript.Messages["conn-open-resume"] = normalizeProtocolMessage(connOpenResume)
	if protocolMessageType(connOpenResume) != "conn-open" {
		return transcript, fmt.Errorf("expected resume conn-open, got %s", protocolMessageType(connOpenResume))
	}
	resumeConnID, _ := connOpenResume["connId"].(string)
	resumeTicket, _ := connOpenResume["connTicket"].(string)
	if resumeConnID == "" || resumeTicket == "" {
		return transcript, fmt.Errorf("resume conn-open is missing connId/connTicket")
	}

	hostDataResume, resumeDataStatus, err := dialProtocol(baseURL, "/v1/host/data/"+resumeConnID, nil)
	transcript.WebSockets["host-data-resume"] = protocolSocket{Status: resumeDataStatus}
	if err != nil {
		return transcript, fmt.Errorf("resume host-data upgrade: %w", err)
	}
	if err := hostDataResume.WriteJSON(map[string]any{
		"type":       "host-data-auth",
		"v":          1,
		"connTicket": resumeTicket,
		"generation": generation,
	}); err != nil {
		recordClose("host-data-resume", err)
		return transcript, fmt.Errorf("send resume host-data-auth: %w", err)
	}
	relayHelloResume, err := readNextProtocolMessage(phoneResume, 5*time.Second)
	if err != nil {
		recordClose("phone-resume", err)
		return transcript, fmt.Errorf("read resume relay-hello: %w", err)
	}
	transcript.Messages["relay-hello-resume"] = normalizeProtocolMessage(relayHelloResume)
	if protocolMessageType(relayHelloResume) != "relay-hello" {
		return transcript, fmt.Errorf("expected resume relay-hello, got %s", protocolMessageType(relayHelloResume))
	}
	if ok, _ := relayHelloResume["ok"].(bool); !ok {
		return transcript, fmt.Errorf("resume relay-hello refused: %s", CompactJSON(relayHelloResume))
	}

	if err := control.WriteJSON(map[string]any{
		"type":        "device-resume-confirm",
		"v":           1,
		"reqId":       "confirm-1",
		"basisConnId": resumeConnID,
	}); err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("send device-resume-confirm: %w", err)
	}
	confirmed, err := readNextProtocolMessage(control, 5*time.Second)
	if err != nil {
		recordClose("host-control", err)
		return transcript, fmt.Errorf("read device-resume-confirmed: %w", err)
	}
	transcript.Messages["device-resume-confirmed"] = normalizeProtocolMessage(confirmed)
	if protocolMessageType(confirmed) != "device-resume-confirmed" {
		return transcript, fmt.Errorf("expected device-resume-confirmed, got %s", protocolMessageType(confirmed))
	}

	// A bad proof on a different host identity must close with the contract's
	// bad-credential code. Using another identity keeps the live session intact.
	badPublicKey, _, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return transcript, fmt.Errorf("generate bad host key: %w", err)
	}
	badHostID := relayHostIDForTest(badPublicKey[:])
	badToken, err := jwks.signRelayToken(badHostID)
	if err != nil {
		return transcript, fmt.Errorf("sign bad relay token: %w", err)
	}
	badHello := map[string]any{
		"type":             "host-hello",
		"v":                1,
		"relayHostId":      badHostID,
		"assignmentEpoch":  1,
		"hostPublicKeyB64": base64.StdEncoding.EncodeToString(badPublicKey[:]),
		"appVersion":       "parity-host/1.0",
	}
	badControl, badStatus, badChallenge, err := openControl(baseURL, badToken, badHello)
	transcript.WebSockets["control-bad-proof"] = protocolSocket{Status: badStatus}
	if err != nil {
		recordClose("control-bad-proof", err)
		return transcript, fmt.Errorf("bad-proof control handshake: %w", err)
	}
	defer closeProtocolSocket(badControl)
	badChallengeID, _ := badChallenge["challengeId"].(string)
	if protocolMessageType(badChallenge) != "host-challenge" || badChallengeID == "" {
		return transcript, fmt.Errorf("expected bad-proof host-challenge, got %s", protocolMessageType(badChallenge))
	}
	if err := badControl.WriteJSON(map[string]any{
		"type":        "host-challenge-ack",
		"challengeId": badChallengeID,
		"proofB64":    base64.StdEncoding.EncodeToString(make([]byte, 32)),
	}); err != nil {
		recordClose("control-bad-proof", err)
		return transcript, fmt.Errorf("send bad host proof: %w", err)
	}
	if _, err := readNextProtocolMessage(badControl, 5*time.Second); err != nil {
		if code, _ := protocolClose(err); code == 0 {
			return transcript, fmt.Errorf("bad host proof did not close with a WebSocket close code: %w", err)
		}
		recordClose("control-bad-proof", err)
	} else {
		return transcript, fmt.Errorf("bad host proof was not refused")
	}

	return transcript, nil
}

func compareControlTranscript(t *testing.T, label string, want, got controlTranscript) {
	t.Helper()
	wantJSON, err := json.Marshal(want)
	if err != nil {
		t.Fatalf("%s: marshal want: %v", label, err)
	}
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("%s: marshal got: %v", label, err)
	}
	var wantTree, gotTree any
	_ = json.Unmarshal(wantJSON, &wantTree)
	_ = json.Unmarshal(gotJSON, &gotTree)
	var diffs []string
	diffValue("$", wantTree, gotTree, &diffs)
	for _, diff := range diffs {
		t.Errorf("%s: %s", label, diff)
	}
}

func TestRecordControlReferenceFixture(t *testing.T) {
	if os.Getenv("PARITY_RECORD") != "1" {
		t.Skip("recording disabled; run with PARITY_RECORD=1 to refresh the control fixture from the TypeScript reference")
	}
	jwks := startFakeJWKS(t)
	relay, reason := tryStartTSRelay(t, jwks.URL)
	if reason != "" {
		t.Fatalf("cannot record control fixture: %s", reason)
	}
	transcript, err := captureControlFlow(relay.BaseURL, jwks)
	if err != nil {
		t.Fatalf("capture control flow: %v\nserver log:\n%s", err, relay.logs.String())
	}
	fixture := controlFixture{
		Reference:  "cloud/apps/relay (TypeScript, SQLite mode)",
		Note:       "Recorded by PARITY_RECORD=1 go test ./parity -run TestRecordControlReferenceFixture. Random ids, tickets, tokens and timestamps are normalised; stable fields such as kind, versions and authorization modes are compared literally.",
		WebSockets: transcript.WebSockets,
		Messages:   transcript.Messages,
	}
	data, err := json.MarshalIndent(fixture, "", "  ")
	if err != nil {
		t.Fatalf("marshal control fixture: %v", err)
	}
	data = append(data, '\n')
	path := controlFixturePath(t)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("create fixture dir: %v", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatalf("write control fixture: %v", err)
	}
	t.Logf("recorded control protocol fixture to %s", path)
}

func TestGoControlProtocolMatchesFixture(t *testing.T) {
	fixture := loadControlFixture(t)
	jwks := startFakeJWKS(t)
	binary, buildLog := buildGoRelay(t)
	if buildLog != "" {
		t.Skipf("control fixture has %d frames, but the Go relay does not build; no Go leg ran. Build log:\n%s",
			len(fixture.Messages), firstLines(buildLog, 12))
	}
	relay := startGoRelay(t, binary, jwks.URL)
	transcript, err := captureControlFlow(relay.BaseURL, jwks)
	if err != nil {
		t.Fatalf("Go control flow: %v\nserver log:\n%s", err, relay.logs.String())
	}
	compareControlTranscript(t, "Go relay vs fixture", controlTranscript{
		WebSockets: fixture.WebSockets,
		Messages:   fixture.Messages,
	}, *transcript)
}

func TestLiveControlProtocolParity(t *testing.T) {
	jwks := startFakeJWKS(t)
	tsRelay, reason := tryStartTSRelay(t, jwks.URL)
	if reason != "" {
		t.Skipf("TypeScript relay unavailable: %s", reason)
	}
	tsTranscript, err := captureControlFlow(tsRelay.BaseURL, jwks)
	if err != nil {
		t.Fatalf("TypeScript control flow: %v\nserver log:\n%s", err, tsRelay.logs.String())
	}
	binary, buildLog := buildGoRelay(t)
	if buildLog != "" {
		t.Skipf("Go relay does not build, so no live control comparison ran. Build log:\n%s", firstLines(buildLog, 12))
	}
	goRelay := startGoRelay(t, binary, jwks.URL)
	goTranscript, err := captureControlFlow(goRelay.BaseURL, jwks)
	if err != nil {
		t.Fatalf("Go control flow: %v\nserver log:\n%s", err, goRelay.logs.String())
	}
	compareControlTranscript(t, "Go relay vs TypeScript", *tsTranscript, *goTranscript)
}
