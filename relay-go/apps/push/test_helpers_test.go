package main

// Test fixtures mirroring cloud/apps/push/src/host-auth/*.test-fixture.ts and
// http/push-server-harness.test-fixture.ts.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

const gatewayOrigin = "https://push.onorca.dev"

const fcmTokenFixture = "fcm-token-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

// PushHostKeypair is a deterministic X25519 keypair.
type PushHostKeypair struct {
	PublicKey [32]byte
	SecretKey [32]byte
}

// CreatePushHostKeypair matches nacl.box.keyPair (seed 0 is not a valid
// deterministic seed stand-in, so seed must be > 0 when supplied).
func CreatePushHostKeypair(seed int) (PushHostKeypair, error) {
	if seed == 0 {
		publicKey, secretKey, err := box.GenerateKey(rand.Reader)
		if err != nil {
			return PushHostKeypair{}, err
		}
		return PushHostKeypair{PublicKey: *publicKey, SecretKey: *secretKey}, nil
	}
	var secret [32]byte
	for index := range secret {
		secret[index] = byte(seed)
	}
	public, err := curve25519.X25519(secret[:], curve25519.Basepoint)
	if err != nil {
		return PushHostKeypair{}, err
	}
	var publicKey [32]byte
	copy(publicKey[:], public)
	return PushHostKeypair{PublicKey: publicKey, SecretKey: secret}, nil
}

// HostPublicKeyB64 is the padded base64 public key.
func HostPublicKeyB64(keypair PushHostKeypair) string {
	return base64.StdEncoding.EncodeToString(keypair.PublicKey[:])
}

// PushChallengeWire is the challenge response shape.
type PushChallengeWire struct {
	ChallengeID                  string `json:"challengeId"`
	GatewayEphemeralPublicKeyB64 string `json:"gatewayEphemeralPublicKeyB64"`
	NonceB64                     string `json:"nonceB64"`
	CiphertextB64                string `json:"ciphertextB64"`
	ExpiresAt                    int64  `json:"expiresAt"`
}

// PushHostProofContext configures challenge answering.
type PushHostProofContext struct {
	GatewayOrigin string
	Keypair       PushHostKeypair
	Now           func() int64
	OnInvalid     func(reason string)
}

func transcriptFields(transcript []byte) (map[string][]byte, bool) {
	fields := map[string][]byte{}
	offset := 0
	for offset < len(transcript) {
		if offset+4 > len(transcript) {
			return nil, false
		}
		nameLength := int(binary.BigEndian.Uint32(transcript[offset:]))
		offset += 4
		if offset+nameLength > len(transcript) {
			return nil, false
		}
		name := string(transcript[offset : offset+nameLength])
		offset += nameLength
		if offset+4 > len(transcript) {
			return nil, false
		}
		valueLength := int(binary.BigEndian.Uint32(transcript[offset:]))
		offset += 4
		if offset+valueLength > len(transcript) {
			return nil, false
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, false
		}
		fields[name] = transcript[offset : offset+valueLength]
		offset += valueLength
	}
	return fields, offset == len(transcript)
}

func readUint64(value []byte) (int64, bool) {
	if len(value) != 8 {
		return 0, false
	}
	parsed := binary.BigEndian.Uint64(value)
	if parsed > uint64(contract.MaxSafeInteger) {
		return 0, false
	}
	return int64(parsed), true
}

func equalBytes(left, right []byte) bool {
	return len(left) == len(right) && bytes.Equal(left, right)
}

func validateTranscript(transcript []byte, challenge PushChallengeWire, context PushHostProofContext, gatewayKey, nonce []byte) bool {
	fields, ok := transcriptFields(transcript)
	if !ok || len(fields) != contract.PUSH_HOST_PROOF_TRANSCRIPT_FIELD_COUNT {
		if context.OnInvalid != nil {
			context.OnInvalid("transcript-structure")
		}
		return false
	}
	nowFn := context.Now
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().UnixMilli() }
	}
	now := nowFn()
	issuedAt, issuedOK := readUint64(fields["issuedAt"])
	expiresAt, expiresOK := readUint64(fields["expiresAt"])
	fingerprint := DeriveHostFingerprint(context.Keypair.PublicKey[:])
	type check struct {
		name string
		ok   bool
	}
	checks := []check{
		{"issuedAt-readable", issuedOK},
		{"issuedAt-not-future", !issuedOK || issuedAt-contract.PUSH_LIMITS.ClockSkewToleranceMs <= now},
		{"not-expired", now-contract.PUSH_LIMITS.ClockSkewToleranceMs <= challenge.ExpiresAt},
		{"issuedAt-before-expiry", !issuedOK || issuedAt <= challenge.ExpiresAt},
		{"window", !issuedOK || challenge.ExpiresAt-issuedAt <= contract.PUSH_LIMITS.ChallengeTTLMs},
		{"expiry-consistent", expiresOK && expiresAt == challenge.ExpiresAt},
		{"protocol", equalBytes(fields["protocol"], []byte(contract.PUSH_HOST_PROOF_TRANSCRIPT_DOMAIN))},
		{"version", equalBytes(fields["version"], []byte{1})},
		{"gatewayOrigin", equalBytes(fields["gatewayOrigin"], []byte(context.GatewayOrigin))},
		{"gatewayEphemeralPublicKey", equalBytes(fields["gatewayEphemeralPublicKey"], gatewayKey)},
		{"challengeNonce", equalBytes(fields["challengeNonce"], nonce)},
		{"challengeId", equalBytes(fields["challengeId"], []byte(challenge.ChallengeID))},
		{"hostFingerprint", equalBytes(fields["hostFingerprint"], []byte(fingerprint))},
		{"hostPublicKey", equalBytes(fields["hostPublicKey"], context.Keypair.PublicKey[:])},
	}
	failed := make([]string, 0)
	for _, entry := range checks {
		if !entry.ok {
			failed = append(failed, entry.name)
		}
	}
	if len(failed) == 0 {
		return true
	}
	if context.OnInvalid != nil {
		reason := "transcript:"
		for index, name := range failed {
			if index > 0 {
				reason += "+"
			}
			reason += name
		}
		context.OnInvalid(reason)
	}
	return false
}

// AnswerPushHostChallenge models shipped desktop challenge answering.
func AnswerPushHostChallenge(challenge PushChallengeWire, context PushHostProofContext) string {
	gatewayKey, ok := DecodeCanonicalBase64(challenge.GatewayEphemeralPublicKeyB64, 32)
	if !ok {
		return ""
	}
	nonceBytes, ok := DecodeCanonicalBase64(challenge.NonceB64, 24)
	if !ok {
		return ""
	}
	ciphertext, err := base64.StdEncoding.DecodeString(challenge.CiphertextB64)
	if err != nil || base64.StdEncoding.EncodeToString(ciphertext) != challenge.CiphertextB64 {
		return ""
	}
	var gateway [32]byte
	copy(gateway[:], gatewayKey)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	plaintext, opened := box.Open(nil, ciphertext, &nonce, &gateway, &context.Keypair.SecretKey)
	if !opened {
		if context.OnInvalid != nil {
			context.OnInvalid("challenge-box-open")
		}
		return ""
	}
	domain := []byte(contract.PUSH_HOST_CHALLENGE_PLAINTEXT_DOMAIN + "\x00")
	if !equalBytes(plaintext[:len(domain)], domain) || len(plaintext) < len(domain)+36 {
		return ""
	}
	transcriptLength := int(binary.BigEndian.Uint32(plaintext[len(domain):]))
	transcriptStart := len(domain) + 4
	secretStart := transcriptStart + transcriptLength
	if secretStart+32 != len(plaintext) {
		return ""
	}
	transcript := plaintext[transcriptStart:secretStart]
	if !validateTranscript(transcript, challenge, context, gatewayKey, nonceBytes) {
		return ""
	}
	mac := hmac.New(sha256.New, plaintext[secretStart:])
	mac.Write([]byte(contract.PUSH_HOST_PROOF_TRANSCRIPT_DOMAIN + "\x00ack\x00"))
	mac.Write(transcript)
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// PushTestConfig builds a config with a generated P-256 key.
func PushTestConfig(t *testing.T) PushConfig {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	return PushConfig{
		Mode:             "active",
		Port:             0,
		PublicURL:        gatewayOrigin,
		DataDir:          "./data/push-test",
		DatabasePoolMax:  10,
		Apns:             &ApnsCredentials{KeyPEM: string(keyPEM), KeyID: "ABCDE12345", TeamID: "TEAM123456"},
		ApnsTopic:        "com.stably.orca.mobile",
		FcmProjectID:     "onorca-cloud",
		TrustedProxyHops: 0,
	}
}

// NotificationFixture mirrors the TS harness notification().
func NotificationFixture(overrides map[string]any) map[string]any {
	notification := map[string]any{
		"notificationId":    "note-1",
		"notificationSeq":   1,
		"notificationEpoch": "epoch-1",
		"source":            "agent-task-complete",
		"agentState":        "needs-input",
		"title":             "Agent needs input",
		"body":              "Waiting on your answer",
		"worktreeId":        "wt-1",
	}
	for key, value := range overrides {
		notification[key] = value
	}
	return notification
}

// PushServerHarness bundles a server and fake provider transports.
type PushServerHarness struct {
	T            *testing.T
	Server       *PushServer
	Database     interface{ Close() error }
	ApnsRequests []ApnsRequest
	FcmRequests  []FcmRequest
	clock        int64
	apnsResponse *ApnsResponse
	fcmResponse  *FcmResponse
}

// CreatePushServerHarness mirrors createPushServerHarness.
func CreatePushServerHarness(t *testing.T) *PushServerHarness {
	t.Helper()
	database, err := OpenInMemoryPushDatabase(context.Background())
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	harness := &PushServerHarness{
		T:        t,
		Database: database,
		clock:    1_700_000_000_000,
	}
	harness.apnsResponse = &ApnsResponse{Status: 200, Body: ""}
	harness.fcmResponse = &FcmResponse{Status: 200, Body: "{}"}
	server, err := CreatePushServer(PushTestConfig(t), database, PushServerOptions{
		Now: func() int64 { return harness.clock },
		ApnsTransport: func(request ApnsRequest) (*ApnsResponse, error) {
			harness.ApnsRequests = append(harness.ApnsRequests, request)
			return harness.apnsResponse, nil
		},
		FcmTransport: func(request FcmRequest) (*FcmResponse, error) {
			harness.FcmRequests = append(harness.FcmRequests, request)
			return harness.fcmResponse, nil
		},
		FcmAccessToken: func(context.Context) (string, error) { return "access-token", nil },
	})
	if err != nil {
		_ = database.Close()
		t.Fatalf("create server: %v", err)
	}
	harness.Server = server
	return harness
}

// Close stops the worker and closes the database.
func (h *PushServerHarness) Close() {
	h.Server.Worker.Stop()
	_ = h.Database.Close()
}

func (h *PushServerHarness) request(method, path string, body []byte, token string, headers map[string]string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	if body != nil {
		request.Header.Set("content-type", "application/json")
	}
	if token != "" {
		request.Header.Set("authorization", "Bearer "+token)
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	h.Server.App.ServeHTTP(recorder, request)
	return recorder
}

// Post sends a JSON body.
func (h *PushServerHarness) Post(path string, body any, token string) *httptest.ResponseRecorder {
	encoded, err := json.Marshal(body)
	if err != nil {
		h.T.Fatalf("marshal body: %v", err)
	}
	return h.request(http.MethodPost, path, encoded, token, nil)
}

// Authorized sends an arbitrary authenticated request.
func (h *PushServerHarness) Authorized(method, path string, token string) *httptest.ResponseRecorder {
	return h.request(method, path, nil, token, nil)
}

// IssueChallenge posts /v1/host/challenge.
func (h *PushServerHarness) IssueChallenge(keypair PushHostKeypair) PushChallengeWire {
	h.T.Helper()
	response := h.Post("/v1/host/challenge", map[string]any{
		"v": 1, "hostPublicKeyB64": HostPublicKeyB64(keypair),
	}, "")
	if response.Code != 200 {
		h.T.Fatalf("challenge status = %d body = %s", response.Code, response.Body.String())
	}
	var challenge PushChallengeWire
	if err := json.Unmarshal(response.Body.Bytes(), &challenge); err != nil {
		h.T.Fatalf("decode challenge: %v", err)
	}
	return challenge
}

// Answer builds the proof for a challenge.
func (h *PushServerHarness) Answer(challenge PushChallengeWire, keypair PushHostKeypair) string {
	h.T.Helper()
	proof := AnswerPushHostChallenge(challenge, PushHostProofContext{
		GatewayOrigin: gatewayOrigin,
		Keypair:       keypair,
		Now:           func() int64 { return h.clock },
	})
	if proof == "" {
		h.T.Fatal("proof was empty")
	}
	return proof
}

// Now returns the fake clock.
func (h *PushServerHarness) Now() int64 { return h.clock }

// AdvanceClock moves the fake clock.
func (h *PushServerHarness) AdvanceClock(deltaMs int64) { h.clock += deltaMs }

// SetApnsResponse overrides the fake APNs reply.
func (h *PushServerHarness) SetApnsResponse(response *ApnsResponse) { h.apnsResponse = response }

// SetFcmResponse overrides the fake FCM reply.
func (h *PushServerHarness) SetFcmResponse(response *FcmResponse) { h.fcmResponse = response }

// FlushDeliveries runs one worker drain round.
func (h *PushServerHarness) FlushDeliveries() {
	if err := h.Server.Worker.RunDue(context.Background()); err != nil {
		h.T.Fatalf("run due: %v", err)
	}
}

// SignIn completes the challenge/session flow.
func (h *PushServerHarness) SignIn(keypair PushHostKeypair) string {
	h.T.Helper()
	challenge := h.IssueChallenge(keypair)
	response := h.Post("/v1/host/session", map[string]any{
		"v": 1, "challengeId": challenge.ChallengeID, "proofB64": h.Answer(challenge, keypair),
	}, "")
	if response.Code != 200 {
		h.T.Fatalf("session status = %d body = %s", response.Code, response.Body.String())
	}
	var parsed contract.PushHostSessionResponse
	if err := json.Unmarshal(response.Body.Bytes(), &parsed); err != nil {
		h.T.Fatalf("decode session: %v", err)
	}
	return parsed.SessionToken
}

// RegisterAndroid registers an Android device.
func (h *PushServerHarness) RegisterAndroid(token string, deviceID string) string {
	h.T.Helper()
	response := h.Post("/v1/devices", map[string]any{
		"v": 1, "deviceId": deviceID, "platform": "android", "token": fcmTokenFixture,
	}, token)
	if response.Code != 200 {
		h.T.Fatalf("register status = %d body = %s", response.Code, response.Body.String())
	}
	var parsed struct {
		RegistrationID string `json:"registrationId"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &parsed); err != nil {
		h.T.Fatalf("decode registration: %v", err)
	}
	return parsed.RegistrationID
}
