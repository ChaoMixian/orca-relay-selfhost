package relaycontract

// Port of cloud/packages/relay-contract/src/contract.test.ts plus golden
// vectors for the host-proof transcript and ingress header.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestBuildHostProofTranscriptMatchesContract(t *testing.T) {
	eph := bytes.Repeat([]byte{1}, 32)
	nonce := bytes.Repeat([]byte{4}, 24)
	host := bytes.Repeat([]byte{2}, 32)
	previous := uint64(6)
	transcript, err := BuildHostProofTranscript(HostProofTranscriptInput{
		RelayOrigin:             "https://relay.onorca.dev",
		RelayEphemeralPublicKey: eph,
		ChallengeNonce:          nonce,
		ChallengeID:             "challenge-1",
		IssuedAt:                1_700_000_000_000,
		ExpiresAt:               1_700_000_010_000,
		UserID:                  "user-1",
		ProfileID:               "profile-1",
		OrganizationID:          "org-1",
		RelayHostID:             "abcdefghijklmnop",
		HostPublicKey:           host,
		AssignmentEpoch:         7,
		PreviousGeneration:      &previous,
		ResumeRequested:         true,
	})
	if err != nil {
		t.Fatalf("BuildHostProofTranscript: %v", err)
	}
	if got := base64.RawURLEncoding.EncodeToString(transcript); got != goldenContractTranscriptBase64Url {
		t.Fatalf("transcript base64url mismatch:\n got %s\nwant %s", got, goldenContractTranscriptBase64Url)
	}
	if got := hex.EncodeToString(transcript); got != goldenTranscriptAHex {
		t.Fatalf("transcript hex mismatch:\n got %s\nwant %s", got, goldenTranscriptAHex)
	}
}

func secondTranscriptInput() HostProofTranscriptInput {
	eph := make([]byte, 32)
	for i := range eph {
		eph[i] = byte(255 - i)
	}
	nonce := make([]byte, 24)
	for i := range nonce {
		nonce[i] = byte(i + 7)
	}
	return HostProofTranscriptInput{
		RelayOrigin:             "https://relay.example:8443",
		RelayEphemeralPublicKey: eph,
		ChallengeNonce:          nonce,
		ChallengeID:             "cid/ü-2",
		IssuedAt:                0,
		ExpiresAt:               uint64(MaxSafeInteger),
		UserID:                  "u2",
		ProfileID:               "p2",
		OrganizationID:          "o2",
		RelayHostID:             "JJjjKKkkLLllMMmm",
		HostPublicKey:           []byte("host-public-key-32-bytes-xxxxxxx"),
		AssignmentEpoch:         uint64(MaxSafeInteger),
		ResumeRequested:         false,
	}
}

func TestBuildHostProofTranscriptGoldenSecondVector(t *testing.T) {
	input := secondTranscriptInput()
	transcript, err := BuildHostProofTranscript(input)
	if err != nil {
		t.Fatalf("BuildHostProofTranscript: %v", err)
	}
	if got := hex.EncodeToString(transcript); got != goldenTranscriptBHex {
		t.Fatalf("transcript B hex mismatch:\n got %s\nwant %s", got, goldenTranscriptBHex)
	}
	if len(input.HostPublicKey) != 32 {
		t.Fatalf("fixture host key must be 32 bytes, got %d", len(input.HostPublicKey))
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i * 7 % 256)
	}
	plaintext, err := BuildHostChallengePlaintext(transcript, secret)
	if err != nil {
		t.Fatalf("BuildHostChallengePlaintext: %v", err)
	}
	if got := base64.RawURLEncoding.EncodeToString(plaintext); got != goldenPlaintextBBase64Url {
		t.Fatalf("plaintext B mismatch:\n got %s\nwant %s", got, goldenPlaintextBBase64Url)
	}
	macInput := BuildHostProofMacInput(transcript)
	if got := base64.RawURLEncoding.EncodeToString(macInput); got != goldenMacInputBBase64Url {
		t.Fatalf("mac input B mismatch:\n got %s\nwant %s", got, goldenMacInputBBase64Url)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(macInput)
	if len(mac.Sum(nil)) != sha256.Size {
		t.Fatal("unexpected MAC size")
	}
}

func TestBuildHostProofTranscriptEmptyPreviousGeneration(t *testing.T) {
	input := secondTranscriptInput()
	input.RelayOrigin = "https://x.example"
	input.ChallengeID = "c"
	input.IssuedAt = 1
	input.ExpiresAt = 2
	input.UserID = "u"
	input.ProfileID = "p"
	input.OrganizationID = "o"
	input.RelayHostID = "0123456789abcdef"
	input.AssignmentEpoch = 0
	transcript, err := BuildHostProofTranscript(input)
	if err != nil {
		t.Fatalf("BuildHostProofTranscript: %v", err)
	}
	if got := hex.EncodeToString(transcript); got != goldenEmptyPreviousHex {
		t.Fatalf("empty-previous transcript mismatch:\n got %s\nwant %s", got, goldenEmptyPreviousHex)
	}
}

func TestBuildHostProofTranscriptRejectsWrongLengths(t *testing.T) {
	base := secondTranscriptInput()
	cases := []struct {
		name   string
		mutate func(*HostProofTranscriptInput)
		want   string
	}{
		{"relay key", func(in *HostProofTranscriptInput) { in.RelayEphemeralPublicKey = make([]byte, 31) }, "relayEphemeralPublicKey must be 32 bytes"},
		{"nonce", func(in *HostProofTranscriptInput) { in.ChallengeNonce = make([]byte, 23) }, "challengeNonce must be 24 bytes"},
		{"host key", func(in *HostProofTranscriptInput) { in.HostPublicKey = make([]byte, 33) }, "hostPublicKey must be 32 bytes"},
	}
	for _, testCase := range cases {
		input := base
		testCase.mutate(&input)
		if _, err := BuildHostProofTranscript(input); err == nil || err.Error() != testCase.want {
			t.Fatalf("%s: got %v, want %q", testCase.name, err, testCase.want)
		}
	}
	if _, err := BuildHostChallengePlaintext([]byte("t"), make([]byte, 31)); err == nil || err.Error() != "challengeSecret must be 32 bytes" {
		t.Fatalf("challenge secret length: got %v", err)
	}
}

func TestIngressHeaderGoldenVectors(t *testing.T) {
	claim := IngressClaim{Name: "cn", Origin: "https://cn.relay.example", ClientIP: "198.51.100.7"}
	const now = 1_800_000_000_000
	if got := SignIngressHeader(goldenIngressSecret1, claim, now); got != goldenIngressHeader1 {
		t.Fatalf("header mismatch:\n got %s\nwant %s", got, goldenIngressHeader1)
	}
	verified := VerifyIngressHeader(goldenIngressHeader1, []string{goldenIngressSecret1}, now)
	if verified == nil || *verified != claim {
		t.Fatalf("verify claim mismatch: %#v", verified)
	}
	claim2 := IngressClaim{Name: "us", Origin: "https://us.relay.example", ClientIP: "203.0.113.9"}
	if got := SignIngressHeader(goldenIngressSecret2, claim2, 1_700_000_000_000); got != goldenIngressHeader2 {
		t.Fatalf("header 2 mismatch:\n got %s\nwant %s", got, goldenIngressHeader2)
	}
	if verified := VerifyIngressHeader(goldenIngressHeader2, []string{goldenIngressSecret2}, 1_700_000_000_000); verified == nil || *verified != claim2 {
		t.Fatalf("verify claim 2 mismatch: %#v", verified)
	}
}

func TestIngressHeaderRefusesWrongSecretAndEdits(t *testing.T) {
	claim := IngressClaim{Name: "cn", Origin: "https://cn.relay.example", ClientIP: "198.51.100.7"}
	const now = 1_800_000_000_000
	header := SignIngressHeader(goldenIngressSecret1, claim, now)
	if VerifyIngressHeader(header, []string{goldenIngressSecret2}, now) != nil {
		t.Fatal("accepted a different secret")
	}
	if VerifyIngressHeader(header, nil, now) != nil {
		t.Fatal("accepted with no configured secrets")
	}
	edits := []string{
		strings.Replace(header, "198.51.100.7", "198.51.100.8", 1),
		strings.Replace(header, "https://cn.", "https://xx.", 1),
		strings.Replace(header, "v1", "v2", 1),
		header + " extra",
		header[:len(header)-1],
		"",
		"v1",
	}
	for _, edited := range edits {
		if VerifyIngressHeader(edited, []string{goldenIngressSecret1}, now) != nil {
			t.Fatalf("accepted edited header %q", edited)
		}
	}
	if VerifyIngressHeader(header, []string{goldenIngressSecret1}, now+121_000) != nil {
		t.Fatal("accepted a header past the skew window")
	}
	if VerifyIngressHeader(header, []string{goldenIngressSecret1}, now-121_000) != nil {
		t.Fatal("accepted a header before the skew window")
	}
	if VerifyIngressHeader(header, []string{goldenIngressSecret1}, now+119_000) == nil {
		t.Fatal("rejected a header inside the skew window")
	}
	if VerifyIngressHeader(header, []string{goldenIngressSecret1}, now+120_000) == nil {
		t.Fatal("rejected a header exactly on the skew boundary")
	}
}

func TestIngressHeaderRejectsNonCanonicalOrigin(t *testing.T) {
	claim := IngressClaim{Name: "cn", Origin: "https://cn.relay.example/x", ClientIP: "198.51.100.7"}
	const now = 1_800_000_000_000
	header := SignIngressHeader(goldenIngressSecret1, claim, now)
	if VerifyIngressHeader(header, []string{goldenIngressSecret1}, now) != nil {
		t.Fatal("accepted a header with a non-canonical origin")
	}
	valid := IngressClaim{Name: "cn", Origin: "https://cn.relay.example", ClientIP: "198.51.100.7"}
	if VerifyIngressHeader(SignIngressHeader(goldenIngressSecret1, valid, now), []string{goldenIngressSecret2, goldenIngressSecret1}, now) == nil {
		t.Fatal("rejected a header signed by a rotated-in secret")
	}
}

func TestWireScalarValidation(t *testing.T) {
	base64URL32 := strings.Repeat("A", 43)
	base64URL24 := strings.Repeat("A", 32)
	base6432 := strings.Repeat("A", 43) + "="
	hostID := "abcdefghijklmnop"
	if !ValidBase64Url32Byte(base64URL32) || ValidBase64Url32Byte(strings.Repeat("A", 42)) || ValidBase64Url32Byte(base64URL32+"A") {
		t.Fatal("base64url 32 validation")
	}
	if !ValidBase64Url24Byte(base64URL24) || ValidBase64Url24Byte(base64URL24+"A") {
		t.Fatal("base64url 24 validation")
	}
	if !ValidBase6432Byte(base6432) || ValidBase6432Byte(base64URL32) {
		t.Fatal("base64 32 validation")
	}
	if !ValidBase64Raw24Byte(base64URL24) || ValidBase64Raw24Byte(base64URL24+"=") {
		t.Fatal("raw base64 24 validation")
	}
	if !ValidRelayHostID(hostID) || ValidRelayHostID(hostID+"a") || ValidRelayHostID("short") {
		t.Fatal("relay host id validation")
	}
	if !ValidOpaqueID("id") || !ValidOpaqueID(strings.Repeat("x", 128)) || ValidOpaqueID("") || ValidOpaqueID(strings.Repeat("x", 129)) {
		t.Fatal("opaque id validation")
	}
	if !ValidEpochMs(0) || !ValidEpochMs(MaxSafeInteger) || ValidEpochMs(-1) || ValidEpochMs(MaxSafeInteger+1) {
		t.Fatal("epoch validation")
	}
	if !ValidPositiveDurationMs(1) || !ValidPositiveDurationMs(PositiveDurationMsMax) || ValidPositiveDurationMs(0) || ValidPositiveDurationMs(PositiveDurationMsMax+1) {
		t.Fatal("positive duration validation")
	}
	valid := []string{
		"https://relay.example", "https://relay.example:8443",
		"https://127.0.0.1", "https://a.example:0", "https://[::1]", "https://[::ffff:c000:201]",
		"https://a..com", "https://a_b.com", "https://a.example.",
	}
	for _, value := range valid {
		if !ValidCanonicalHTTPSOrigin(value) {
			t.Fatalf("rejected canonical origin %q", value)
		}
	}
	invalid := []string{
		"https://relay.example/", "HTTPS://relay.example", "https://relay.example:443",
		"http://relay.example", "https://relay.example?x=1", "https://relay.example#", "https://user@relay.example",
		"https://relay.example/path", "",
		"https://127.1", "https://127.0.0.01", "https://0x7f.0.0.1",
		"https://999.1.1.1", "https://1.2.3.4.5", "https://1.2.3.4.", "https://127.0.0.1.",
		"https://[0:0:0:0:0:0:0:1]", "https://[::ffff:192.0.2.1]", "https://[::::]",
	}
	for _, value := range invalid {
		if ValidCanonicalHTTPSOrigin(value) {
			t.Fatalf("accepted non-canonical origin %q", value)
		}
	}
}

func TestParseJSONScalars(t *testing.T) {
	if value, err := ParseOpaqueID([]byte(`"id-1"`)); err != nil || value != "id-1" {
		t.Fatalf("opaque id: %q %v", value, err)
	}
	if _, err := ParseOpaqueID([]byte(`1`)); err == nil {
		t.Fatal("accepted a number as an opaque id")
	}
	if _, err := ParseOpaqueID([]byte(`null`)); err == nil {
		t.Fatal("accepted null as an opaque id")
	}
	if value, err := ParseEpochMs([]byte(`1700000000000`)); err != nil || value != 1_700_000_000_000 {
		t.Fatalf("epoch: %d %v", value, err)
	}
	if _, err := ParseGeneration([]byte(`1.5`)); err == nil {
		t.Fatal("accepted a fractional generation")
	}
	if _, err := ParseGeneration([]byte(`true`)); err == nil {
		t.Fatal("accepted a boolean generation")
	}
	if value, err := ParsePositiveDurationMs([]byte(`86400000`)); err != nil || value != 86_400_000 {
		t.Fatalf("duration: %d %v", value, err)
	}
	if _, err := ParsePositiveDurationMs([]byte(`0`)); err == nil {
		t.Fatal("accepted a zero duration")
	}
	if _, err := ParseCanonicalHTTPSOrigin([]byte(`"https://relay.example/"`)); err == nil {
		t.Fatal("accepted a non-canonical origin")
	}
}

func TestHeartbeatSchemaStrict(t *testing.T) {
	heartbeat, err := ParseHeartbeat([]byte(`{"t":123}`))
	if err != nil || heartbeat.T != 123 {
		t.Fatalf("heartbeat: %#v %v", heartbeat, err)
	}
	for _, raw := range []string{`{"t":123,"x":1}`, `{}`, `{"t":"123"}`, `{"t":-1}`, `{"t":1.5}`, `null`, `[]`} {
		if _, err := ParseHeartbeat([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid heartbeat %s", raw)
		}
	}
}

func TestHostHelloSchema(t *testing.T) {
	valid := `{"v":1,"relayHostId":"abcdefghijklmnop","assignmentEpoch":3,` +
		`"hostPublicKeyB64":"` + strings.Repeat("A", 43) + `=","appVersion":"1.0.0"}`
	hello, err := ParseHostHello([]byte(valid))
	if err != nil {
		t.Fatalf("ParseHostHello: %v", err)
	}
	if hello.RelayHostID != "abcdefghijklmnop" || hello.PreviousGeneration != nil || hello.ControlResumeSecret != nil {
		t.Fatalf("unexpected hello: %#v", hello)
	}
	withOptional := `{"v":1,"relayHostId":"abcdefghijklmnop","assignmentEpoch":3,` +
		`"hostPublicKeyB64":"` + strings.Repeat("A", 43) + `=","appVersion":"1.0.0",` +
		`"previousGeneration":2,"controlResumeSecret":"` + strings.Repeat("A", 43) + `"}`
	hello, err = ParseHostHello([]byte(withOptional))
	if err != nil || hello.PreviousGeneration == nil || *hello.PreviousGeneration != 2 || hello.ControlResumeSecret == nil {
		t.Fatalf("optional hello: %#v %v", hello, err)
	}
	invalid := []string{
		strings.Replace(valid, `"appVersion"`, `"extra":1,"appVersion"`, 1),
		strings.Replace(valid, `"assignmentEpoch":3`, `"assignmentEpoch":"3"`, 1),
		strings.Replace(valid, `"assignmentEpoch":3,`, ``, 1),
		strings.Replace(valid, `"v":1`, `"v":2`, 1),
		strings.Replace(valid, `"appVersion":"1.0.0"`, `"appVersion":""`, 1),
	}
	for _, raw := range invalid {
		if _, err := ParseHostHello([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid hello %s", raw)
		}
	}
}

func TestHostHelloAckAndPendingConnections(t *testing.T) {
	secret := strings.Repeat("A", 43)
	valid := `{"v":1,"generation":2,"controlResumeSecret":"` + secret + `","leaseExpiresAt":10,` +
		`"activeConnIds":["c1"],"pendingConns":[{"connId":"c2","connTicket":"` + secret + `","kind":"invite","relayDeviceId":"d1"}]}`
	ack, err := ParseHostHelloAck([]byte(valid))
	if err != nil {
		t.Fatalf("ParseHostHelloAck: %v", err)
	}
	if len(ack.ActiveConnIDs) != 1 || len(ack.PendingConns) != 1 || ack.PendingConns[0].Kind == nil || *ack.PendingConns[0].Kind != "invite" {
		t.Fatalf("unexpected ack: %#v", ack)
	}
	tooMany := `{"v":1,"generation":2,"controlResumeSecret":"` + secret + `","leaseExpiresAt":10,` +
		`"activeConnIds":["1","2","3","4","5","6","7","8","9"],"pendingConns":[]}`
	if _, err := ParseHostHelloAck([]byte(tooMany)); err == nil {
		t.Fatal("accepted more than 8 active connections")
	}
	badKind := strings.Replace(valid, `"kind":"invite"`, `"kind":"bogus"`, 1)
	if _, err := ParseHostHelloAck([]byte(badKind)); err == nil {
		t.Fatal("accepted an invalid connection kind")
	}
	if _, err := ParseHostHelloAck([]byte(strings.Replace(valid, `"activeConnIds":["c1"]`, `"activeConnIds":[]`, 1))); err != nil {
		t.Fatalf("rejected empty active connections: %v", err)
	}
}

func TestKeepaliveAndControlFrames(t *testing.T) {
	offer, err := ParseKeepaliveOffer([]byte(`{"type":"keepalive-offer","v":1,"intervalMs":15000}`))
	if err != nil || offer.IntervalMs != 15_000 {
		t.Fatalf("keepalive offer: %#v %v", offer, err)
	}
	for _, raw := range []string{
		`{"type":"keepalive-offer","v":1,"intervalMs":999}`,
		`{"type":"keepalive-offer","v":1,"intervalMs":60001}`,
		`{"type":"keepalive-offer","v":1,"intervalMs":1000.5}`,
		`{"type":"other","v":1,"intervalMs":1000}`,
	} {
		if _, err := ParseKeepaliveOffer([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid offer %s", raw)
		}
	}
	if _, err := ParseAuthRefresh([]byte(`{"relayJwt":"jwt"}`)); err != nil {
		t.Fatalf("auth refresh: %v", err)
	}
	if _, err := ParseAuthRefresh([]byte(`{"relayJwt":""}`)); err == nil {
		t.Fatal("accepted an empty auth refresh")
	}
	if _, err := ParseDrain([]byte(`{"graceMs":0,"recovery":"resolve-director"}`)); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if _, err := ParseDrain([]byte(`{"graceMs":3600001,"recovery":"resolve-director"}`)); err == nil {
		t.Fatal("accepted an oversized drain")
	}
	if _, err := ParseDrain([]byte(`{"graceMs":1,"recovery":"other"}`)); err == nil {
		t.Fatal("accepted an unknown drain recovery")
	}
}

func TestParseRelayHostCapabilities(t *testing.T) {
	got := ParseRelayHostCapabilities("pending-conn-details, idle-regional-rehome-v1 ,, ")
	if len(got) != 2 {
		t.Fatalf("capabilities: %#v", got)
	}
	for _, capability := range []string{RELAY_HOST_CAPABILITY_PENDING_CONN_DETAILS, RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME} {
		if _, ok := got[capability]; !ok {
			t.Fatalf("missing %s", capability)
		}
	}
	if len(ParseRelayHostCapabilities()) != 0 {
		t.Fatal("nil header produced capabilities")
	}
	long := strings.Repeat("a", 65)
	if len(ParseRelayHostCapabilities(long)) != 0 {
		t.Fatal("accepted an overlong capability")
	}
	many := make([]string, 0, 20)
	for i := range 20 {
		many = append(many, "cap"+string(rune('a'+i)))
	}
	if got := ParseRelayHostCapabilities(strings.Join(many, ",")); len(got) != 16 {
		t.Fatalf("expected 16 capabilities, got %d", len(got))
	}
	if got := ParseRelayHostCapabilities("a", "b"); len(got) != 2 {
		t.Fatalf("multi-value header: %#v", got)
	}
}

func TestHostCloseReason(t *testing.T) {
	reason := RelayHostCloseReasonFrom("signed-out")
	if reason == nil || *reason != RELAY_HOST_CLOSE_REASON.SIGNED_OUT {
		t.Fatalf("signed-out: %#v", reason)
	}
	for _, value := range []any{"SIGNED-OUT", "", nil, 123, true} {
		if got := RelayHostCloseReasonFrom(value); got != nil {
			t.Fatalf("accepted %#v", value)
		}
	}
}

func TestSpliceStateMachine(t *testing.T) {
	if !CanAdvanceSplice(SPLICE_STATE.PRE_AUTH_ADMITTED, SPLICE_STATE.CREDENTIAL_LEASE_RESERVED) {
		t.Fatal("pre-auth should advance")
	}
	if !CanAdvanceSplice(SPLICE_STATE.SPLICED, SPLICE_STATE.TEARDOWN) {
		t.Fatal("spliced should tear down")
	}
	if CanAdvanceSplice(SPLICE_STATE.TEARDOWN, SPLICE_STATE.SPLICED) {
		t.Fatal("teardown must be terminal")
	}
	if CanAdvanceSplice(SPLICE_STATE.HOST_ATTACHED, SPLICE_STATE.SPLICED) {
		t.Fatal("must pass through client-acknowledged")
	}
	if !MayAcknowledgeClient(SPLICE_STATE.HOST_ATTACHED, true) {
		t.Fatal("should acknowledge with handlers")
	}
	if MayAcknowledgeClient(SPLICE_STATE.HOST_ATTACHED, false) || MayAcknowledgeClient(SPLICE_STATE.SPLICED, true) {
		t.Fatal("acknowledged too early")
	}
}

func TestAdmissionBudgets(t *testing.T) {
	if RELAY_ADMISSION_BUDGETS.MaxProcessQueuedBytes != 64*1024*1024 || RELAY_ADMISSION_BUDGETS.QueuedFrameOverheadBytes != 64 {
		t.Fatalf("unexpected budgets: %#v", RELAY_ADMISSION_BUDGETS)
	}
	for _, cap := range []int64{600, 1_000, 3_000} {
		if !IsRelayCellConnectionHardCap(cap) {
			t.Fatalf("rejected hard cap %d", cap)
		}
	}
	if IsRelayCellConnectionHardCap(900) {
		t.Fatal("accepted a non-cap value")
	}
	bounds := RelayCellAdmissionBounds(RelayCellConnectionHardCap600)
	if bounds.SocketAdmissionCeiling != 500 || bounds.MaxUnobservedBound != 499 {
		t.Fatalf("bounds: %#v", bounds)
	}
	if RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND != 2_899 {
		t.Fatalf("max unobserved: %d", RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND)
	}
	if got := CellPlacementCeiling(RelayCellConnectionHardCap600, 10); got != 490 {
		t.Fatalf("placement ceiling: %d", got)
	}
	if HasAdmissionCapacity(HasAdmissionCapacityInput{TotalRequests: 0, PreAuthConnections: 45, SourcePreAuthConnections: 0}) {
		t.Fatal("admitted at the pre-auth cap")
	}
	if HasAdmissionCapacity(HasAdmissionCapacityInput{TotalRequests: 0, PreAuthConnections: 0, SourcePreAuthConnections: 4}) {
		t.Fatal("admitted at the per-source cap")
	}
	if !HasAdmissionCapacity(HasAdmissionCapacityInput{TotalRequests: 649, PreAuthConnections: 0, SourcePreAuthConnections: 0}) {
		t.Fatal("rejected below the total ceiling")
	}
	if HasAdmissionCapacity(HasAdmissionCapacityInput{TotalRequests: 650, PreAuthConnections: 0, SourcePreAuthConnections: 0}) {
		t.Fatal("admitted at the total ceiling")
	}
	ten := int64(10)
	if !HasAdmissionCapacity(HasAdmissionCapacityInput{TotalRequests: 9, TotalRequestCeiling: &ten}) {
		t.Fatal("rejected below an explicit ceiling")
	}
	if HasAdmissionCapacity(HasAdmissionCapacityInput{TotalRequests: 10, TotalRequestCeiling: &ten}) {
		t.Fatal("admitted at an explicit ceiling")
	}
}

func TestAssignmentInvariants(t *testing.T) {
	record, err := ParseAssignmentActivity([]byte(`{
		"relayHostId":"abcdefghijklmnop","cellId":"cell-1","assignmentEpoch":1,
		"leaseExpiresAt":100,"lastActivityAt":200,"reservedControls":0,"reservedSplices":0,
		"reservedInvites":0,"pendingInstalls":0,"pendingConfirmations":0,"migrationLeases":0}`))
	if err != nil {
		t.Fatalf("ParseAssignmentActivity: %v", err)
	}
	if HasAssignmentActivity(record) {
		t.Fatal("idle record has activity")
	}
	if MayNormallyReassign(record, 200+ASSIGNMENT_LIMITS.DormantTTLMs-1) {
		t.Fatal("reassigned before the dormant TTL")
	}
	if !MayNormallyReassign(record, 200+ASSIGNMENT_LIMITS.DormantTTLMs) {
		t.Fatal("did not allow reassignment after the dormant TTL")
	}
	record.MigrationLeases = 1
	if !HasAssignmentActivity(record) || MayNormallyReassign(record, 1<<60) {
		t.Fatal("migration lease did not count as activity")
	}
	if _, err := ParseAssignmentActivity([]byte(`{"relayHostId":"abcdefghijklmnop"}`)); err == nil {
		t.Fatal("accepted an incomplete activity record")
	}
	if _, err := ParseAssignmentActivity([]byte(`{"relayHostId":"abcdefghijklmnop","cellId":"cell-1","assignmentEpoch":1,"leaseExpiresAt":100,"lastActivityAt":200,"reservedControls":-1,"reservedSplices":0,"reservedInvites":0,"pendingInstalls":0,"pendingConfirmations":0,"migrationLeases":0}`)); err == nil {
		t.Fatal("accepted negative reserved controls")
	}
}

func TestEvacuationCommitRefinements(t *testing.T) {
	base := `"relayHostId":"abcdefghijklmnop","sourceCellId":"a","targetCellId":"b","previousEpoch":4,"assignmentEpoch":5,"targetCapacityReserved":true`
	commit, err := ParseEvacuationCommit([]byte("{" + base + "}"))
	if err != nil || commit.AssignmentEpoch != 5 {
		t.Fatalf("evacuation commit: %#v %v", commit, err)
	}
	if _, err := ParseEvacuationCommit([]byte(`{"relayHostId":"abcdefghijklmnop","sourceCellId":"a","targetCellId":"a","previousEpoch":4,"assignmentEpoch":5,"targetCapacityReserved":true}`)); err == nil {
		t.Fatal("accepted the same source and target cell")
	}
	if _, err := ParseEvacuationCommit([]byte(`{"relayHostId":"abcdefghijklmnop","sourceCellId":"a","targetCellId":"b","previousEpoch":4,"assignmentEpoch":6,"targetCapacityReserved":true}`)); err == nil {
		t.Fatal("accepted a skipped epoch")
	}
	if _, err := ParseEvacuationCommit([]byte(`{"relayHostId":"abcdefghijklmnop","sourceCellId":"a","targetCellId":"b","previousEpoch":4,"assignmentEpoch":5,"targetCapacityReserved":false}`)); err == nil {
		t.Fatal("accepted targetCapacityReserved=false")
	}
}

func TestRegionCorrectionRequests(t *testing.T) {
	window, err := ParseRegionCorrectionRequest([]byte(`{"v":1,"action":"issue-window"}`))
	if err != nil || window.Action != RegionCorrectionActionIssueWindow {
		t.Fatalf("issue-window: %#v %v", window, err)
	}
	conclusive := `{"v":1,"action":"report","generation":2,"assignmentEpoch":3,"policyVersion":1,"outcome":"conclusive","measurements":{"us-central1":10.5,"asia-east2":20}}`
	report, err := ParseRegionCorrectionRequest([]byte(conclusive))
	if err != nil || report.Measurements == nil || report.Measurements.USCentral1 != 10.5 {
		t.Fatalf("conclusive report: %#v %v", report, err)
	}
	inconclusive := `{"v":1,"action":"report","generation":2,"assignmentEpoch":3,"policyVersion":1,"outcome":"inconclusive","reason":"wifi"}`
	if _, err := ParseRegionCorrectionRequest([]byte(inconclusive)); err != nil {
		t.Fatalf("inconclusive report: %v", err)
	}
	invalid := []string{
		strings.Replace(conclusive, `"outcome":"conclusive"`, `"outcome":"conclusive","reason":"x"`, 1),
		strings.Replace(inconclusive, `"outcome":"inconclusive"`, `"outcome":"inconclusive","measurements":{"us-central1":1,"asia-east2":2}`, 1),
		strings.Replace(conclusive, `"us-central1":10.5`, `"us-central1":-1`, 1),
		strings.Replace(conclusive, `"us-central1":10.5`, `"us-central1":120001`, 1),
		strings.Replace(conclusive, `"us-central1":10.5,`, ``, 1),
		strings.Replace(conclusive, `"policyVersion":1`, `"policyVersion":2`, 1),
		strings.Replace(conclusive, `"action":"report"`, `"action":"other"`, 1),
		strings.Replace(conclusive, `"generation":2`, `"generation":-1`, 1),
	}
	for _, raw := range invalid {
		if _, err := ParseRegionCorrectionRequest([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid request %s", raw)
		}
	}
	if _, err := ParseRegionCorrectionRequest([]byte(`{"v":1,"action":"issue-window","x":1}`)); err == nil {
		t.Fatal("accepted an unknown issue-window key")
	}
	response, err := ParseRegionCorrectionResponse([]byte(`{"v":1}`))
	if err != nil || response.Window != nil || response.ReportStatus != nil {
		t.Fatalf("empty response: %#v %v", response, err)
	}
	windowJSON := `{"generation":1,"expiresAt":10,"assignmentEpoch":2,"incumbentRegion":"asia-east2","policyVersion":1}`
	response, err = ParseRegionCorrectionResponse([]byte(`{"v":1,"window":` + windowJSON + `,"reportStatus":"basis-changed"}`))
	if err != nil || response.Window == nil || response.ReportStatus == nil || *response.ReportStatus != RegionReportStatusBasisChanged {
		t.Fatalf("window response: %#v %v", response, err)
	}
	if _, err := ParseRegionCorrectionResponse([]byte(`{"v":1,"reportStatus":"bogus"}`)); err == nil {
		t.Fatal("accepted an unknown report status")
	}
	if _, err := ParseRegionCorrectionResponse([]byte(`{"v":1,"x":1}`)); err == nil {
		t.Fatal("accepted an unknown response key")
	}
}

func TestRelayRegionCatalog(t *testing.T) {
	catalog, err := ParseRelayRegionCatalogResponse([]byte(`{"v":1,"regions":[{"region":"us-central1","probeOrigins":["https://us.relay.example","https://us2.relay.example"]}]}`))
	if err != nil || len(catalog.Regions) != 1 || len(catalog.Regions[0].ProbeOrigins) != 2 {
		t.Fatalf("catalog: %#v %v", catalog, err)
	}
	if _, err := ParseRelayRegionCatalogResponse([]byte(`{"v":1,"regions":[]}`)); err != nil {
		t.Fatalf("empty catalog: %v", err)
	}
	// z.string().url() trims whitespace and deletes ASCII tab/LF/CR before the
	// canonical-origin refinement sees the value.
	normalized, err := ParseRelayRegionCatalogResponse([]byte(`{"v":1,"regions":[{"region":"us-central1","probeOrigins":[" https://us.relay.example\n","https://eu.\trelay.example"]}]}`))
	if err != nil {
		t.Fatalf("normalized catalog: %v", err)
	}
	if normalized.Regions[0].ProbeOrigins[0] != "https://us.relay.example" || normalized.Regions[0].ProbeOrigins[1] != "https://eu.relay.example" {
		t.Fatalf("probe origins not normalized: %#v", normalized.Regions[0].ProbeOrigins)
	}
	invalid := []string{
		`{"v":1,"regions":[{"region":"us-central1","probeOrigins":["https://a.example"]},{"region":"us-central1","probeOrigins":["https://b.example"]}]}`,
		`{"v":1,"regions":[{"region":"us-central1","probeOrigins":["https://a.example"]},{"region":"asia-east2","probeOrigins":["https://a.example"]}]}`,
		`{"v":1,"regions":[{"region":"us-central1","probeOrigins":[]}]}`,
		`{"v":1,"regions":[{"region":"us-central1","probeOrigins":["http://a.example"]}]}`,
		`{"v":1,"regions":[{"region":"bogus","probeOrigins":["https://a.example"]}]}`,
		`{"v":1,"regions":[{"region":"us-central1","probeOrigins":["https://a.example"]},{"region":"asia-east2","probeOrigins":["https://b.example"]},{"region":"us-central1","probeOrigins":["https://c.example"]}]}`,
		`{"v":1,"regions":[{"region":"us-central1","probeOrigins":["https://a.example"],"x":1}]}`,
	}
	for _, raw := range invalid {
		if _, err := ParseRelayRegionCatalogResponse([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid catalog %s", raw)
		}
	}
	if RELAY_REGION_METRIC_SEGMENTS[RelayRegionUSCentral1] != "UsCentral1" || RELAY_DEFAULT_REGION != RelayRegionUSCentral1 {
		t.Fatal("region constants")
	}
}

func TestIdleRegionalRehome(t *testing.T) {
	requestJSON := `{"v":1,"attemptId":"123e4567-e89b-42d3-a456-426614174000","userId":"user",` +
		`"relayHostId":"abcdefghijklmnop","sourceCellId":"cell-a","sourceCellIncarnation":"123e4567-e89b-42d3-a456-426614174001",` +
		`"sourceAssignmentEpoch":2,"sourceGeneration":3,"targetCellId":"cell-b"}`
	request, err := ParseIdleRegionalRehomeRequest([]byte(requestJSON))
	if err != nil || request.SourceGeneration != 3 {
		t.Fatalf("rehome request: %#v %v", request, err)
	}
	for _, uuid := range []string{
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"123E4567-E89B-42D3-A456-426614174000",
	} {
		raw := strings.Replace(requestJSON, `"123e4567-e89b-42d3-a456-426614174000"`, `"`+uuid+`"`, 1)
		if _, err := ParseIdleRegionalRehomeRequest([]byte(raw)); err != nil {
			t.Fatalf("rejected uuid %s: %v", uuid, err)
		}
	}
	invalidRequests := []string{
		strings.Replace(requestJSON, `"123e4567-e89b-42d3-a456-426614174000"`, `"not-a-uuid"`, 1),
		strings.Replace(requestJSON, `"123e4567-e89b-42d3-a456-426614174000"`, `"123e4567-e89b-02d3-a456-426614174000"`, 1),
		strings.Replace(requestJSON, `"123e4567-e89b-42d3-a456-426614174000"`, `"123e4567-e89b-42d3-7456-426614174000"`, 1),
		strings.Replace(requestJSON, `"sourceAssignmentEpoch":2`, `"sourceAssignmentEpoch":0`, 1),
		strings.Replace(requestJSON, `"sourceGeneration":3`, `"sourceGeneration":-1`, 1),
		strings.Replace(requestJSON, `"userId":"user"`, `"userId":""`, 1),
		strings.Replace(requestJSON, `"targetCellId":"cell-b"`, `"targetCellId":"`+strings.Repeat("x", 129)+`"`, 1),
	}
	for _, raw := range invalidRequests {
		if _, err := ParseIdleRegionalRehomeRequest([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid rehome request %s", raw)
		}
	}
	response, err := ParseIdleRegionalRehomeResponse([]byte(`{"v":1,"outcome":"deferred","reason":"host-unsupported","extra":{"a":1}}`))
	if err != nil || response.Reason == nil || *response.Reason != IdleRegionalRehomeDeferHostUnsupported {
		t.Fatalf("response: %#v %v", response, err)
	}
	unknownReason, err := ParseIdleRegionalRehomeResponse([]byte(`{"v":1,"outcome":"deferred","reason":"future-reason"}`))
	if err != nil || unknownReason.Reason != nil {
		t.Fatalf("unknown reason should decode absent: %#v %v", unknownReason, err)
	}
	nonStringReason, err := ParseIdleRegionalRehomeResponse([]byte(`{"v":1,"outcome":"deferred","reason":7}`))
	if err != nil || nonStringReason.Reason != nil {
		t.Fatalf("non-string reason should decode absent: %#v %v", nonStringReason, err)
	}
	if _, err := ParseIdleRegionalRehomeResponse([]byte(`{"v":1,"outcome":"other"}`)); err == nil {
		t.Fatal("accepted an invalid outcome")
	}
	global := IdleRegionalRehomeDeferFleetSafety
	local := IdleRegionalRehomeDeferHostUnsupported
	if !IsGlobalIdleRegionalRehomeDeferral(&global) || IsGlobalIdleRegionalRehomeDeferral(&local) || IsGlobalIdleRegionalRehomeDeferral(nil) {
		t.Fatal("global deferral classification")
	}
}

func inviteRecordJSON() string {
	return `{"relayDeviceId":"device-1","tokenHash":"` + strings.Repeat("A", 43) + `","state":"available","attemptCount":0,"maxAttempts":2,"expiresAt":1000}`
}

func TestInviteRecordSchema(t *testing.T) {
	record, err := ParseInviteRecord([]byte(inviteRecordJSON()))
	if err != nil || record.State != InviteStateAvailable {
		t.Fatalf("invite record: %#v %v", record, err)
	}
	reserved := `{"relayDeviceId":"device-1","tokenHash":"` + strings.Repeat("A", 43) + `","state":"reserved","attemptCount":1,"maxAttempts":2,"expiresAt":1000,"reservationId":"r1","reservationExpiresAt":500}`
	if _, err := ParseInviteRecord([]byte(reserved)); err != nil {
		t.Fatalf("reserved invite: %v", err)
	}
	if _, err := ParseInviteRecord([]byte(`{"relayDeviceId":"device-1","tokenHash":"` + strings.Repeat("A", 43) + `","state":"reserved","attemptCount":1,"maxAttempts":2,"expiresAt":1000}`)); err == nil {
		t.Fatal("accepted a reserved invite without a lease")
	}
	if _, err := ParseInviteRecord([]byte(`{"relayDeviceId":"device-1","tokenHash":"` + strings.Repeat("A", 43) + `","state":"cooldown","attemptCount":1,"maxAttempts":2,"expiresAt":1000}`)); err == nil {
		t.Fatal("accepted a cooldown invite without cooldownUntil")
	}
	if _, err := ParseInviteRecord([]byte(strings.Replace(inviteRecordJSON(), `"expiresAt":1000`, `"expiresAt":1000,"x":1`, 1))); err == nil {
		t.Fatal("accepted an unknown invite key")
	}
}

func TestInviteTransitions(t *testing.T) {
	base := InviteRecord{RelayDeviceID: "device-1", TokenHash: strings.Repeat("A", 43), State: InviteStateAvailable, AttemptCount: 0, MaxAttempts: 2, ExpiresAt: 1000}
	reserved := TransitionInvite(base, InviteReserveEvent{ReservationID: "r1", ReservationExpiresAt: 500}, 10)
	if reserved.State != InviteStateReserved || reserved.AttemptCount != 1 || reserved.ReservationID == nil || *reserved.ReservationID != "r1" || reserved.ReservationExpiresAt == nil {
		t.Fatalf("reserve: %#v", reserved)
	}
	unavailable := TransitionInvite(reserved, InviteReserveEvent{ReservationID: "r2", ReservationExpiresAt: 900}, 20)
	if unavailable.ReservationID == nil || *unavailable.ReservationID != "r1" || unavailable.AttemptCount != 1 {
		t.Fatalf("reserve while reserved: %#v", unavailable)
	}
	expiredReservation := TransitionInvite(reserved, InviteCleanupEvent{}, 600)
	if expiredReservation.State != InviteStateCooldown || expiredReservation.CooldownUntil == nil || *expiredReservation.CooldownUntil != 600 || expiredReservation.ReservationID != nil {
		t.Fatalf("cleanup: %#v", expiredReservation)
	}
	exhausted := reserved
	exhausted.AttemptCount = 2
	exhaustedReservation := TransitionInvite(exhausted, InviteCleanupEvent{}, 600)
	if exhaustedReservation.State != InviteStateInvalidated {
		t.Fatalf("exhausted cleanup: %#v", exhaustedReservation)
	}
	expiredInvite := TransitionInvite(reserved, InviteCleanupEvent{}, 1000)
	if expiredInvite.State != InviteStateExpired || expiredInvite.ReservationID != nil {
		t.Fatalf("expired invite: %#v", expiredInvite)
	}
	if got := TransitionInvite(reserved, InviteProvisionCommittedEvent{}, 10); got.State != InviteStateConsumed || got.ReservationID != nil {
		t.Fatalf("provision committed: %#v", got)
	}
	if got := TransitionInvite(reserved, InviteDirectInstallCommittedEvent{}, 10); got.State != InviteStateInvalidated || got.ReservationID != nil {
		t.Fatalf("direct install committed: %#v", got)
	}
	if got := TransitionInvite(reserved, InviteTransactionRollbackEvent{}, 10); got != reserved {
		t.Fatalf("rollback changed the record: %#v", got)
	}
	failed := TransitionInvite(reserved, InviteAttachFailedEvent{CooldownUntil: 700}, 30)
	if failed.State != InviteStateCooldown || failed.CooldownUntil == nil || *failed.CooldownUntil != 700 || failed.ReservationID != nil {
		t.Fatalf("attach failed: %#v", failed)
	}
	if got := TransitionInvite(base, InviteAttachFailedEvent{CooldownUntil: 700}, 30); got != base {
		t.Fatalf("attach failed on non-reserved record changed it: %#v", got)
	}
	cooldown := InviteRecord{State: InviteStateCooldown, AttemptCount: 1, MaxAttempts: 2, ExpiresAt: 1000, CooldownUntil: new(int64(100))}
	if got := TransitionInvite(cooldown, InviteReserveEvent{ReservationID: "r9", ReservationExpiresAt: 200}, 100); got.State != InviteStateReserved {
		t.Fatalf("cooldown reserve: %#v", got)
	}
	if got := TransitionInvite(cooldown, InviteReserveEvent{ReservationID: "r9", ReservationExpiresAt: 200}, 99); got != cooldown {
		t.Fatalf("reserved during cooldown: %#v", got)
	}
}

func TestTokenFamilyAndResumeCommit(t *testing.T) {
	current := int64(3)
	grace := int64(2)
	family := TokenFamily{
		CurrentVersion: 3, CurrentHash: strings.Repeat("A", 43), CurrentExpiresAt: 100,
		GraceVersion: &grace, GraceHash: new(strings.Repeat("B", 43)), GraceExpiresAt: new(int64(50)),
	}
	if got := DecideResumeCommit(family, current, 10); got != ResumeCommitRenewCurrent {
		t.Fatalf("renew: %s", got)
	}
	if got := DecideResumeCommit(family, grace, 10); got != ResumeCommitReturnUnchangedGrace {
		t.Fatalf("grace: %s", got)
	}
	if got := DecideResumeCommit(family, 1, 10); got != ResumeCommitRejectRetired {
		t.Fatalf("retired: %s", got)
	}
	if got := DecideResumeCommit(family, grace, 60); got != ResumeCommitRejectExpired {
		t.Fatalf("expired grace: %s", got)
	}
	if got := DecideResumeCommit(family, current, 100); got != ResumeCommitRejectExpired {
		t.Fatalf("expired current: %s", got)
	}
	revoked := int64(5)
	family.RevokedAt = &revoked
	if got := DecideResumeCommit(family, current, 10); got != ResumeCommitRejectRevoked {
		t.Fatalf("revoked: %s", got)
	}
	if got := DecideResumeCommit(family, current, 4); got != ResumeCommitRenewCurrent {
		t.Fatalf("revocation in the future: %s", got)
	}
	noGrace := TokenFamily{CurrentVersion: 3, CurrentHash: strings.Repeat("A", 43), CurrentExpiresAt: 100}
	if got := DecideResumeCommit(noGrace, 2, 10); got != ResumeCommitRejectRetired {
		t.Fatalf("missing grace: %s", got)
	}

	valid := `{"currentVersion":3,"currentHash":"` + strings.Repeat("A", 43) + `","currentExpiresAt":100,"graceVersion":2,"graceHash":"` + strings.Repeat("B", 43) + `","graceExpiresAt":50}`
	if _, err := ParseTokenFamily([]byte(valid)); err != nil {
		t.Fatalf("token family: %v", err)
	}
	if _, err := ParseTokenFamily([]byte(strings.Replace(valid, `"graceExpiresAt":50`, `"graceExpiresAt":50,"revokedAt":5`, 1))); err != nil {
		t.Fatalf("token family with revocation: %v", err)
	}
	partial := `{"currentVersion":3,"currentHash":"` + strings.Repeat("A", 43) + `","currentExpiresAt":100,"graceVersion":2}`
	if _, err := ParseTokenFamily([]byte(partial)); err == nil {
		t.Fatal("accepted partial grace fields")
	}
	nonPreceding := strings.Replace(valid, `"graceVersion":2`, `"graceVersion":3`, 1)
	if _, err := ParseTokenFamily([]byte(nonPreceding)); err == nil {
		t.Fatal("accepted grace version that does not precede current")
	}
	if NextCredentialVersion(nil) != 1 || NextCredentialVersion(new(int64(7))) != 8 {
		t.Fatal("next credential version")
	}
}

func TestPersistenceConstants(t *testing.T) {
	if INVITE_STATE.AVAILABLE != "available" || INSTALL_STATUS.NOT_FOUND != "not-found" {
		t.Fatal("state constants")
	}
	if len(INSTALL_TRANSACTION_CONTRACT.IdempotencyKeyFields) != 4 || INSTALL_TRANSACTION_CONTRACT.MaxDeadlockRetries != 3 {
		t.Fatalf("install contract: %#v", INSTALL_TRANSACTION_CONTRACT)
	}
	if len(PAIRING_RECOVERY_MATRIX) != 4 {
		t.Fatalf("pairing matrix: %#v", PAIRING_RECOVERY_MATRIX)
	}
	identity, err := ParseCredentialInstallIdentity([]byte(`{"userId":"u","relayHostId":"abcdefghijklmnop","relayDeviceId":"d","reqId":"r"}`))
	if err != nil || identity.ReqID != "r" {
		t.Fatalf("identity: %#v %v", identity, err)
	}
	if _, err := ParseCredentialInstallIdentity([]byte(`{"userId":"u","relayHostId":"abcdefghijklmnop","relayDeviceId":"d","reqId":"r","x":1}`)); err == nil {
		t.Fatal("accepted an unknown identity key")
	}
}

func TestCredentialMessageUnions(t *testing.T) {
	invite := `{"ok":true,"credentialKind":"invite","leaseExpiresAt":10}`
	hello, err := ParseRelayHello([]byte(invite))
	if err != nil || hello.CredentialKind != "invite" || hello.LeaseExpiresAt != 10 || hello.GraceExpiresAt != nil {
		t.Fatalf("invite hello: %#v %v", hello, err)
	}
	resume := `{"ok":true,"credentialKind":"resume","leaseExpiresAt":10,"acceptedCredentialVersion":2,"acceptedAs":"grace","resumeExpiresAt":20,"graceExpiresAt":30}`
	hello, err = ParseRelayHello([]byte(resume))
	if err != nil || hello.AcceptedAs != "grace" || hello.GraceExpiresAt == nil || *hello.GraceExpiresAt != 30 {
		t.Fatalf("resume hello: %#v %v", hello, err)
	}
	rejected, err := ParseRelayHello([]byte(`{"ok":false,"code":4429}`))
	if err != nil || rejected.Ok || rejected.Code != RelayErrorCodeLimitExceeded {
		t.Fatalf("error hello: %#v %v", rejected, err)
	}
	invalid := []string{
		`{"ok":false,"code":4402}`,
		`{"ok":false}`,
		`{"ok":true,"credentialKind":"invite","leaseExpiresAt":10,"graceExpiresAt":1}`,
		`{"ok":true,"credentialKind":"resume","leaseExpiresAt":10,"acceptedCredentialVersion":0,"acceptedAs":"grace","resumeExpiresAt":20}`,
		`{"ok":true,"credentialKind":"resume","leaseExpiresAt":10,"acceptedCredentialVersion":1,"acceptedAs":"other","resumeExpiresAt":20}`,
		`{"ok":"yes"}`,
	}
	for _, raw := range invalid {
		if _, err := ParseRelayHello([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid hello %s", raw)
		}
	}
	if !IsRelayErrorCode(4401) || IsRelayErrorCode(4400) {
		t.Fatal("relay error code validation")
	}
	auth, err := ParseRelayAuth([]byte(`{"v":1,"mode":"connect","credential":"` + strings.Repeat("A", 43) + `"}`))
	if err != nil || auth.Mode != "connect" {
		t.Fatalf("relay auth: %#v %v", auth, err)
	}
	if _, err := ParseRelayAuth([]byte(`{"v":1,"mode":"other","credential":"` + strings.Repeat("A", 43) + `"}`)); err == nil {
		t.Fatal("accepted an unknown relay auth mode")
	}
}

func TestDeviceCredentialMessages(t *testing.T) {
	hash := strings.Repeat("A", 43)
	install := `{"v":1,"reqId":"r","relayDeviceId":"d","newResumeTokenHash":"` + hash + `","authorization":{"mode":"relay-basis","basisConnId":"c"}}`
	parsed, err := ParseDeviceCredentialInstall([]byte(install))
	if err != nil || parsed.Authorization.Mode != "relay-basis" || parsed.Authorization.BasisConnID != "c" || parsed.ExpectedCurrentHash != nil {
		t.Fatalf("install: %#v %v", parsed, err)
	}
	direct := strings.Replace(install, `{"mode":"relay-basis","basisConnId":"c"}`, `{"mode":"authenticated-direct","directAuthId":"a"}`, 1)
	if parsed, err := ParseDeviceCredentialInstall([]byte(direct)); err != nil || parsed.Authorization.DirectAuthID != "a" {
		t.Fatalf("direct install: %#v %v", parsed, err)
	}
	both := strings.Replace(install, `"basisConnId":"c"}`, `"basisConnId":"c","directAuthId":"a"}`, 1)
	if _, err := ParseDeviceCredentialInstall([]byte(both)); err == nil {
		t.Fatal("accepted both authorization identifiers")
	}
	withExpected := strings.Replace(install, `"authorization"`, `"expectedCurrentHash":"`+hash+`","authorization"`, 1)
	if parsed, err := ParseDeviceCredentialInstall([]byte(withExpected)); err != nil || parsed.ExpectedCurrentHash == nil {
		t.Fatalf("expected hash install: %#v %v", parsed, err)
	}
	installed := `{"v":1,"reqId":"r","authorizationMode":"relay-basis","currentVersion":2,"resumeExpiresAt":10}`
	if parsed, err := ParseDeviceCredentialInstalled([]byte(installed)); err != nil || parsed.CurrentVersion != 2 || parsed.GraceExpiresAt != nil {
		t.Fatalf("installed: %#v %v", parsed, err)
	}
	notFound := `{"v":1,"reqId":"r","state":"not-found"}`
	if parsed, err := ParseDeviceCredentialInstallStatusResult([]byte(notFound)); err != nil || parsed.State != "not-found" || parsed.Result != nil {
		t.Fatalf("not-found: %#v %v", parsed, err)
	}
	committed := `{"v":1,"reqId":"r","state":"committed","result":` + installed + `}`
	if parsed, err := ParseDeviceCredentialInstallStatusResult([]byte(committed)); err != nil || parsed.Result == nil || parsed.Result.CurrentVersion != 2 {
		t.Fatalf("committed: %#v %v", parsed, err)
	}
	if _, err := ParseDeviceCredentialInstallStatusResult([]byte(`{"v":1,"reqId":"r","state":"committed"}`)); err == nil {
		t.Fatal("accepted committed without a result")
	}
	confirmed := `{"v":1,"reqId":"r","currentVersion":2,"acceptedAs":"grace","renewed":true,"resumeExpiresAt":10}`
	if parsed, err := ParseDeviceResumeConfirmed([]byte(confirmed)); err != nil || !parsed.Renewed || parsed.AcceptedAs != "grace" {
		t.Fatalf("resume confirmed: %#v %v", parsed, err)
	}
	if _, err := ParseDeviceResumeConfirmed([]byte(strings.Replace(confirmed, `"renewed":true`, `"renewed":"true"`, 1))); err == nil {
		t.Fatal("accepted a string renewed flag")
	}
}

func TestDirectorMessages(t *testing.T) {
	request := `{"v":1,"relayHostId":"abcdefghijklmnop","reconnect":true,"preferredRegion":"asia-east2"}`
	parsed, err := ParseAssignmentRequest([]byte(request))
	if err != nil || parsed.Reconnect == nil || !*parsed.Reconnect || parsed.PreferredRegion == nil || *parsed.PreferredRegion != RelayRegionAsiaEast2 {
		t.Fatalf("assignment request: %#v %v", parsed, err)
	}
	if _, err := ParseAssignmentRequest([]byte(`{"v":1,"relayHostId":"abcdefghijklmnop","preferredRegion":"mars"}`)); err == nil {
		t.Fatal("accepted an unknown region")
	}
	response := `{"v":1,"cellUrl":"https://cell.example","assignmentEpoch":2,"lease":"signed"}`
	parsedResponse, err := ParseAssignmentResponse([]byte(response))
	if err != nil || parsedResponse.CellURL != "https://cell.example" {
		t.Fatalf("assignment response: %#v %v", parsedResponse, err)
	}
	if _, err := ParseAssignmentResponse([]byte(`{"v":1,"cellUrl":"https://cell.example/","assignmentEpoch":2,"lease":"signed"}`)); err == nil {
		t.Fatal("accepted a non-canonical cell URL")
	}
	resolved, err := ParseResolveRequest([]byte(`{"v":1,"relayHostId":"abcdefghijklmnop","resumeToken":"` + strings.Repeat("A", 43) + `"}`))
	if err != nil || resolved.RelayHostID != "abcdefghijklmnop" {
		t.Fatalf("resolve request: %#v %v", resolved, err)
	}
	moved, err := ParseRelayMoved([]byte(`{"v":1,"cellUrl":"https://cell.example","assignmentEpoch":3}`))
	if err != nil || moved.AssignmentEpoch != 3 {
		t.Fatalf("relay moved: %#v %v", moved, err)
	}
	if !IsTrustedNewerMove(IsTrustedNewerMoveInput{SourceOrigin: "https://director.example", ConfiguredDirectorOrigin: "https://director.example", CurrentAssignmentEpoch: 2, Move: RelayMoved{AssignmentEpoch: 3}}) {
		t.Fatal("rejected a trusted newer move")
	}
	if IsTrustedNewerMove(IsTrustedNewerMoveInput{SourceOrigin: "https://cell.example", ConfiguredDirectorOrigin: "https://director.example", CurrentAssignmentEpoch: 2, Move: RelayMoved{AssignmentEpoch: 3}}) {
		t.Fatal("trusted a move from a cell")
	}
	if IsTrustedNewerMove(IsTrustedNewerMoveInput{SourceOrigin: "https://director.example", ConfiguredDirectorOrigin: "https://director.example", CurrentAssignmentEpoch: 3, Move: RelayMoved{AssignmentEpoch: 3}}) {
		t.Fatal("trusted a stale move")
	}
}

func TestResumeConfirmationTuple(t *testing.T) {
	tuple, err := ParseConfirmableResumeTuple([]byte(`{"basisConnId":"c","owningControlGeneration":1,"relayDeviceId":"d","acceptedCredentialVersion":2,"acceptedAs":"current","confirmDeadline":10}`))
	if err != nil || tuple.AcceptedAs != "current" || tuple.AcceptedCredentialVersion != 2 {
		t.Fatalf("tuple: %#v %v", tuple, err)
	}
	if _, err := ParseConfirmableResumeTuple([]byte(`{"basisConnId":"c","owningControlGeneration":1,"relayDeviceId":"d","acceptedCredentialVersion":0,"acceptedAs":"current","confirmDeadline":10}`)); err == nil {
		t.Fatal("accepted credential version 0")
	}
	if _, err := ParseConfirmableResumeTuple([]byte(`{"basisConnId":"c","owningControlGeneration":1,"relayDeviceId":"d","acceptedCredentialVersion":2,"acceptedAs":"other","confirmDeadline":10}`)); err == nil {
		t.Fatal("accepted an invalid acceptedAs")
	}
	if RESUME_CONFIRMATION_COMMIT_OUTCOME.REJECT_REVOKED != ResumeConfirmationRejectRevoked {
		t.Fatal("commit outcome constants")
	}
}

func TestControlContinuity(t *testing.T) {
	if got := ControlLossDisposition(ControlLossDispositionInput{MatchingResumeSecret: true, CompetingGeneration: true}); got != ControlLossDispositionRebind {
		t.Fatalf("matching secret: %s", got)
	}
	if got := ControlLossDisposition(ControlLossDispositionInput{CompetingGeneration: true}); got != ControlLossDispositionFenceOld {
		t.Fatalf("competing generation: %s", got)
	}
	if got := ControlLossDisposition(ControlLossDispositionInput{}); got != ControlLossDispositionOrphanGrace {
		t.Fatalf("default: %s", got)
	}
	if !MayStartNewRelayWork("active", false) || MayStartNewRelayWork("active", true) || MayStartNewRelayWork("orphaned", false) {
		t.Fatal("may start new relay work")
	}
	org := "org"
	base := RelayAuthIdentity{Sub: "s", Prof: "p", Org: &org, RelayHostID: "h"}
	same := RelayAuthIdentity{Sub: "s", Prof: "p", Org: new("org"), RelayHostID: "h"}
	if !PreservesRelayAuthIdentity(base, same) {
		t.Fatal("identical identity not preserved")
	}
	if PreservesRelayAuthIdentity(base, RelayAuthIdentity{Sub: "s", Prof: "p", RelayHostID: "h"}) {
		t.Fatal("preserved identity after org was dropped")
	}
	if PreservesRelayAuthIdentity(base, RelayAuthIdentity{Sub: "other", Prof: "p", Org: &org, RelayHostID: "h"}) {
		t.Fatal("preserved identity after sub changed")
	}
}

func TestProtocolLimits(t *testing.T) {
	if RELAY_PROTOCOL_LIMITS.MaxFrameBytes != 8*1024*1024 ||
		RELAY_PROTOCOL_LIMITS.ResumeTTLMs != 30*24*60*60*1000 ||
		RELAY_PROTOCOL_LIMITS.MaxConnectionsPerHost != 8 {
		t.Fatalf("protocol limits: %#v", RELAY_PROTOCOL_LIMITS)
	}
	if RELAY_PROTOCOL_LIMITS.FirstFrameDeadlineMs != 2_000 || RELAY_PROTOCOL_LIMITS.ControlSilenceTimeoutMs != 75_000 {
		t.Fatalf("protocol limits: %#v", RELAY_PROTOCOL_LIMITS)
	}
}

func TestCloseCodes(t *testing.T) {
	if RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL != 4401 || RELAY_CLOSE_CODE.DRAINING != 4503 {
		t.Fatalf("close codes: %#v", RELAY_CLOSE_CODE)
	}
	if RELAY_PHONE_CLOSE_REASON.HOST_ATTACH_TIMEOUT != "attach-timeout" {
		t.Fatal("phone close reason")
	}
	if RELAY_HOST_CLOSE_REASON.SIGNED_OUT != "signed-out" {
		t.Fatal("host close reason")
	}
}
