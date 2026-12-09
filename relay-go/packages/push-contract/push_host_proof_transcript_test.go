package pushcontract

// Port of cloud/packages/push-contract/src/push-host-proof-transcript.test.ts.

import (
	"bytes"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

//go:embed push_host_proof_vector.json
var proofVectorFS embed.FS

func TestPushHostProofTranscriptEncodesExactlyTenFields(t *testing.T) {
	gatewayKey := bytes.Repeat([]byte{7}, 32)
	nonce := bytes.Repeat([]byte{9}, 24)
	hostKey := bytes.Repeat([]byte{4}, 32)
	transcript, err := BuildPushHostProofTranscript(PushHostProofTranscriptInput{
		GatewayOrigin:             "https://push.onorca.dev",
		GatewayEphemeralPublicKey: gatewayKey,
		ChallengeNonce:            nonce,
		ChallengeID:               "challenge-1",
		IssuedAt:                  1_700_000_000_000,
		ExpiresAt:                 1_700_000_010_000,
		HostFingerprint:           "abcdefghijklmnop",
		HostPublicKey:             hostKey,
	})
	if err != nil {
		t.Fatalf("build transcript: %v", err)
	}

	type field struct {
		name  string
		value []byte
	}
	fields := make([]field, 0, PUSH_HOST_PROOF_TRANSCRIPT_FIELD_COUNT)
	offset := 0
	for offset < len(transcript) {
		nameLength := int(binary.BigEndian.Uint32(transcript[offset:]))
		offset += 4
		name := transcript[offset : offset+nameLength]
		offset += nameLength
		valueLength := int(binary.BigEndian.Uint32(transcript[offset:]))
		offset += 4
		value := transcript[offset : offset+valueLength]
		offset += valueLength
		fields = append(fields, field{string(name), value})
	}

	expected := []field{
		{"protocol", []byte("orca-push-host-proof/v1")},
		{"version", []byte{1}},
		{"gatewayOrigin", []byte("https://push.onorca.dev")},
		{"gatewayEphemeralPublicKey", bytes.Repeat([]byte{7}, 32)},
		{"challengeNonce", bytes.Repeat([]byte{9}, 24)},
		{"challengeId", []byte("challenge-1")},
		{"issuedAt", []byte{0x00, 0x00, 0x01, 0x8b, 0xcf, 0xe5, 0x68, 0x00}},
		{"expiresAt", []byte{0x00, 0x00, 0x01, 0x8b, 0xcf, 0xe5, 0x8f, 0x10}},
		{"hostFingerprint", []byte("abcdefghijklmnop")},
		{"hostPublicKey", bytes.Repeat([]byte{4}, 32)},
	}
	if len(fields) != len(expected) {
		t.Fatalf("field count = %d, want %d", len(fields), len(expected))
	}
	for index := range expected {
		if fields[index].name != expected[index].name ||
			!bytes.Equal(fields[index].value, expected[index].value) {
			t.Fatalf("field %d = %q=%x, want %q=%x", index,
				fields[index].name, fields[index].value,
				expected[index].name, expected[index].value)
		}
	}
	if offset != len(transcript) {
		t.Fatalf("offset = %d, transcript length = %d", offset, len(transcript))
	}
}

func TestPushHostProofTranscriptMatchesGoldenVector(t *testing.T) {
	raw, err := proofVectorFS.ReadFile("push_host_proof_vector.json")
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var vector struct {
		HostPublicKeyB64 string `json:"hostPublicKeyB64"`
		HostFingerprint  string `json:"hostFingerprint"`
		GatewayOrigin    string `json:"gatewayOrigin"`
		Challenge        struct {
			ChallengeID                  string `json:"challengeId"`
			GatewayEphemeralPublicKeyB64 string `json:"gatewayEphemeralPublicKeyB64"`
			NonceB64                     string `json:"nonceB64"`
			ExpiresAt                    uint64 `json:"expiresAt"`
		} `json:"challenge"`
		IssuedAt      uint64 `json:"issuedAt"`
		TranscriptB64 string `json:"transcriptB64"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	decode := func(value string) []byte {
		decoded, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatalf("decode base64: %v", err)
		}
		return decoded
	}
	transcript, err := BuildPushHostProofTranscript(PushHostProofTranscriptInput{
		GatewayOrigin:             vector.GatewayOrigin,
		GatewayEphemeralPublicKey: decode(vector.Challenge.GatewayEphemeralPublicKeyB64),
		ChallengeNonce:            decode(vector.Challenge.NonceB64),
		ChallengeID:               vector.Challenge.ChallengeID,
		IssuedAt:                  vector.IssuedAt,
		ExpiresAt:                 vector.Challenge.ExpiresAt,
		HostFingerprint:           vector.HostFingerprint,
		HostPublicKey:             decode(vector.HostPublicKeyB64),
	})
	if err != nil {
		t.Fatalf("build transcript: %v", err)
	}
	if !bytes.Equal(transcript, decode(vector.TranscriptB64)) {
		t.Fatalf("transcript does not match golden vector")
	}
}
