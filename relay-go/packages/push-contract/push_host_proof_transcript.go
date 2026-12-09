package pushcontract

// Port of cloud/packages/push-contract/src/push-host-proof-transcript.ts.

import (
	"encoding/binary"
	"errors"
	"strconv"
)

const (
	// PUSH_HOST_PROOF_TRANSCRIPT_DOMAIN is the proof transcript domain separator.
	PUSH_HOST_PROOF_TRANSCRIPT_DOMAIN = "orca-push-host-proof/v1"
	// PUSH_HOST_CHALLENGE_PLAINTEXT_DOMAIN is the challenge plaintext domain separator.
	PUSH_HOST_CHALLENGE_PLAINTEXT_DOMAIN = "orca-push-host-challenge/v1"
	// PUSH_HOST_CHALLENGE_BOX_ALGORITHM names the challenge box algorithm.
	PUSH_HOST_CHALLENGE_BOX_ALGORITHM = "Curve25519-XSalsa20-Poly1305"
	// PUSH_HOST_PROOF_ALGORITHM names the proof MAC algorithm.
	PUSH_HOST_PROOF_ALGORITHM = "HMAC-SHA-256"
	// PUSH_HOST_PROOF_TRANSCRIPT_FIELD_COUNT is the expected field count.
	PUSH_HOST_PROOF_TRANSCRIPT_FIELD_COUNT = 10
)

// PushHostProofTranscriptInput is the buildPushHostProofTranscript input.
type PushHostProofTranscriptInput struct {
	GatewayOrigin             string
	GatewayEphemeralPublicKey []byte
	ChallengeNonce            []byte
	ChallengeID               string
	IssuedAt                  uint64
	ExpiresAt                 uint64
	HostFingerprint           string
	HostPublicKey             []byte
}

func uint32Bytes(value uint32) []byte {
	bytes := make([]byte, 4)
	binary.BigEndian.PutUint32(bytes, value)
	return bytes
}

func uint64Bytes(value uint64) []byte {
	bytes := make([]byte, 8)
	binary.BigEndian.PutUint64(bytes, value)
	return bytes
}

func concatParts(parts ...[]byte) []byte {
	total := 0
	for _, part := range parts {
		total += len(part)
	}
	output := make([]byte, 0, total)
	for _, part := range parts {
		output = append(output, part...)
	}
	return output
}

func transcriptField(name string, value []byte) []byte {
	encodedName := []byte(name)
	return concatParts(
		uint32Bytes(uint32(len(encodedName))),
		encodedName,
		uint32Bytes(uint32(len(value))),
		value,
	)
}

func requireByteLength(value []byte, expected int, name string) error {
	if len(value) != expected {
		return errors.New(name + " must be " + strconv.Itoa(expected) + " bytes")
	}
	return nil
}

// BuildPushHostProofTranscript encodes exactly the ten specified fields in order.
func BuildPushHostProofTranscript(input PushHostProofTranscriptInput) ([]byte, error) {
	if err := requireByteLength(input.GatewayEphemeralPublicKey, 32, "gatewayEphemeralPublicKey"); err != nil {
		return nil, err
	}
	if err := requireByteLength(input.ChallengeNonce, 24, "challengeNonce"); err != nil {
		return nil, err
	}
	if err := requireByteLength(input.HostPublicKey, 32, "hostPublicKey"); err != nil {
		return nil, err
	}
	return concatParts(
		transcriptField("protocol", []byte(PUSH_HOST_PROOF_TRANSCRIPT_DOMAIN)),
		transcriptField("version", []byte{1}),
		transcriptField("gatewayOrigin", []byte(input.GatewayOrigin)),
		transcriptField("gatewayEphemeralPublicKey", input.GatewayEphemeralPublicKey),
		transcriptField("challengeNonce", input.ChallengeNonce),
		transcriptField("challengeId", []byte(input.ChallengeID)),
		transcriptField("issuedAt", uint64Bytes(input.IssuedAt)),
		transcriptField("expiresAt", uint64Bytes(input.ExpiresAt)),
		transcriptField("hostFingerprint", []byte(input.HostFingerprint)),
		transcriptField("hostPublicKey", input.HostPublicKey),
	), nil
}

// BuildPushHostChallengePlaintext wraps the transcript and secret for the box.
func BuildPushHostChallengePlaintext(transcript, challengeSecret []byte) ([]byte, error) {
	if len(challengeSecret) != 32 {
		return nil, errors.New("challengeSecret must be 32 bytes")
	}
	// Why: the encrypted random secret makes the public transcript insufficient
	// to forge the ack.
	return concatParts(
		[]byte(PUSH_HOST_CHALLENGE_PLAINTEXT_DOMAIN+"\x00"),
		uint32Bytes(uint32(len(transcript))),
		transcript,
		challengeSecret,
	), nil
}

// BuildPushHostProofMacInput is the HMAC input for the challenge ack.
func BuildPushHostProofMacInput(transcript []byte) []byte {
	return concatParts([]byte(PUSH_HOST_PROOF_TRANSCRIPT_DOMAIN+"\x00ack\x00"), transcript)
}
