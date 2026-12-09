package relaycontract

// Port of cloud/packages/relay-contract/src/host-proof-transcript.ts.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// HOST_PROOF_TRANSCRIPT_DOMAIN is the proof transcript domain separator.
	HOST_PROOF_TRANSCRIPT_DOMAIN = "orca-relay-host-proof/v1"
	// HOST_CHALLENGE_PLAINTEXT_DOMAIN is the challenge plaintext domain separator.
	HOST_CHALLENGE_PLAINTEXT_DOMAIN = "orca-relay-host-challenge/v1"
	// HOST_CHALLENGE_BOX_ALGORITHM names the challenge box algorithm.
	HOST_CHALLENGE_BOX_ALGORITHM = "Curve25519-XSalsa20-Poly1305"
	// HOST_PROOF_ALGORITHM names the proof MAC algorithm.
	HOST_PROOF_ALGORITHM = "HMAC-SHA-256"
)

// HostProofTranscriptInput is the buildHostProofTranscript input object.
type HostProofTranscriptInput struct {
	RelayOrigin             string
	RelayEphemeralPublicKey []byte
	ChallengeNonce          []byte
	ChallengeID             string
	IssuedAt                uint64
	ExpiresAt               uint64
	UserID                  string
	ProfileID               string
	OrganizationID          string
	RelayHostID             string
	HostPublicKey           []byte
	AssignmentEpoch         uint64
	PreviousGeneration      *uint64
	ResumeRequested         bool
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

func concatBytes(parts ...[]byte) []byte {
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
	return concatBytes(
		uint32Bytes(uint32(len(encodedName))),
		encodedName,
		uint32Bytes(uint32(len(value))),
		value,
	)
}

func requireByteLength(value []byte, expected int, name string) error {
	if len(value) != expected {
		return fmt.Errorf("%s must be %d bytes", name, expected)
	}
	return nil
}

// BuildHostProofTranscript locks the complete host key-possession transcript.
func BuildHostProofTranscript(input HostProofTranscriptInput) ([]byte, error) {
	if err := requireByteLength(input.RelayEphemeralPublicKey, 32, "relayEphemeralPublicKey"); err != nil {
		return nil, err
	}
	if err := requireByteLength(input.ChallengeNonce, 24, "challengeNonce"); err != nil {
		return nil, err
	}
	if err := requireByteLength(input.HostPublicKey, 32, "hostPublicKey"); err != nil {
		return nil, err
	}
	previousGeneration := []byte{}
	if input.PreviousGeneration != nil {
		previousGeneration = uint64Bytes(*input.PreviousGeneration)
	}
	resumeRequested := byte(0)
	if input.ResumeRequested {
		resumeRequested = 1
	}
	return concatBytes(
		transcriptField("protocol", []byte(HOST_PROOF_TRANSCRIPT_DOMAIN)),
		transcriptField("version", []byte{1}),
		transcriptField("relayOrigin", []byte(input.RelayOrigin)),
		transcriptField("relayEphemeralPublicKey", input.RelayEphemeralPublicKey),
		transcriptField("challengeNonce", input.ChallengeNonce),
		transcriptField("challengeId", []byte(input.ChallengeID)),
		transcriptField("issuedAt", uint64Bytes(input.IssuedAt)),
		transcriptField("expiresAt", uint64Bytes(input.ExpiresAt)),
		transcriptField("userId", []byte(input.UserID)),
		transcriptField("profileId", []byte(input.ProfileID)),
		transcriptField("organizationId", []byte(input.OrganizationID)),
		transcriptField("relayHostId", []byte(input.RelayHostID)),
		transcriptField("hostPublicKey", input.HostPublicKey),
		transcriptField("assignmentEpoch", uint64Bytes(input.AssignmentEpoch)),
		transcriptField("previousGeneration", previousGeneration),
		transcriptField("resumeRequested", []byte{resumeRequested}),
	), nil
}

// BuildHostChallengePlaintext builds the encrypted challenge plaintext.
// The encrypted random secret makes the public transcript insufficient to
// forge the ack.
func BuildHostChallengePlaintext(transcript []byte, challengeSecret []byte) ([]byte, error) {
	if len(challengeSecret) != 32 {
		return nil, errors.New("challengeSecret must be 32 bytes")
	}
	return concatBytes(
		[]byte(HOST_CHALLENGE_PLAINTEXT_DOMAIN+"\x00"),
		uint32Bytes(uint32(len(transcript))),
		transcript,
		challengeSecret,
	), nil
}

// BuildHostProofMacInput builds the HMAC input for the host proof.
func BuildHostProofMacInput(transcript []byte) []byte {
	return concatBytes([]byte(HOST_PROOF_TRANSCRIPT_DOMAIN+"\x00ack\x00"), transcript)
}
