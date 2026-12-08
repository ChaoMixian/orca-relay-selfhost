package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// This vector was produced by a standalone Node implementation copied from
// cloud/packages/relay-contract/src/host-proof-transcript.ts, so it pins the
// byte layout independently of the Go helper.
func TestHostProofTranscriptMatchesContract(t *testing.T) {
	eph := make([]byte, 32)
	for i := range eph {
		eph[i] = byte(i)
	}
	nonce := make([]byte, 24)
	for i := range nonce {
		nonce[i] = byte(32 + i)
	}
	hostPub := make([]byte, 32)
	for i := range hostPub {
		hostPub[i] = byte(100 + i)
	}
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(200 + i)
	}
	transcript := buildHostProofTranscript(proofTranscriptInput{
		RelayOrigin:             "https://relay.test",
		RelayEphemeralPublicKey: eph,
		ChallengeNonce:          nonce,
		ChallengeID:             "cid-1",
		IssuedAt:                1700000000000,
		ExpiresAt:               1700000010000,
		UserID:                  "user-1",
		ProfileID:               "prof-1",
		OrganizationID:          "org-1",
		RelayHostID:             "abcdefghijklmnop",
		HostPublicKey:           hostPub,
		AssignmentEpoch:         42,
		ResumeRequested:         false,
	})
	sum := sha256.Sum256(transcript)
	if got := hex.EncodeToString(sum[:]); got != "7837b2314595e1f4f65ad599318dcce39ead9761db8b1e4ac9b3ad8e621e9b4c" {
		t.Fatalf("transcript hash mismatch: %s", got)
	}
	plain := buildHostChallengePlaintext(transcript, secret)
	sum = sha256.Sum256(plain)
	if got := hex.EncodeToString(sum[:]); got != "4a21b5e7c72901ea195c8af2a87e1a94d920393bad7fc864d09eb00443f3dcd6" {
		t.Fatalf("plaintext hash mismatch: %s", got)
	}
	if got := hex.EncodeToString(hostProof(secret, transcript)); got != "563209bdb7d9c204e8298b08040884c0d8b30fc759915fa9df8f9459085044a7" {
		t.Fatalf("proof mismatch: %s", got)
	}
}
