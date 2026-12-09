package main

// Port of cloud/apps/push/src/host-auth/host-challenge-store.ts.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"time"

	"golang.org/x/crypto/nacl/box"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// IssuedPushChallenge is an issued challenge and its bound fingerprint.
type IssuedPushChallenge struct {
	ChallengeID                  string
	GatewayEphemeralPublicKeyB64 string
	NonceB64                     string
	CiphertextB64                string
	ExpiresAt                    int64
	HostFingerprint              string
}

// PushProofVerification mirrors the TS union.
type PushProofVerification struct {
	OK              bool
	HostFingerprint string
	Reason          string // unknown_challenge | already_consumed | expired | proof_mismatch
}

func sha256Base64URL(value []byte) string {
	sum := sha256.Sum256(value)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func equalDigest(left, right string) bool {
	leftBytes := []byte(left)
	rightBytes := []byte(right)
	return len(leftBytes) == len(rightBytes) &&
		subtle.ConstantTimeCompare(leftBytes, rightBytes) == 1
}

// PushHostChallengeStore issues and verifies host challenges.
type PushHostChallengeStore struct {
	database   clouddatabase.CloudDatabase
	gatewayURL string
	now        func() int64
}

// NewPushHostChallengeStore builds a challenge store.
func NewPushHostChallengeStore(database clouddatabase.CloudDatabase, gatewayOrigin string, now func() int64) *PushHostChallengeStore {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &PushHostChallengeStore{database: database, gatewayURL: gatewayOrigin, now: now}
}

// Issue mints and stores a challenge, or returns nil for a non-canonical key.
func (s *PushHostChallengeStore) Issue(ctx context.Context, hostPublicKeyB64 string) (*IssuedPushChallenge, error) {
	hostPublicKey, ok := DecodeCanonicalBase64(hostPublicKeyB64, 32)
	if !ok {
		return nil, nil
	}
	var hostKey [32]byte
	copy(hostKey[:], hostPublicKey)
	hostFingerprint := DeriveHostFingerprint(hostPublicKey)
	ephemeralPublic, ephemeralSecret, err := box.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	nonceBytes, nonceB64 := randomBase64(24)
	var nonce [24]byte
	copy(nonce[:], nonceBytes)
	challengeSecret, _ := randomBase64(32)
	challengeID := randomUUID()
	issuedAt := s.now()
	expiresAt := issuedAt + contract.PUSH_LIMITS.ChallengeTTLMs
	transcript, err := contract.BuildPushHostProofTranscript(contract.PushHostProofTranscriptInput{
		GatewayOrigin:             s.gatewayURL,
		GatewayEphemeralPublicKey: ephemeralPublic[:],
		ChallengeNonce:            nonce[:],
		ChallengeID:               challengeID,
		IssuedAt:                  uint64(issuedAt),
		ExpiresAt:                 uint64(expiresAt),
		HostFingerprint:           hostFingerprint,
		HostPublicKey:             hostPublicKey,
	})
	if err != nil {
		return nil, err
	}
	plaintext, err := contract.BuildPushHostChallengePlaintext(transcript, challengeSecret)
	if err != nil {
		return nil, err
	}
	ciphertext := box.Seal(nil, plaintext, &nonce, &hostKey, ephemeralSecret)
	mac := hmac.New(sha256.New, challengeSecret)
	mac.Write(contract.BuildPushHostProofMacInput(transcript))
	expectedProof := mac.Sum(nil)
	if _, err := s.database.Query(ctx,
		`INSERT INTO push_challenges
		 (challenge_id, host_fingerprint, secret_hash, expires_at,
		  consumed_at)
		 VALUES (?, ?, ?, ?, NULL)`,
		challengeID,
		hostFingerprint,
		// The stored digest is of the ack the secret produces, never of the
		// secret itself: a database reader must not be able to forge a proof.
		sha256Base64URL(expectedProof),
		expiresAt,
	); err != nil {
		return nil, err
	}
	return &IssuedPushChallenge{
		ChallengeID:                  challengeID,
		GatewayEphemeralPublicKeyB64: base64.StdEncoding.EncodeToString(ephemeralPublic[:]),
		NonceB64:                     nonceB64,
		CiphertextB64:                base64.StdEncoding.EncodeToString(ciphertext),
		ExpiresAt:                    expiresAt,
		HostFingerprint:              hostFingerprint,
	}, nil
}

// Verify checks a proof and consumes the challenge exactly once.
func (s *PushHostChallengeStore) Verify(ctx context.Context, challengeID string, proofB64 string) (PushProofVerification, error) {
	proof, proofOK := DecodeCanonicalBase64(proofB64, 32)
	var verification PushProofVerification
	err := s.database.Transaction(ctx, func(transaction clouddatabase.CloudDatabase) error {
		rows, err := transaction.Query(ctx,
			`SELECT host_fingerprint, secret_hash, expires_at, consumed_at
			 FROM push_challenges WHERE challenge_id = ?`,
			challengeID)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			verification = PushProofVerification{Reason: "unknown_challenge"}
			return nil
		}
		row := rows[0]
		if row["consumed_at"] != nil {
			verification = PushProofVerification{Reason: "already_consumed"}
			return nil
		}
		now := s.now()
		// No skew allowance here: the gateway set expires_at from this same
		// clock. The tolerance belongs to the host, which validates a foreign
		// timestamp.
		if now > intValue(row["expires_at"]) {
			verification = PushProofVerification{Reason: "expired"}
			return nil
		}
		if !proofOK || !equalDigest(sha256Base64URL(proof), stringValue(row["secret_hash"])) {
			verification = PushProofVerification{Reason: "proof_mismatch"}
			return nil
		}
		// Consume under the same predicate the read used, so two concurrent
		// proofs for one challenge cannot both mint a session.
		consumed, err := transaction.Query(ctx,
			"UPDATE push_challenges SET consumed_at = ? WHERE challenge_id = ? AND consumed_at IS NULL",
			now, challengeID)
		if err != nil {
			return err
		}
		if len(consumed) == 0 || intValue(consumed[0]["changes"]) != 1 {
			verification = PushProofVerification{Reason: "already_consumed"}
			return nil
		}
		verification = PushProofVerification{OK: true, HostFingerprint: stringValue(row["host_fingerprint"])}
		return nil
	})
	return verification, err
}

// PruneExpired deletes challenges past expiry plus the skew tolerance.
func (s *PushHostChallengeStore) PruneExpired(ctx context.Context) (int64, error) {
	cutoff := s.now() - contract.PUSH_LIMITS.ClockSkewToleranceMs
	rows, err := s.database.Query(ctx, "DELETE FROM push_challenges WHERE expires_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	return intValue(rows[0]["changes"]), nil
}
