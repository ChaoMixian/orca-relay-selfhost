package main

// Port of cloud/apps/push/src/host-auth/host-challenge-store.test.ts.

import (
	"context"
	"testing"
)

func TestHostChallengeRejectsProofIssuedForAnotherChallenge(t *testing.T) {
	ctx := context.Background()
	database, err := OpenInMemoryPushDatabase(ctx)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer database.Close()
	clock := int64(1_700_000_000_000)
	store := NewPushHostChallengeStore(database, gatewayOrigin, func() int64 { return clock })

	owner, err := CreatePushHostKeypair(6)
	if err != nil {
		t.Fatalf("owner keypair: %v", err)
	}
	intruder, err := CreatePushHostKeypair(7)
	if err != nil {
		t.Fatalf("intruder keypair: %v", err)
	}
	ownerChallenge, err := store.Issue(ctx, HostPublicKeyB64(owner))
	if err != nil || ownerChallenge == nil {
		t.Fatalf("owner challenge: %v", err)
	}
	intruderChallenge, err := store.Issue(ctx, HostPublicKeyB64(intruder))
	if err != nil || intruderChallenge == nil {
		t.Fatalf("intruder challenge: %v", err)
	}
	wire := PushChallengeWire{
		ChallengeID:                  intruderChallenge.ChallengeID,
		GatewayEphemeralPublicKeyB64: intruderChallenge.GatewayEphemeralPublicKeyB64,
		NonceB64:                     intruderChallenge.NonceB64,
		CiphertextB64:                intruderChallenge.CiphertextB64,
		ExpiresAt:                    intruderChallenge.ExpiresAt,
	}
	proof := AnswerPushHostChallenge(wire, PushHostProofContext{
		GatewayOrigin: gatewayOrigin,
		Keypair:       intruder,
		Now:           func() int64 { return clock },
	})
	if proof == "" {
		t.Fatal("intruder proof was empty")
	}
	verification, err := store.Verify(ctx, ownerChallenge.ChallengeID, proof)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if verification.OK || verification.Reason != "proof_mismatch" {
		t.Fatalf("verification = %+v, want proof_mismatch", verification)
	}
}
