package main

// Port of cloud/apps/push/src/host-auth/host-proof-concurrency.test.ts.

import (
	"context"
	"sync"
	"testing"
)

func TestIndependentProofsConsumeEachChallengeOnceUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	database, err := OpenInMemoryPushDatabase(ctx)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	defer database.Close()
	host, err := CreatePushHostKeypair(11)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	origin := gatewayOrigin
	store := NewPushHostChallengeStore(database, origin, nil)
	first, err := store.Issue(ctx, HostPublicKeyB64(host))
	if err != nil || first == nil {
		t.Fatalf("issue first: %v", err)
	}
	second, err := store.Issue(ctx, HostPublicKeyB64(host))
	if err != nil || second == nil {
		t.Fatalf("issue second: %v", err)
	}
	challenges := []*IssuedPushChallenge{first, second}
	proofs := make([]string, 2)
	for index, challenge := range challenges {
		proofs[index] = AnswerPushHostChallenge(PushChallengeWire{
			ChallengeID:                  challenge.ChallengeID,
			GatewayEphemeralPublicKeyB64: challenge.GatewayEphemeralPublicKeyB64,
			NonceB64:                     challenge.NonceB64,
			CiphertextB64:                challenge.CiphertextB64,
			ExpiresAt:                    challenge.ExpiresAt,
		}, PushHostProofContext{GatewayOrigin: origin, Keypair: host})
		if proofs[index] == "" {
			t.Fatalf("proof %d empty", index)
		}
	}

	type result struct {
		challengeIndex int
		verification   PushProofVerification
		err            error
	}
	results := make(chan result, 10)
	var wait sync.WaitGroup
	for index := range challenges {
		for range 5 {
			wait.Add(1)
			go func(index int) {
				defer wait.Done()
				verification, err := store.Verify(ctx, challenges[index].ChallengeID, proofs[index])
				results <- result{index, verification, err}
			}(index)
		}
	}
	wait.Wait()
	close(results)
	okCount := 0
	consumedCount := 0
	for entry := range results {
		if entry.err != nil {
			t.Fatalf("verify: %v", entry.err)
		}
		if entry.verification.OK {
			okCount++
			if entry.verification.HostFingerprint != challenges[entry.challengeIndex].HostFingerprint {
				t.Fatalf("fingerprint = %q", entry.verification.HostFingerprint)
			}
			continue
		}
		if entry.verification.Reason != "already_consumed" {
			t.Fatalf("reason = %q", entry.verification.Reason)
		}
		consumedCount++
	}
	if okCount != 2 || consumedCount != 8 {
		t.Fatalf("ok = %d consumed = %d, want 2 and 8", okCount, consumedCount)
	}
}
