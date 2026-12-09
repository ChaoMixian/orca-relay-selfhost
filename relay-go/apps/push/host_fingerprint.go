package main

// Port of cloud/apps/push/src/host-auth/host-fingerprint.ts.

import (
	"crypto/sha256"
	"encoding/base64"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

// DeriveHostFingerprint matches the desktop's deriveRelayHostId, so a host and
// a phone reach the same fingerprint from the same X25519 public key.
func DeriveHostFingerprint(hostPublicKey []byte) string {
	sum := sha256.Sum256(hostPublicKey)
	encoded := base64.RawURLEncoding.EncodeToString(sum[:])
	return encoded[:contract.PUSH_HOST_FINGERPRINT_LENGTH]
}

// FingerprintLogPrefix is the most of a fingerprint a log may carry.
func FingerprintLogPrefix(hostFingerprint string) string {
	if len(hostFingerprint) < 4 {
		return hostFingerprint
	}
	return hostFingerprint[:4]
}
