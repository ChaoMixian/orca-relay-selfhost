package observability

// Port of cloud/apps/relay/src/observability/relay-host-log-digest.ts.

import (
	"crypto/sha256"
	"encoding/hex"
)

// RelayHostLogDigest correlates per-host 503s without logging raw host IDs.
func RelayHostLogDigest(relayHostID string) string {
	digest := sha256.Sum256([]byte(relayHostID))
	return hex.EncodeToString(digest[:])[:12]
}
