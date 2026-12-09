package assignment

// Port of cloud/apps/relay/src/assignment/host-cohort-bucket.ts.

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
)

// HostCohortBucket returns a host's stable 0-99 bucket.
func HostCohortBucket(identity AssignmentIdentity) int64 {
	encoded, _ := json.Marshal([]string{identity.UserID, identity.RelayHostID})
	sum := sha256.Sum256(encoded)
	return int64(binary.BigEndian.Uint32(sum[:4]) % 100)
}
