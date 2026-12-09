package main

// Port of cloud/apps/push/src/host-auth/canonical-base64.ts.

import (
	"encoding/base64"
	"regexp"
)

var canonicalBase64Pattern = regexp.MustCompile(`^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)

// DecodeCanonicalBase64 rejects the many base64 spellings of the same bytes: a
// non-canonical encoding would change the transcript the host signs without
// changing the key.
func DecodeCanonicalBase64(value string, expectedBytes int) ([]byte, bool) {
	if !canonicalBase64Pattern.MatchString(value) {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != expectedBytes {
		return nil, false
	}
	if base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, false
	}
	return decoded, true
}
