package edgeapp

// Port of cloud/apps/relay-edge/src/bytes.ts.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
)

// MESSAGE_TOO_BIG is the close code for an oversized frame.
const MESSAGE_TOO_BIG = 1009

// CONTROL_MAX_FRAME_BYTES is the control socket's max frame.
const CONTROL_MAX_FRAME_BYTES = 1024 * 1024

func b64(bytes []byte) string { return base64.StdEncoding.EncodeToString(bytes) }

func b64url(bytes []byte) string { return base64.RawURLEncoding.EncodeToString(bytes) }

// fromB64 accepts standard base64 (tweetnacl's atob semantics: padding
// optional is not accepted by Go, so add it when the length is not a multiple
// of four).
func fromB64(value string) ([]byte, bool) {
	if decoded, err := base64.StdEncoding.DecodeString(value); err == nil {
		return decoded, true
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(value); err == nil {
		return decoded, true
	}
	return nil, false
}

func fromB64url(value string) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func sha256B64url(bytes []byte) string {
	digest := sha256.Sum256(bytes)
	return b64url(digest[:])
}

func hmacSha256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func timingSafeEqualStr(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for index := range len(a) {
		diff |= a[index] ^ b[index]
	}
	return diff == 0
}

// frameOver reports whether a frame is over limit. Text is measured as UTF-8,
// matching TextEncoder.
func frameOver(message string, binary []byte, isText bool, limit int) bool {
	if !isText {
		return len(binary) > limit
	}
	if len(message)*3 <= limit {
		return false
	}
	return len(message) > limit
}
