package main

// Runtime substitution: Node's randomUUID/timingSafeEqual equivalents.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
)

// randomUUID returns a lowercase RFC 4122 version 4 UUID, matching
// node:crypto randomUUID.
func randomUUID() string {
	var bytes [16]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		panic(err)
	}
	bytes[6] = (bytes[6] & 0x0f) | 0x40
	bytes[8] = (bytes[8] & 0x3f) | 0x80
	var encoded [36]byte
	hex.Encode(encoded[0:8], bytes[0:4])
	encoded[8] = '-'
	hex.Encode(encoded[9:13], bytes[4:6])
	encoded[13] = '-'
	hex.Encode(encoded[14:18], bytes[6:8])
	encoded[18] = '-'
	hex.Encode(encoded[19:23], bytes[8:10])
	encoded[23] = '-'
	hex.Encode(encoded[24:36], bytes[10:16])
	return string(encoded[:])
}

// randomBase64URL returns raw base64url of n random bytes, matching
// randomBytes(n).toString('base64url').
func randomBase64URL(size int) ([]byte, string) {
	bytes := make([]byte, size)
	if _, err := rand.Read(bytes); err != nil {
		panic(err)
	}
	return bytes, base64.RawURLEncoding.EncodeToString(bytes)
}

// randomBase64 returns padded base64 of n random bytes.
func randomBase64(size int) ([]byte, string) {
	bytes := make([]byte, size)
	if _, err := rand.Read(bytes); err != nil {
		panic(err)
	}
	return bytes, base64.StdEncoding.EncodeToString(bytes)
}
