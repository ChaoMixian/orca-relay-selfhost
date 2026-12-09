package main

// Runtime substitution: APNs response reading. Go's net/http returns the
// complete response, so the stream state machine becomes a plain reader.

// ApnsResponse is one APNs reply.
type ApnsResponse struct {
	Status       int
	Body         string
	RetryAfterMs *int64
}

// APNSRequestTimeoutMs bounds one APNs request.
const APNSRequestTimeoutMs = int64(10_000)
