package connections

// Port of cloud/apps/relay/src/connections/relay-websocket-close.ts and
// control-close-reason-text.ts.

import (
	"strings"
	"unicode/utf8"
)

// RelayWebsocketForceCloseMs is how long a close may wait before termination.
const RelayWebsocketForceCloseMs = 1_000

// CloseRelayWebSocket writes close before any wait so responsive peers receive
// the rejection before FIN; the one-second termination bound frees admission.
// Backpressure can still drop queued close frames: delivery is best effort.
func CloseRelayWebSocket(socket Socket, code int, reason string) {
	if socket.ReadyState() == StateClosed {
		return
	}
	socket.EnsureForceClose(RelayWebsocketForceCloseMs)
	if socket.ReadyState() == StateOpen {
		socket.Close(code, reason)
	}
}

// PrintableCloseReason keeps peer-supplied close reasons printable and short.
func PrintableCloseReason(reason []byte) string {
	text := string(reason)
	if text == "" {
		return ""
	}
	// TypeScript replaces every non \x20-\x7e code unit with nothing, then
	// slices the first 80 code units. After filtering, only ASCII remains, so
	// byte slicing is identical.
	var builder strings.Builder
	builder.Grow(min(len(text), 80))
	count := 0
	for len(text) > 0 {
		r, size := utf8.DecodeRuneInString(text)
		text = text[size:]
		if r < 0x20 || r > 0x7e {
			continue
		}
		builder.WriteByte(byte(r))
		count++
		if count == 80 {
			break
		}
	}
	return builder.String()
}

// PrintableCloseReasonString is PrintableCloseReason for string reasons.
func PrintableCloseReasonString(reason string) string {
	return PrintableCloseReason([]byte(reason))
}
