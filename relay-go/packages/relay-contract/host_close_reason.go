package relaycontract

import "fmt"

// Port of cloud/packages/relay-contract/src/host-close-reason.ts.
//
// Host socket reasons are recorded for later phone refusals. Unknown or empty
// reasons, including abrupt 1006 and older peers, mean unknown.

// RelayHostCloseReason records why a host socket closed.
type RelayHostCloseReason string

const (
	RelayHostCloseReasonSignedOut RelayHostCloseReason = "signed-out"
)

// RelayHostCloseReasons mirrors RELAY_HOST_CLOSE_REASON.
type RelayHostCloseReasons struct {
	SIGNED_OUT RelayHostCloseReason
}

// RELAY_HOST_CLOSE_REASON mirrors the TS constant object.
var RELAY_HOST_CLOSE_REASON = RelayHostCloseReasons{
	SIGNED_OUT: RelayHostCloseReasonSignedOut,
}

var relayHostCloseReasons = []RelayHostCloseReason{RelayHostCloseReasonSignedOut}

// RelayHostCloseReasonFrom mirrors relayHostCloseReasonFrom: it accepts any
// value, stringifies it like the TS `value?.toString() ?? ”`, and returns nil
// when the result is not a known reason.
func RelayHostCloseReasonFrom(value any) *RelayHostCloseReason {
	text := ""
	switch typed := value.(type) {
	case nil:
		text = ""
	case string:
		text = typed
	default:
		text = fmt.Sprint(typed)
	}
	for _, reason := range relayHostCloseReasons {
		if string(reason) == text {
			known := reason
			return &known
		}
	}
	return nil
}
