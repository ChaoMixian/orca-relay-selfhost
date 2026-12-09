package relaycontract

// Port of cloud/packages/relay-contract/src/close-codes.ts.

// RelayCloseCode values are the websocket close codes the relay may send.
type RelayCloseCode int

const (
	RelayCloseCodeBadOuterCredential RelayCloseCode = 4401
	RelayCloseCodeHostOffline        RelayCloseCode = 4404
	RelayCloseCodePeerDropped        RelayCloseCode = 4408
	RelayCloseCodeWrongCell          RelayCloseCode = 4409
	RelayCloseCodeLimitExceeded      RelayCloseCode = 4429
	RelayCloseCodeDraining           RelayCloseCode = 4503
)

// RelayCloseCodes mirrors RELAY_CLOSE_CODE.
type RelayCloseCodes struct {
	BAD_OUTER_CREDENTIAL RelayCloseCode
	HOST_OFFLINE         RelayCloseCode
	PEER_DROPPED         RelayCloseCode
	WRONG_CELL           RelayCloseCode
	LIMIT_EXCEEDED       RelayCloseCode
	DRAINING             RelayCloseCode
}

// RELAY_CLOSE_CODE mirrors the TS constant object.
var RELAY_CLOSE_CODE = RelayCloseCodes{
	BAD_OUTER_CREDENTIAL: RelayCloseCodeBadOuterCredential,
	HOST_OFFLINE:         RelayCloseCodeHostOffline,
	PEER_DROPPED:         RelayCloseCodePeerDropped,
	WRONG_CELL:           RelayCloseCodeWrongCell,
	LIMIT_EXCEEDED:       RelayCloseCodeLimitExceeded,
	DRAINING:             RelayCloseCodeDraining,
}

// RelayPhoneCloseReason refines phone close reasons.
type RelayPhoneCloseReason string

const (
	// RelayPhoneCloseReasonHostAttachTimeout means a live control with a missed
	// hostAttachDeadlineMs; the phone retries the same cell once quickly.
	RelayPhoneCloseReasonHostAttachTimeout RelayPhoneCloseReason = "attach-timeout"
)

// RelayPhoneCloseReasons mirrors RELAY_PHONE_CLOSE_REASON.
type RelayPhoneCloseReasons struct {
	HOST_ATTACH_TIMEOUT RelayPhoneCloseReason
}

// RELAY_PHONE_CLOSE_REASON mirrors the TS constant object.
var RELAY_PHONE_CLOSE_REASON = RelayPhoneCloseReasons{
	HOST_ATTACH_TIMEOUT: RelayPhoneCloseReasonHostAttachTimeout,
}
