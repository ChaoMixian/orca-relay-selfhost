package relaycontract

// Port of cloud/packages/relay-contract/src/splice-state-machine.ts.

// SpliceState is a state of the splice lifecycle.
type SpliceState string

const (
	SpliceStatePreAuthAdmitted         SpliceState = "pre-auth-admitted"
	SpliceStateCredentialLeaseReserved SpliceState = "credential-lease-reserved"
	SpliceStateHostNotified            SpliceState = "host-notified"
	SpliceStateAttachPending           SpliceState = "attach-pending"
	SpliceStateHostAttached            SpliceState = "host-attached"
	SpliceStateClientAcknowledged      SpliceState = "client-acknowledged"
	SpliceStateSpliced                 SpliceState = "spliced"
	SpliceStateE2EEConfirmable         SpliceState = "e2ee-confirmable"
	SpliceStateTeardown                SpliceState = "teardown"
)

// SpliceStates mirrors SPLICE_STATE.
type SpliceStates struct {
	PRE_AUTH_ADMITTED         SpliceState
	CREDENTIAL_LEASE_RESERVED SpliceState
	HOST_NOTIFIED             SpliceState
	ATTACH_PENDING            SpliceState
	HOST_ATTACHED             SpliceState
	CLIENT_ACKNOWLEDGED       SpliceState
	SPLICED                   SpliceState
	E2EE_CONFIRMABLE          SpliceState
	TEARDOWN                  SpliceState
}

// SPLICE_STATE mirrors the TS constant object.
var SPLICE_STATE = SpliceStates{
	PRE_AUTH_ADMITTED:         SpliceStatePreAuthAdmitted,
	CREDENTIAL_LEASE_RESERVED: SpliceStateCredentialLeaseReserved,
	HOST_NOTIFIED:             SpliceStateHostNotified,
	ATTACH_PENDING:            SpliceStateAttachPending,
	HOST_ATTACHED:             SpliceStateHostAttached,
	CLIENT_ACKNOWLEDGED:       SpliceStateClientAcknowledged,
	SPLICED:                   SpliceStateSpliced,
	E2EE_CONFIRMABLE:          SpliceStateE2EEConfirmable,
	TEARDOWN:                  SpliceStateTeardown,
}

// SPLICE_FORWARD_TRANSITIONS mirrors the forward transition table.
var SPLICE_FORWARD_TRANSITIONS = map[SpliceState][]SpliceState{
	SpliceStatePreAuthAdmitted:         {SpliceStateCredentialLeaseReserved, SpliceStateTeardown},
	SpliceStateCredentialLeaseReserved: {SpliceStateHostNotified, SpliceStateTeardown},
	SpliceStateHostNotified:            {SpliceStateAttachPending, SpliceStateTeardown},
	SpliceStateAttachPending:           {SpliceStateHostAttached, SpliceStateTeardown},
	SpliceStateHostAttached:            {SpliceStateClientAcknowledged, SpliceStateTeardown},
	SpliceStateClientAcknowledged:      {SpliceStateSpliced, SpliceStateTeardown},
	SpliceStateSpliced:                 {SpliceStateE2EEConfirmable, SpliceStateTeardown},
	SpliceStateE2EEConfirmable:         {SpliceStateTeardown},
	SpliceStateTeardown:                {},
}

// CanAdvanceSplice reports whether the state machine allows from -> to.
func CanAdvanceSplice(from, to SpliceState) bool {
	for _, candidate := range SPLICE_FORWARD_TRANSITIONS[from] {
		if candidate == to {
			return true
		}
	}
	return false
}

// MayAcknowledgeClient reports whether a client may be acknowledged.
// Success before both forwarding handlers exist can strand a client on a fake
// splice.
func MayAcknowledgeClient(state SpliceState, forwardingHandlersInstalled bool) bool {
	return state == SpliceStateHostAttached && forwardingHandlersInstalled
}
