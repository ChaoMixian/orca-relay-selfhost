package relaycontract

// Port of cloud/packages/relay-contract/src/protocol-limits.ts.

// RelayProtocolLimits mirrors RELAY_PROTOCOL_LIMITS.
type RelayProtocolLimits struct {
	FirstFrameDeadlineMs             int64
	MaxHTTPBodyBytes                 int64
	MaxFrameBytes                    int64
	MaxConnectionsPerHost            int64
	IdleTimeoutMs                    int64
	InviteTTLMs                      int64
	InviteMaxAttempts                int64
	InviteReservationLeaseMs         int64
	InviteAttemptCooldownMs          int64
	HostAttachDeadlineMs             int64
	ResumeConfirmationDeadlineMs     int64
	ResumeTTLMs                      int64
	RelayTokenTTLMs                  int64
	ExpiredAuthExistingSpliceGraceMs int64
	ControlPingIntervalMs            int64
	ControlSilenceTimeoutMs          int64
}

// RELAY_PROTOCOL_LIMITS mirrors the TS constant object.
var RELAY_PROTOCOL_LIMITS = RelayProtocolLimits{
	FirstFrameDeadlineMs:             2_000,
	MaxHTTPBodyBytes:                 4 * 1024,
	MaxFrameBytes:                    8 * 1024 * 1024,
	MaxConnectionsPerHost:            8,
	IdleTimeoutMs:                    10 * 60 * 1000,
	InviteTTLMs:                      10 * 60 * 1000,
	InviteMaxAttempts:                5,
	InviteReservationLeaseMs:         15 * 1000,
	InviteAttemptCooldownMs:          2 * 1000,
	HostAttachDeadlineMs:             10 * 1000,
	ResumeConfirmationDeadlineMs:     30 * 1000,
	ResumeTTLMs:                      30 * 24 * 60 * 60 * 1000,
	RelayTokenTTLMs:                  5 * 60 * 1000,
	ExpiredAuthExistingSpliceGraceMs: 60 * 1000,
	ControlPingIntervalMs:            15 * 1000,
	ControlSilenceTimeoutMs:          75 * 1000,
}
