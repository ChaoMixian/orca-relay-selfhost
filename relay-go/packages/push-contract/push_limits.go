package pushcontract

// Port of cloud/packages/push-contract/src/push-limits.ts.

// PushLimits mirrors PUSH_LIMITS.
type PushLimits struct {
	TitleMaxChars                         int
	BodyMaxChars                          int
	MaxRegistrationIDsPerSend             int
	MaxDevicesPerHost                     int
	MaxHTTPBodyBytes                      int64
	HostEventsPerWindow                   int64
	EventQuotaWindowMs                    int64
	ChallengeTTLMs                        int64
	ClockSkewToleranceMs                  int64
	SessionTTLMs                          int64
	NotificationTTLSeconds                int64
	MaxBadgeCount                         int64
	RegistrationLeaseMs                   int64
	UnauthenticatedRequestsPerMinutePerIP float64
	AuthenticatedRequestsPerMinutePerIP   float64
	AuthenticatedRequestsPerMinutePerHost float64
}

// PUSH_LIMITS mirrors the TS constant object.
var PUSH_LIMITS = PushLimits{
	TitleMaxChars:                         80,
	BodyMaxChars:                          180,
	MaxRegistrationIDsPerSend:             20,
	MaxDevicesPerHost:                     64,
	MaxHTTPBodyBytes:                      16 * 1024,
	HostEventsPerWindow:                   300,
	EventQuotaWindowMs:                    15 * 60 * 1000,
	ChallengeTTLMs:                        10_000,
	ClockSkewToleranceMs:                  30_000,
	SessionTTLMs:                          24 * 60 * 60 * 1000,
	NotificationTTLSeconds:                5 * 60,
	MaxBadgeCount:                         99_999,
	RegistrationLeaseMs:                   7 * 24 * 60 * 60 * 1000,
	UnauthenticatedRequestsPerMinutePerIP: 30,
	AuthenticatedRequestsPerMinutePerIP:   6_000,
	AuthenticatedRequestsPerMinutePerHost: 600,
}

// PushDefaults mirrors PUSH_DEFAULTS.
type PushDefaults struct {
	APNSTopic        string
	AndroidChannelID string
}

// PUSH_DEFAULTS mirrors the TS constant object.
var PUSH_DEFAULTS = PushDefaults{
	APNSTopic:        "com.stably.orca.mobile",
	AndroidChannelID: "orca-desktop",
}

// PUSH_HOST_FINGERPRINT_LENGTH mirrors the exported TS constant.
const PUSH_HOST_FINGERPRINT_LENGTH = 16
