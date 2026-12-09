package relaycontract

// Port of cloud/packages/relay-contract/src/control-continuity.ts.

// ControlGenerationState is a control generation state.
type ControlGenerationState string

const (
	ControlGenerationStateActive    ControlGenerationState = "active"
	ControlGenerationStateOrphaned  ControlGenerationState = "orphaned"
	ControlGenerationStateDrainOnly ControlGenerationState = "drain-only"
	ControlGenerationStateFenced    ControlGenerationState = "fenced"
	ControlGenerationStateClosed    ControlGenerationState = "closed"
)

// ControlGenerationStates mirrors CONTROL_GENERATION_STATE.
type ControlGenerationStates struct {
	ACTIVE     ControlGenerationState
	ORPHANED   ControlGenerationState
	DRAIN_ONLY ControlGenerationState
	FENCED     ControlGenerationState
	CLOSED     ControlGenerationState
}

// CONTROL_GENERATION_STATE mirrors the TS constant object.
var CONTROL_GENERATION_STATE = ControlGenerationStates{
	ACTIVE:     ControlGenerationStateActive,
	ORPHANED:   ControlGenerationStateOrphaned,
	DRAIN_ONLY: ControlGenerationStateDrainOnly,
	FENCED:     ControlGenerationStateFenced,
	CLOSED:     ControlGenerationStateClosed,
}

// ControlContinuityLimits mirrors CONTROL_CONTINUITY_LIMITS.
type ControlContinuityLimits struct {
	OrphanGraceMs                    int64
	AuthRefreshMinBeforeExpiryMs     int64
	AuthRefreshMaxBeforeExpiryMs     int64
	ExpiredAuthExistingSpliceGraceMs int64
}

// CONTROL_CONTINUITY_LIMITS mirrors the TS constant object.
var CONTROL_CONTINUITY_LIMITS = ControlContinuityLimits{
	OrphanGraceMs:                    30 * 1000,
	AuthRefreshMinBeforeExpiryMs:     60 * 1000,
	AuthRefreshMaxBeforeExpiryMs:     120 * 1000,
	ExpiredAuthExistingSpliceGraceMs: 60 * 1000,
}

// ControlLossDispositionKind is the action taken when a control connection is lost.
type ControlLossDispositionKind string

const (
	ControlLossDispositionRebind      ControlLossDispositionKind = "rebind"
	ControlLossDispositionFenceOld    ControlLossDispositionKind = "fence-old"
	ControlLossDispositionOrphanGrace ControlLossDispositionKind = "orphan-grace"
)

// ControlLossDispositionInput is the controlLossDisposition input object.
type ControlLossDispositionInput struct {
	MatchingResumeSecret bool
	CompetingGeneration  bool
}

// ControlLossDispositionFor mirrors controlLossDisposition.
func ControlLossDisposition(input ControlLossDispositionInput) ControlLossDispositionKind {
	if input.MatchingResumeSecret {
		return ControlLossDispositionRebind
	}
	if input.CompetingGeneration {
		return ControlLossDispositionFenceOld
	}
	return ControlLossDispositionOrphanGrace
}

// MayStartNewRelayWork reports whether new relay work may start.
func MayStartNewRelayWork(state string, authExpired bool) bool {
	return state == string(ControlGenerationStateActive) && !authExpired
}

// RelayAuthIdentity is the identity carried by a relay auth token.
type RelayAuthIdentity struct {
	Sub         string
	Prof        string
	Org         *string
	RelayHostID string
}

// PreservesRelayAuthIdentity reports whether a refresh preserved the identity.
func PreservesRelayAuthIdentity(previous, refreshed RelayAuthIdentity) bool {
	if previous.Sub != refreshed.Sub || previous.Prof != refreshed.Prof || previous.RelayHostID != refreshed.RelayHostID {
		return false
	}
	if (previous.Org == nil) != (refreshed.Org == nil) {
		return false
	}
	if previous.Org != nil && *previous.Org != *refreshed.Org {
		return false
	}
	return true
}
