package observability

// Port of cloud/apps/relay/src/observability/relay-observability.ts (types).

import (
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// RelayRuntimeCounts is the per-flush process state.
type RelayRuntimeCounts struct {
	TotalConnections        int  `json:"totalConnections"`
	InFlightConnections     *int `json:"inFlightConnections,omitempty"`
	ReservedConnectionUnits *int `json:"reservedConnectionUnits,omitempty"`
	EnforcedConnectionUnits *int `json:"enforcedConnectionUnits,omitempty"`
	PreAuthConnections      int  `json:"preAuthConnections"`
	Controls                int  `json:"controls"`
	Splices                 int  `json:"splices"`
	PendingSplices          int  `json:"pendingSplices"`
	QueuedBytes             int  `json:"queuedBytes"`
	// Step 6: resume audit rows a memory cell dropped since boot; the watcher
	// pages on any.
	ResumeAuditDropped *int `json:"resumeAuditDropped,omitempty"`
}

// ObservedRelayRequests mirrors observedRelayRequests.
func ObservedRelayRequests(counts RelayRuntimeCounts) int {
	return counts.PreAuthConnections + counts.Controls + counts.Splices + counts.PendingSplices
}

// RelayProcessCounts is the runtime state plus pool pressure and optional cell
// inventory hold counts.
type RelayProcessCounts struct {
	RelayRuntimeCounts
	database.PostgresPoolPressureCounts
	CellInventoryHoldCounts *database.CellInventoryHoldCounts
}

// RegionalRehomeRuntimeSafety is the cumulative safety counters.
type RegionalRehomeRuntimeSafety struct {
	ObservedAt                      int64 `json:"observedAt"`
	SQLFailures                     int   `json:"sqlFailures"`
	Reconnects                      int   `json:"reconnects"`
	ControlActivityRecoveryFailures int   `json:"controlActivityRecoveryFailures"`
}

// RegionalRehomeSafetySnapshot adds pool pressure to the safety counters.
type RegionalRehomeSafetySnapshot struct {
	RegionalRehomeRuntimeSafety
	DatabasePoolWaiting    int   `json:"databasePoolWaiting"`
	DatabasePoolWaitersMax int   `json:"databasePoolWaitersMax"`
	DatabasePoolWaitMsMax  int64 `json:"databasePoolWaitMsMax"`
}

// AssignmentAdmissionOutcome is one admission result.
type AssignmentAdmissionOutcome string

const (
	AssignmentAdmissionSticky              AssignmentAdmissionOutcome = "sticky"
	AssignmentAdmissionStickyRejected      AssignmentAdmissionOutcome = "sticky-rejected"
	AssignmentAdmissionPlacement           AssignmentAdmissionOutcome = "placement"
	AssignmentAdmissionPlacementRejected   AssignmentAdmissionOutcome = "placement-rejected"
	AssignmentAdmissionDrainReturn         AssignmentAdmissionOutcome = "drain-return"
	AssignmentAdmissionDrainReturnDeferred AssignmentAdmissionOutcome = "drain-return-deferred"
)

// AssignmentAdmissionLane names an admission lane.
type AssignmentAdmissionLane string

const (
	AssignmentAdmissionLaneSticky      AssignmentAdmissionLane = "sticky"
	AssignmentAdmissionLanePlacement   AssignmentAdmissionLane = "placement"
	AssignmentAdmissionLaneDrainReturn AssignmentAdmissionLane = "drain-return"
)

// AssignmentUnavailableCause separates scheduled drain 503s from availability
// failures.
type AssignmentUnavailableCause string

const (
	AssignmentUnavailableDisabled                         AssignmentUnavailableCause = "disabled"
	AssignmentUnavailableStickyLane                       AssignmentUnavailableCause = "sticky-lane"
	AssignmentUnavailableStickyVerifyDatabase             AssignmentUnavailableCause = "sticky-verify-database"
	AssignmentUnavailablePlacementLane                    AssignmentUnavailableCause = "placement-lane"
	AssignmentUnavailableDrainReturnDeferred              AssignmentUnavailableCause = "drain-return-deferred"
	AssignmentUnavailableDatabase                         AssignmentUnavailableCause = "database"
	AssignmentUnavailableRelayCapacityExhausted           AssignmentUnavailableCause = "relay_capacity_exhausted"
	AssignmentUnavailableRelayConnectionHeadroomExhausted AssignmentUnavailableCause = "relay_connection_headroom_exhausted"
	AssignmentUnavailableRelayHomeCellUnavailable         AssignmentUnavailableCause = "relay_home_cell_unavailable"
	AssignmentUnavailableRelayAssignmentRowBusy           AssignmentUnavailableCause = "relay_assignment_row_busy"
	AssignmentUnavailableReserveMapIncomplete             AssignmentUnavailableCause = "reserve-map-incomplete"
	AssignmentUnavailableReserveDatabase                  AssignmentUnavailableCause = "reserve-database"
	AssignmentUnavailableReservePaced                     AssignmentUnavailableCause = "reserve-paced"
	AssignmentUnavailableReservePacedDrained              AssignmentUnavailableCause = "reserve-paced-drained"
)

// DatabaseLockWaitRow is one waiter group in a pg_stat_activity sample.
type DatabaseLockWaitRow struct {
	WaiterRole string `json:"waiterRole"`
	Table      string `json:"table"`
	HolderRole string `json:"holderRole"`
	Waiters    int    `json:"waiters"`
}

// DatabaseLockWaitSample is a whole sample, by who waits, on which table,
// behind whom.
type DatabaseLockWaitSample []DatabaseLockWaitRow

// HostPreAuthPath is the hello decision source.
type HostPreAuthPath string

const (
	HostPreAuthPathBeforeCheck HostPreAuthPath = "beforeCheck"
	HostPreAuthPathDatabase    HostPreAuthPath = "db"
	HostPreAuthPathReserve     HostPreAuthPath = "reserve"
)

// HostPreAuthOutcome is the hello decision.
type HostPreAuthOutcome string

const (
	HostPreAuthOutcomeAdmitted  HostPreAuthOutcome = "admitted"
	HostPreAuthOutcomeRefused   HostPreAuthOutcome = "refused"
	HostPreAuthOutcomeAbandoned HostPreAuthOutcome = "abandoned"
)

// RelayClientAcceptStage is the serialized accept step the phone hung up behind.
type RelayClientAcceptStage string

const (
	RelayClientAcceptStageAssignment RelayClientAcceptStage = "assignment"
	RelayClientAcceptStageCredential RelayClientAcceptStage = "credential"
	RelayClientAcceptStageActivity   RelayClientAcceptStage = "activity"
)

// RelayClientAcceptTimedStage includes the host data leg stages.
type RelayClientAcceptTimedStage string

const (
	RelayClientAcceptTimedAssignment RelayClientAcceptTimedStage = "assignment"
	RelayClientAcceptTimedCredential RelayClientAcceptTimedStage = "credential"
	RelayClientAcceptTimedActivity   RelayClientAcceptTimedStage = "activity"
	RelayClientAcceptTimedAttach     RelayClientAcceptTimedStage = "attach"
	RelayClientAcceptTimedBasis      RelayClientAcceptTimedStage = "basis"
)

var RelayClientAcceptTimedStages = []RelayClientAcceptTimedStage{
	RelayClientAcceptTimedAssignment,
	RelayClientAcceptTimedCredential,
	RelayClientAcceptTimedActivity,
	RelayClientAcceptTimedAttach,
	RelayClientAcceptTimedBasis,
}

// RelayClientAcceptSample is one completed phone accept.
type RelayClientAcceptSample struct {
	TotalMs   float64                                 `json:"totalMs"`
	StageMs   map[RelayClientAcceptTimedStage]float64 `json:"stageMs"`
	PhonePath string                                  `json:"phonePath,omitempty"`
}

// ControlRenewalOutcome is one batched renewal result.
type ControlRenewalOutcome string

// ControlRenewalFlush is one renewal batch flush.
type ControlRenewalFlush struct {
	Rows       int            `json:"rows"`
	DurationMs float64        `json:"durationMs"`
	Outcomes   map[string]int `json:"outcomes"`
}

// RegionSelectionInput is one region selection.
type RegionSelectionInput struct {
	TargetRegion   relaycontract.RelayRegion
	SelectedRegion *relaycontract.RelayRegion
	Fallback       bool
}
