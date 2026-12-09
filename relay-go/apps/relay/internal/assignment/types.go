package assignment

// Port of cloud/apps/relay/src/assignment/assignment-store.ts public types and
// the helpers that the reserve/regional subpackages share.

import (
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// AssignmentIdentity is a host identity.
type AssignmentIdentity struct {
	UserID      string
	RelayHostID string
}

// CellHeartbeat is one cell runtime heartbeat.
type CellHeartbeat struct {
	CellID                       string
	CellURL                      string
	CellIncarnation              string
	StartedAt                    int64
	Ready                        bool
	ObservedRequests             int64
	Region                       *relaycontract.RelayRegion
	TotalConnections             *int64
	InFlightConnections          *int64
	ReservedConnectionUnits      *int64
	EnforcedConnectionUnits      *int64
	ConnectionInclusionWatermark *int64
	ConnectionHardCap            *int64
	ConnectionUnobservedBound    *int64
}

// CellRegionalRehomeStatus is one cell capability/safety heartbeat.
type CellRegionalRehomeStatus struct {
	CellID                 string
	CellIncarnation        string
	RegionalRehomeProtocol int64
	Safety                 RegionalRehomeSafetySnapshot
}

// RegionalRehomeSafetySnapshot mirrors RegionalRehomeSafetySnapshot from
// observability/relay-observability.ts.
type RegionalRehomeSafetySnapshot struct {
	ObservedAt                      int64
	SQLFailures                     int64
	Reconnects                      int64
	ControlActivityRecoveryFailures int64
	DatabasePoolWaiting             int64
	DatabasePoolWaitersMax          int64
	DatabasePoolWaitMsMax           int64
}

// RelayAssignmentStoreOptions configures a store.
type RelayAssignmentStoreOptions struct {
	RegionalRehomeCohortPercent *int64
	// Rehome selection only uses source cells in this region.
	RegionalRehomeDirectorRegion *relaycontract.RelayRegion
	RequireLiveCells             *bool
	HeartbeatTTLMs               *int64
	// Absent keeps the strict least-loaded pick.
	PlacementLoadBand    *PlacementLoadBand
	RecordControlRenewal func(durationMs float64, outcome ControlRenewalOutcome)
	// This director's seat-feed polls to the cell; null while answered.
	DeadCellVerdict func(cellID string, now int64) *DeadCellVerdict
}

// AssignOptions holds step-5 inputs, plus whether the host itself asked.
type AssignOptions struct {
	EpochFloor *int64
	PlaceFresh func() (*RelayAssignment, error)
	// A reserve cell in the placement region with room.
	RegionReserve func() (*RelayAssignment, error)
	// No database cell had room anywhere.
	ReserveSpill  func(input ReserveSpillInput) (*RelayAssignment, error)
	HostRequested bool
}

// ReserveSpillInput is the input to AssignOptions.ReserveSpill.
type ReserveSpillInput struct {
	SkipOwnRegion bool
	RowEpoch      int64
}

// RelayAssignment is one assigned host.
type RelayAssignment struct {
	UserID          string
	RelayHostID     string
	CellID          string
	CellURL         string
	AssignmentEpoch int64
	LeaseExpiresAt  int64
	Region          *relaycontract.RelayRegion
}

// AssignedRelayAssignment is a RelayAssignment with the placed marker.
type AssignedRelayAssignment struct {
	RelayAssignment
	Placed bool
}

// ResolvedRelayAssignment is a resolved assignment with the roll-isolated marker.
type ResolvedRelayAssignment struct {
	RelayAssignment
	HomeCellRollIsolated bool
}

// HostWhereaboutsOpenMigration is the host's open migration, if any.
type HostWhereaboutsOpenMigration struct {
	SourceCellID       string
	TargetCellID       string
	PreviousEpoch      int64
	AssignmentEpoch    int64
	ExpiresAt          int64
	TargetRegisteredAt *int64
}

// HostWhereaboutsRow is the on-call whereabouts answer.
type HostWhereaboutsRow struct {
	CellID          string
	AssignmentEpoch int64
	LeaseExpiresAt  int64
	OpenMigration   *HostWhereaboutsOpenMigration
}

// RelayRegionCatalogEntry is one region with up to two probe origins.
type RelayRegionCatalogEntry struct {
	Region       relaycontract.RelayRegion
	ProbeOrigins []string
}

// RelayAssignmentMigration is one durable migration.
type RelayAssignmentMigration struct {
	UserID             string
	RelayHostID        string
	SourceCellID       string
	TargetCellID       string
	PreviousEpoch      int64
	AssignmentEpoch    int64
	ExpiresAt          int64
	TargetRegisteredAt *int64
}

// RegionalRehomeAttempt is one regional rehome attempt.
type RegionalRehomeAttempt struct {
	UserID                string
	RelayHostID           string
	AttemptID             string
	PreferredRegion       relaycontract.RelayRegion
	SourceCellID          string
	SourceCellURL         string
	SourceCellIncarnation string
	TargetCellID          string
	TargetCellIncarnation string
	PreviousEpoch         int64
	AssignmentEpoch       int64
	DrainGraceMs          int64
	SendAttempts          int64
}

// RegionalHostDrainOutcome is the source's drain outcome.
type RegionalHostDrainOutcome string

const (
	RegionalHostDrainAccepted         RegionalHostDrainOutcome = "accepted"
	RegionalHostDrainAlreadyAccepted  RegionalHostDrainOutcome = "already-accepted"
	RegionalHostDrainHostNotConnected RegionalHostDrainOutcome = "host-not-connected"
)

// RegionalRehomeFleetSafety is fleet safety with cell counts.
type RegionalRehomeFleetSafety struct {
	RegionalRehomeSafetySnapshot
	RequiredCells int64
	MissingCells  int64
	MaxReconnects int64
}

// RegionalRehomeControl is the operator-facing control row.
type RegionalRehomeControl struct {
	Generation           int64
	Enabled              bool
	ObservationStartedAt int64
	NotBefore            int64
	RatePerMinute        int64
	PreferenceMaxAgeMs   int64
	HostCooldownMs       int64
	DrainGraceMs         int64
}

// RegisteredEvacuationSupersessionInput is the supersede input.
type RegisteredEvacuationSupersessionInput struct {
	AssignmentEpoch         int64
	SourceCellID            string
	CurrentTargetCellID     string
	ReplacementTargetCellID string
}

// DeadSourceCompletionResult is completeEvacuationFromDeadSource's result.
type DeadSourceCompletionResult struct {
	Changed         bool
	AssignmentEpoch int64
	SourceCellID    string
	TargetCellID    string
}

// CellEvacuationStatus is the evacuation status shape.
type CellEvacuationStatus struct {
	InProgress                            int64
	OldestExpiresAt                       *int64
	OldestRemainingMs                     *int64
	TargetRegistered                      int64
	RegisteredSourceActive                int64
	RegisteredCompletable                 int64
	RegisteredTargetInactive              int64
	Completed                             int64
	Blocked                               int64
	ExpiredUnregistered                   int64
	RepairableExpiredUnregistered         int64
	AbortableExpiredUnregistered          int64
	BlockedExpiredUnregistered            int64
	BlockedExpiredOnNewerTargetAssignment int64
}

// CellEvacuationCapacity is the capacity shape.
type CellEvacuationCapacity struct {
	SourceAssignments    int64
	RequiredTargetUnits  int64
	AvailableTargetUnits int64
}

// CellDeploymentBaseStatus is the cell-reported status.
type CellDeploymentBaseStatus struct {
	CellID             string
	CellURL            string
	Region             relaycontract.RelayRegion
	Enabled            bool
	AdmissionState     CellAdmissionState
	CapacityRequests   int64
	ConnectionCapacity *CellConnectionCapacityStatus
	Runtime            *CellRuntimeStatus
}

// CellConnectionCapacityStatus is the connection-cap slice of a cell status.
type CellConnectionCapacityStatus struct {
	CellConnectionCap
	ObservedConnections        int64
	InFlightConnections        int64
	ReservedConnectionUnits    int64
	EnforcedConnectionUnits    int64
	PendingControlReservations int64
	HeartbeatFresh             bool
}

// CellRuntimeStatus is the runtime slice of a cell status.
type CellRuntimeStatus struct {
	CellURL                string
	CellIncarnation        string
	StartedAt              int64
	Ready                  bool
	ObservedRequests       int64
	LastHeartbeatAt        int64
	HeartbeatFresh         bool
	RegionalRehomeProtocol int64
}

// CellPerHostCounts are per-host rows for a database-mode cell.
type CellPerHostCounts struct {
	ReservedRequests                    int64
	Assignments                         int64
	ActivityLeases                      int64
	ActivityRequestUnits                int64
	RestartBlockingActivityLeases       int64
	RestartBlockingActivityRequestUnits int64
	RestartBlockingReservedRequests     int64
	OutgoingMigrations                  int64
	IncomingMigrations                  int64
}

// CellDeploymentStatus is base status plus per-host counts.
type CellDeploymentStatus struct {
	CellDeploymentBaseStatus
	CellPerHostCounts
}

// ReserveAwareCellDeploymentStatus is the reserve-aware deployment status.
type ReserveAwareCellDeploymentStatus struct {
	AdmitMode string // "db" or "reserve"
	Status    CellDeploymentStatus
}

// CellFenceAttemptEvidence is a fence attempt's evidence.
type CellFenceAttemptEvidence struct {
	AttemptID                      string
	Environment                    string // staging | production
	CellID                         string
	CellIncarnation                string
	MigName                        string
	InstanceGroup                  string
	GenerationIdentity             string
	FenceCommit                    string
	PlanSha256                     string
	PlanObjectName                 string
	PlanObjectGeneration           *string
	VarFileSha256                  string
	TerraformStateLineage          string
	TerraformStateSerial           int64
	TerraformStateObjectGeneration string
	TerraformStateObjectSha256     string
	RequestReason                  string
}

// CellFenceApplyInvocation is one apply invocation.
type CellFenceApplyInvocation struct {
	InvocationID  string
	RequestReason string
	StartedAt     int64
	GceOperation  *string
}

// CellFenceAttempt is the persisted attempt.
type CellFenceAttempt struct {
	CellFenceAttemptEvidence
	ApplyInvocations []CellFenceApplyInvocation
	GceOperation     *string
	CreatedAt        int64
	ExpiresAt        int64
	ApplyStartedAt   *int64
	CompletedAt      *int64
	AbortedAt        *int64
}

// CellDrainAttemptState is the drain attempt state enum.
type CellDrainAttemptState string

const (
	CellDrainPrepared           CellDrainAttemptState = "prepared"
	CellDrainSendMayHaveStarted CellDrainAttemptState = "send-may-have-started"
	CellDrainApplicationReceipt CellDrainAttemptState = "application-receipt"
	CellDrainProvenNotDelivered CellDrainAttemptState = "proven-not-delivered"
)

// CellDrainAttempt is one drain attempt.
type CellDrainAttempt struct {
	AttemptID                 string
	CellID                    string
	CellIncarnation           string
	TraceValue                string
	PlannedGraceMs            int64
	State                     CellDrainAttemptState
	PreparedAt                int64
	SendMayHaveStartedAt      *int64
	SendPermitExpiresAt       *int64
	ApplicationReceiptAt      *int64
	BackendSuccessStatus      *int64
	BackendInstance           *string
	ReceiptCellIncarnation    *string
	RetryAfter                *int64
	RecoverForwardAttemptedAt *int64
	ProvenNotDeliveredAt      *int64
}

// AssignmentActivityKind is one activity kind.
type AssignmentActivityKind string

const (
	ActivityControl      AssignmentActivityKind = "control"
	ActivitySplice       AssignmentActivityKind = "splice"
	ActivityInvite       AssignmentActivityKind = "invite"
	ActivityInstall      AssignmentActivityKind = "install"
	ActivityConfirmation AssignmentActivityKind = "confirmation"
	ActivityMigration    AssignmentActivityKind = "migration"
)

// CellInventoryLockMode is the inventory lock wait policy.
type CellInventoryLockMode string

const (
	CellInventoryLockRequest     CellInventoryLockMode = "request"
	CellInventoryLockNoWait      CellInventoryLockMode = "nowait"
	CellInventoryLockPoolDefault CellInventoryLockMode = "pool-default"
)

// RelayHomeCellUnavailableCause classifies why a home cell was refused.
type RelayHomeCellUnavailableCause string

const (
	HomeCellDraining RelayHomeCellUnavailableCause = "draining"
	HomeCellBooting  RelayHomeCellUnavailableCause = "booting"
	HomeCellUnheard  RelayHomeCellUnavailableCause = "unheard"
	HomeCellNotReady RelayHomeCellUnavailableCause = "not_ready"
)

// RelayCellInReserveModeError is returned when an operation cannot run on a
// reserve-mode cell.
type RelayCellInReserveModeError struct {
	CellID *string
}

func (e *RelayCellInReserveModeError) Error() string {
	if e.CellID == nil {
		return "reserve_mode_unknown"
	}
	return "cell_in_reserve_mode"
}

// RelayAssignmentRowBusyError means the host's assignment row is held.
type RelayAssignmentRowBusyError struct{}

func (e *RelayAssignmentRowBusyError) Error() string { return "relay_assignment_row_busy" }

// RelayHomeCellUnavailableError is a fenced but unattested home cell refusal.
type RelayHomeCellUnavailableError struct {
	CellID           string
	UnavailableCause RelayHomeCellUnavailableCause
}

func (e *RelayHomeCellUnavailableError) Error() string { return "relay_home_cell_unavailable" }

// RegionCorrectionPreview is the eligibility preview.
type RegionCorrectionPreview struct {
	ObservedAt              int64
	NewClaimsEnabled        bool
	CohortPercent           int64
	OpenMigrations          int64
	AvailableMigrationSlots int64
	GlobalSafetyFailure     *string
	Counts                  map[string]int64
	AbortedLast24Hours      map[string]int64
}

// RegionalRehomePollGate is one poll gate name.
type RegionalRehomePollGate string

const (
	RegionalRehomePollOpen                     RegionalRehomePollGate = "open"
	RegionalRehomePollCohortZero               RegionalRehomePollGate = "cohort-zero"
	RegionalRehomePollProcessSafetyUnavailable RegionalRehomePollGate = "process-safety-unavailable"
	RegionalRehomePollControlClosed            RegionalRehomePollGate = "control-closed"
	RegionalRehomePollBudgetClosed             RegionalRehomePollGate = "budget-closed"
	RegionalRehomePollFleetSafety              RegionalRehomePollGate = "fleet-safety"
)

// DeadCellVerdict is this director's reachability verdict for a cell.
type DeadCellVerdict struct {
	Dead          bool
	Withheld      *string
	FleetFailing  int64
	FleetPolled   int64
	RegionFailing int64
	RegionPolled  int64
}
