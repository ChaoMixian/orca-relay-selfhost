package relayapp

// Shared wiring types for the relay app and relay server ports of
// cloud/apps/relay/src/app.ts, relay-server.ts and index.ts.

import (
	"context"
	"net/http"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/reservations"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/connections"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/edge"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/processlifecycle"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// CellFlagsFunc reads the applied cell switch file.
type CellFlagsFunc func() controlflags.AppliedControlFlags[controlflags.CellFlags]

// AppOperations is the app.ts createRelayApp operations object.
type AppOperations struct {
	Store       *credentials.RelayCredentialStore
	Assignments *assignment.RelayAssignmentStore

	Drain                              func(graceMs int64, paceWindowMs int64)
	DrainHost                          func(input connections.DrainHostInput) (assignment.RegionalHostDrainOutcome, error)
	IdleRehome                         func(input relaycontract.IdleRegionalRehomeRequest, cohortPercent int64, safety observability.RegionalRehomeSafetySnapshot) (relaycontract.IdleRegionalRehomeResult, error)
	RegionalRehomeIdentityToken        func(ctx context.Context, audience string) (string, error)
	RegionalRehomeFetch                func(ctx context.Context, request *http.Request) (*http.Response, error)
	RegionalRehomeTrustProbeHostExists func(identity assignment.AssignmentIdentity) bool

	CellIncarnation string
	CellSeatFeed    func(sinceSeq *int64) seats.CellSeatFeedPage
	CellFlags       CellFlagsFunc
	// CellFlagsConfigured distinguishes an absent switch file from its zero
	// value, as the optional TS cellFlags does.
	CellFlagsConfigured bool

	ReservePlacement *assignment.ReserveAssignment
	EdgeAssignments  *edge.EdgeAssignments

	CellReserve            func(request reservations.ReserveRequest) []reservations.ReserveOutcome
	CellDemote             func(request reservations.DemoteRequest) string
	CellReserverPoll       func()
	CellAdmitModeEffective func() string
	CellAdmitModeRaw       func() string
	CellPhonePathEffective func() string
	CellReserveCounts      func() *seats.ReserveCounts
	CellPlacementCeiling   *int64

	IsDraining                   func() bool
	RegionalRehomeSafetySnapshot func() observability.RegionalRehomeSafetySnapshot
	RuntimeCounts                func() observability.RelayRuntimeCounts
	Ready                        func(ctx context.Context) bool
	ReadinessDegradation         func() []processlifecycle.RelayReadinessDependency
	ReadinessLocal               func() bool
	LocalReadiness               func() processlifecycle.RelayLocalReadinessVerdict
	RelayJwks                    authn.RelayJWKSet

	RecordAssignmentAdmission       func(outcome observability.AssignmentAdmissionOutcome)
	RecordAssignmentRejectionReason func(lane observability.AssignmentAdmissionLane, reason assignment.AssignmentAdmissionRejection)
	RecordDrainReturnRetryAfter     func(seconds float64)
	RecordAdmissionServiceMs        func(lane string, durationMs float64)
	RecordStickySlot                func(sample database.StickySlotSample)
	RecordAssignmentUnavailable     func(cause observability.AssignmentUnavailableCause)
	RecordRegionRequest             func(region *relaycontract.RelayRegion)
	RecordRegionSelection           func(input observability.RegionSelectionInput)

	ShadowSeats        *seats.ShadowSeatDirectory
	CompareShadowSeats func(route seats.ShadowCompareRoute, identity assignment.AssignmentIdentity, answer *seats.ShadowCompareDatabaseAnswer)
}

// appConfig is the config subset app.ts reads.
type appConfig struct {
	Role                              string
	CellID                            string
	CellURL                           string
	Region                            relaycontract.RelayRegion
	PublicURL                         string
	ImageDigest                       string
	RehomeAudience                    string
	RehomeDirectorServiceAccount      string
	AssignmentSigningKey              []byte
	AdminAudience                     string
	AdminJwksURL                      string
	DeployServiceAccount              string
	CapacityServiceAccount            string
	AsiaProofServiceAccount           string
	MonitorServiceAccount             string
	FenceServiceAccount               string
	FenceBrokerServiceAccount         string
	RuntimeServiceAccount             string
	HeartbeatAudience                 string
	PublicAssignmentsEnabled          bool
	RegionalPlacementEnabled          bool
	PublicAssignmentConcurrency       int
	PublicAssignmentQueueMax          int
	PublicAssignmentWaitMs            int
	PublicResolveConcurrency          int
	PublicResolveWaitMs               int
	PublicAssignmentRetryAfterSeconds int
	PublicStickyConcurrency           int
	PublicStickyQueueMax              int
	PublicStickyWaitMs                int
	PublicStickyRetryAfterSeconds     int
	DrainReturnConcurrency            int
	DrainReturnQueueMax               int
	DrainReturnWaitMs                 int
	DrainReturnMaxRetryAfterSeconds   int
	ConnectionHardCap                 *relaycontract.RelayCellConnectionHardCap
	ConnectionUnobservedBound         *int
	DatabasePoolMax                   int
}

// configSubset keeps app.go independent of unused config fields.
func configSubset(cfg config.RelayConfig) appConfig {
	return appConfig{
		Role:                              cfg.Role,
		CellID:                            cfg.CellID,
		CellURL:                           cfg.CellURL,
		Region:                            cfg.Region,
		PublicURL:                         cfg.PublicURL,
		ImageDigest:                       cfg.ImageDigest,
		RehomeAudience:                    cfg.RehomeAudience,
		RehomeDirectorServiceAccount:      cfg.RehomeDirectorServiceAccount,
		AssignmentSigningKey:              cfg.AssignmentSigningKey,
		AdminAudience:                     cfg.AdminAudience,
		AdminJwksURL:                      cfg.AdminJwksURL,
		DeployServiceAccount:              cfg.DeployServiceAccount,
		CapacityServiceAccount:            cfg.CapacityServiceAccount,
		AsiaProofServiceAccount:           cfg.AsiaProofServiceAccount,
		MonitorServiceAccount:             cfg.MonitorServiceAccount,
		FenceServiceAccount:               cfg.FenceServiceAccount,
		FenceBrokerServiceAccount:         cfg.FenceBrokerServiceAccount,
		RuntimeServiceAccount:             cfg.RuntimeServiceAccount,
		HeartbeatAudience:                 cfg.HeartbeatAudience,
		PublicAssignmentsEnabled:          cfg.PublicAssignmentsEnabled,
		RegionalPlacementEnabled:          cfg.RegionalPlacementEnabled,
		PublicAssignmentConcurrency:       cfg.PublicAssignmentConcurrency,
		PublicAssignmentQueueMax:          cfg.PublicAssignmentQueueMax,
		PublicAssignmentWaitMs:            cfg.PublicAssignmentWaitMs,
		PublicResolveConcurrency:          cfg.PublicResolveConcurrency,
		PublicResolveWaitMs:               cfg.PublicResolveWaitMs,
		PublicAssignmentRetryAfterSeconds: cfg.PublicAssignmentRetryAfterSeconds,
		PublicStickyConcurrency:           cfg.PublicStickyConcurrency,
		PublicStickyQueueMax:              cfg.PublicStickyQueueMax,
		PublicStickyWaitMs:                cfg.PublicStickyWaitMs,
		PublicStickyRetryAfterSeconds:     cfg.PublicStickyRetryAfterSeconds,
		DrainReturnConcurrency:            cfg.DrainReturnConcurrency,
		DrainReturnQueueMax:               cfg.DrainReturnQueueMax,
		DrainReturnWaitMs:                 cfg.DrainReturnWaitMs,
		DrainReturnMaxRetryAfterSeconds:   cfg.DrainReturnMaxRetryAfterSeconds,
		ConnectionHardCap:                 cfg.ConnectionHardCap,
		ConnectionUnobservedBound:         cfg.ConnectionUnobservedBound,
		DatabasePoolMax:                   cfg.DatabasePoolMax,
	}
}
