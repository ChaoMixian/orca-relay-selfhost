package relayapp

// Port of cloud/apps/relay/src/relay-server.ts: process wiring and websocket
// upgrade admission.

import (
	"context"
	crand "crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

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

const (
	// HOST_HELLO_SHED_OLDEST_WAIT_MS: healthy cells peak at 2 waiters; a pool's
	// worth queued past half the 2s timeout means hellos already fail.
	HostHelloShedOldestWaitMs      = 1_000
	hostHelloShedRetryAfterSeconds = 2
	// RESERVE_MODE_WATCH_MS sits well inside the flag channel's 5s read.
	ReserveModeWatchMs = 1_000
	// CELL_FULL_RETRY_AFTER_SECONDS is for clients that learn to read it.
	cellFullRetryAfterSeconds = 2
)

// ServerOptions mirrors createRelayServer's options object.
type ServerOptions struct {
	Now                    func() int64
	Random                 func() float64
	ConnectionLedgerLimits *ConnectionLedgerLimits
	CellIncarnation        string
	CellFlags              CellFlagsFunc
	CellFlagsConfigured    bool
	EdgeControl            *edge.EdgeControl
}

// ConnectionLedgerLimits overrides the configured ledger limits.
type ConnectionLedgerLimits struct {
	HardCap        int64
	ControlReserve int64
}

// CreateRelayServer wires every ported store/session/cell/edge path as
// relay-server.ts does.
func CreateRelayServer(cfg config.RelayConfig, db database.RelayDatabase, options ServerOptions) (*Server, error) {
	listenState := &atomic.Bool{}
	now := options.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	random := options.Random
	if random == nil {
		random = rand.Float64
	}
	cellIncarnation := options.CellIncarnation
	if cellIncarnation == "" {
		cellIncarnation = randomUUID()
	}
	region := cfg.Region
	if region == "" {
		region = relaycontract.RELAY_DEFAULT_REGION
	}
	obs := observability.NewRelayObservability(observability.RelayIdentity{
		Role: cfg.Role, CellID: cfg.CellID, Region: region,
	}, nil)

	store := credentials.NewRelayCredentialStore(db, now)
	var deadCellVerdict func(cellID string, now int64) *assignment.DeadCellVerdict
	assignments := assignment.NewRelayAssignmentStore(db, now, assignment.RelayAssignmentStoreOptions{
		RegionalRehomeCohortPercent: new(int64(cfg.RegionCorrectionCohortPercent)),
		RegionalRehomeDirectorRegion: func() *relaycontract.RelayRegion {
			if cfg.Role == "director" {
				return &region
			}
			return nil
		}(),
		RequireLiveCells: new(cfg.Role == "director"),
		PlacementLoadBand: func() *assignment.PlacementLoadBand {
			if cfg.Role == "director" {
				return assignment.NewPlacementLoadBand(random, nil)
			}
			return nil
		}(),
		RecordControlRenewal: func(durationMs float64, outcome assignment.ControlRenewalOutcome) {
			obs.RecordControlRenewal(durationMs, observability.ControlRenewalOutcome(outcome))
		},
		DeadCellVerdict: func(cellID string, now int64) *assignment.DeadCellVerdict {
			if deadCellVerdict == nil {
				return nil
			}
			verdict := deadCellVerdict(cellID, now)
			if verdict == nil {
				return nil
			}
			return verdict
		},
	})

	rejectionFence := func() bool {
		return options.CellFlags == nil || appliedFlags(options).Flags.RejectionFence
	}

	var edgeAdmin edge.EdgeAdmin
	if cfg.Role == "director" && cfg.Edge != nil && len(cfg.Edge.AdminSigningKey) > 0 {
		edgeAdmin = edge.CreateEdgeAdmin(edge.CreateEdgeAdminOptions{
			CellURL: cfg.Edge.CellURL, SigningKey: cfg.Edge.AdminSigningKey, Issuer: cfg.PublicURL,
		})
	}
	edgeConfig := cfg.Edge
	if edgeConfig != nil && options.EdgeControl != nil {
		copied := *edgeConfig
		copied.Control = options.EdgeControl.Flags
		edgeConfig = &copied
	}
	var edgeAssignments *edge.EdgeAssignments
	if cfg.Role == "director" && edgeConfig != nil {
		edgeAssignments = edge.NewEdgeAssignments(db, *edgeConfig, now, edgeAdmin)
	}
	var edgeEvacuation *edge.EdgeEvacuation
	if cfg.Role == "director" && edgeConfig != nil && edgeAdmin != nil {
		edgeEvacuation = edge.NewEdgeEvacuation(db, edgeConfig, edgeAdmin, edge.EDGE_CELL_ID, now, random)
		edgeEvacuation.Start()
		if options.EdgeControl != nil {
			options.EdgeControl.OnChange(edgeEvacuation.ControlChanged)
		}
	}
	if edgeAssignments != nil {
		go guardWithFence(rejectionFence, func() {
			if err := edgeAssignments.EnsureEdgeCell(context.Background()); err != nil {
				warnJSON(map[string]any{"event": "orca_relay_edge_cell_seed_failed", "reason": err.Error()})
				return
			}
			warnJSON(map[string]any{"event": "orca_relay_edge_cell_ready"})
		})
	}

	readiness := processlifecycle.CreateRelayReadiness(db, cfg.JwksURL, processlifecycle.RelayReadinessOptions{
		JwksGraceMs:  new(int64(cfg.ReadinessJwksGraceMs)),
		SqlGraceMs:   new(int64(cfg.ReadinessSqlGraceMs)),
		Observe:      obs.RecordReadiness,
		ObserveGrace: obs.RecordReadinessGrace,
	})
	ready := func(ctx context.Context) bool { return readiness.Check(ctx) }
	jwks, err := authn.NewStaleIfErrorJWKSet(cfg.JwksURL, nil)
	if err != nil {
		return nil, err
	}

	placing := struct {
		sync.Mutex
		on bool
	}{}
	pollEvidence := struct {
		sync.Mutex
		verdict func(cellID string, now int64) *seats.DeadCellVerdict
	}{}
	var directory *seats.ShadowSeatDirectory
	var shadowPoller *seats.ShadowSeatPoller
	if cfg.Role == "director" {
		shadowPoller = seats.StartShadowSeatPoller(seats.ShadowSeatPollerConfig{
			Role:                cfg.Role,
			RehomeAudience:      cfg.RehomeAudience,
			ShadowSeatFeedCells: seatSelection(cfg.ShadowSeatFeedCells),
		}, seats.ShadowSeatPollerOptions{
			ListCells: func(ctx context.Context) ([]seats.SeatFeedCell, error) {
				cells, err := assignments.SeatFeedCells(ctx)
				if err != nil {
					return nil, err
				}
				converted := make([]seats.SeatFeedCell, len(cells))
				for index, cell := range cells {
					converted[index] = seats.SeatFeedCell{
						CellID: cell.CellID, CellURL: cell.CellURL, Region: string(cell.Region),
						HeartbeatExpiresAt:  cell.HeartbeatExpiresAt,
						RequiredForComplete: cell.RequiredForComplete,
						Incarnation:         cell.Incarnation, General: cell.General != nil && *cell.General,
						CapacityRequests: cell.CapacityRequests,
					}
				}
				return converted, nil
			},
			Now: now,
			Log: func(line string) { warnLine(line) },
			Reserver: func() bool {
				placing.Lock()
				defer placing.Unlock()
				return placing.on
			},
		})
	}
	if shadowPoller != nil {
		directory = shadowPoller.Directory
		pollEvidence.verdict = shadowPoller.DeadCellVerdict
		deadCellVerdict = func(cellID string, now int64) *assignment.DeadCellVerdict {
			verdict := shadowPoller.DeadCellVerdict(cellID, now)
			if verdict == nil {
				return nil
			}
			converted := &assignment.DeadCellVerdict{
				Dead: verdict.Dead, FleetFailing: verdict.FleetFailing,
				FleetPolled: verdict.FleetPolled, RegionFailing: verdict.RegionFailing,
				RegionPolled: verdict.RegionPolled,
			}
			if verdict.Withheld != "" {
				withheld := verdict.Withheld
				converted.Withheld = &withheld
			}
			return converted
		}
	}
	var shadowCompare *seats.ShadowDirectoryCompare
	if shadowPoller != nil {
		shadowCompare = seats.NewShadowDirectoryCompare(shadowPoller.Directory, now, nil)
	}
	directorID := randomUUID()

	var reserveLedger *assignment.ReserveLedgerWriter
	if cfg.Role == "director" && shadowPoller != nil && cfg.ReservePlacement == "on" {
		reserveLedger = assignment.NewReserveLedgerWriter(db, assignment.ReserveLedgerWriterOptions{Now: now})
	}
	var rehomeSwitch *assignment.ReserveRehomeSwitch
	rehomePercent := int64(cfg.ReserveRehomePercent)
	if cfg.Role == "director" && shadowPoller != nil && cfg.RehomeAudience != "" &&
		cfg.ReservePlacement == "on" && rehomePercent > 0 {
		rehomeSwitch = assignment.NewReserveRehomeSwitch(func() (assignment.ReserveRehomeSwitchState, error) {
			state, err := assignments.RegionRehomeSwitch(context.Background())
			if err != nil || state == nil {
				return assignment.ReserveRehomeSwitchState{}, err
			}
			return *state, nil
		}, now)
		rehomeSwitch.Start()
	}
	var reservePlacement *assignment.ReserveAssignment
	if cfg.Role == "director" && shadowPoller != nil && cfg.RehomeAudience != "" && cfg.ReservePlacement != "off" {
		reservePlacement = assignment.NewReserveAssignment(assignment.ReserveAssignmentInput{
			Mode:      assignment.ReservePlacementMode(cfg.ReservePlacement),
			Directory: newDirectoryAdapter(directory),
			Cells: func() []assignment.SeatFeedCell {
				cells := shadowPoller.Cells()
				converted := make([]assignment.SeatFeedCell, len(cells))
				for index, cell := range cells {
					converted[index] = assignment.SeatFeedCell{
						CellID: cell.CellID, CellURL: cell.CellURL,
						Region:              relaycontract.RelayRegion(cell.Region),
						HeartbeatExpiresAt:  cell.HeartbeatExpiresAt,
						RequiredForComplete: cell.RequiredForComplete,
						Incarnation:         cell.Incarnation,
						General:             func() *bool { value := cell.General; return &value }(),
						CapacityRequests:    cell.CapacityRequests,
					}
				}
				return converted
			},
			StartedAt: shadowPoller.StartedAt,
			Placer:    assignment.NewReservePlacer(now, random, 0),
			Client: reserveClientAdapter{client: reservations.NewCellReserveClient(reservations.CellReserveClientInput{
				DirectorID: directorID,
				IdentityToken: func(ctx context.Context) (string, error) {
					return authn.GoogleMetadataIdentityToken(ctx, cfg.RehomeAudience, nil)
				},
			})},
			ReadRow: func(ctx context.Context, identity assignment.AssignmentIdentity) (*assignment.ReserveRow, error) {
				row, err := assignments.HostWhereabouts(ctx, identity)
				if err != nil || row == nil {
					return nil, err
				}
				return &assignment.ReserveRow{CellID: row.CellID, AssignmentEpoch: row.AssignmentEpoch}, nil
			},
			DatabaseBusy: func() bool {
				return database.ReadRelayDatabasePoolPressure(db).DatabasePoolWaiting > 0
			},
			Rehome: func() *assignment.ReserveRehome {
				if rehomeSwitch == nil {
					return nil
				}
				return assignment.NewReserveRehome(rehomePercent, rehomeSwitch.IsOpen)
			}(),
			Now: now, Random: random,
		})
	}
	placing.Lock()
	placing.on = reservePlacement != nil && reservePlacement.PlacementMode() == assignment.ReservePlacementOn
	placing.Unlock()

	var offWithReserveTicker *time.Ticker
	var offWithReserveStop chan struct{}
	if cfg.Role == "director" && shadowPoller != nil && !placing.on {
		offWithReserveTicker = time.NewTicker(60 * time.Second)
		offWithReserveStop = make(chan struct{})
		go guardWithFence(rejectionFence, func() {
			for {
				select {
				case <-offWithReserveStop:
					return
				case <-offWithReserveTicker.C:
					directory := shadowPoller.Directory
					var cells []string
					for _, cellID := range directory.CellIDs() {
						if directory.AdmitModeOf(cellID) == "reserve" {
							cells = append(cells, cellID)
						}
					}
					if len(cells) == 0 {
						continue
					}
					placement := "off"
					if reservePlacement != nil {
						placement = string(reservePlacement.PlacementMode())
					}
					warnJSON(map[string]any{
						"event": "orca_relay_reserve_placement_off_with_reserve_cells",
						"cells": cells, "placement": placement, "configured": cfg.ReservePlacement,
					})
				}
			}
		})
	}
	if reserveLedger != nil && shadowPoller != nil {
		directory := shadowPoller.Directory
		directory.OnBookedJoin = func(join seats.BookedJoin) {
			if join.ReservedBy != directorID {
				return
			}
			reserveLedger.Enqueue(assignment.LedgerEntry{
				UserID: join.UserID, RelayHostID: join.RelayHostID,
				CellID: join.CellID, Epoch: join.Epoch,
			})
		}
		directory.OnOutranked = func(seat seats.OutrankedSeat) {
			if reservePlacement != nil {
				reservePlacement.SupersedeOutranked(assignment.OutrankedSeat{
					CellID: seat.CellID, UserID: seat.UserID,
					RelayHostID: seat.RelayHostID, Epoch: seat.Epoch,
				})
			}
		}
		reserveLedger.Start()
		go guardWithFence(rejectionFence, func() {
			reconcileReserveLedgerLoop(db, assignments, reserveLedger, directory, reservePlacement, now, random)
		})
	}

	var configuredLimits *ConnectionLedgerLimits
	if options.ConnectionLedgerLimits != nil {
		configuredLimits = options.ConnectionLedgerLimits
	} else if cfg.ConnectionHardCap != nil {
		configuredLimits = &ConnectionLedgerLimits{
			HardCap:        int64(*cfg.ConnectionHardCap),
			ControlReserve: relaycontract.RELAY_ADMISSION_BUDGETS.ReservedHostControls,
		}
	}
	var ledger *connections.RelayConnectionLedger
	var ledgerHardCap, ledgerControlReserve int64
	if configuredLimits != nil {
		ledgerHardCap = configuredLimits.HardCap
		ledgerControlReserve = configuredLimits.ControlReserve
		ledger, err = connections.NewRelayConnectionLedger(configuredLimits.HardCap, configuredLimits.ControlReserve)
		if err != nil {
			return nil, err
		}
	}
	var placementCeiling *int64
	if cfg.ConnectionHardCap != nil && cfg.ConnectionUnobservedBound != nil {
		value := relaycontract.CellPlacementCeiling(*cfg.ConnectionHardCap, int64(*cfg.ConnectionUnobservedBound))
		placementCeiling = &value
	}
	databaseShedding := func() bool {
		return database.ReadRelayDatabasePoolPressure(db).DatabasePoolWaiting >= cfg.DatabasePoolMax &&
			database.ReadRelayDatabasePoolOldestWaitMs(db) >= HostHelloShedOldestWaitMs
	}
	var reserveBook *reservations.CellReserveBook
	if cfg.Role == "cell" && ledger != nil && placementCeiling != nil {
		reserveBook = reservations.NewCellReserveBook(
			ledgerCapacity{ledger: ledger, ceiling: *placementCeiling},
			func() float64 {
				if options.CellFlags != nil {
					if intake := appliedFlags(options).Flags.IntakePerSec; intake != nil {
						return *intake
					}
				}
				return controlflags.DefaultIntakePerSec(string(region))
			},
			now, 0,
		)
	}
	var reserveDeadMan *reservations.ReserveDeadMan
	if reserveBook != nil {
		reserveDeadMan = reservations.NewReserveDeadMan(cfg.CellID, now,
			reservations.ReserveDeadManWindowMs(cfg.CellID), nil,
			reservations.RESERVE_DEAD_MAN_BOOT_GRACE_MS)
	}
	effectiveAdmitMode := func() string {
		if options.CellFlags == nil {
			return "db"
		}
		applied := appliedFlags(options)
		if reserveDeadMan != nil {
			return reserveDeadMan.Mode(applied)
		}
		return applied.Flags.AdmitMode
	}
	queuedBytes := &connections.ProcessQueuedByteBudget{}
	var leaseShadow *assignment.AssignmentLeaseShadow
	leaseShadow = assignment.NewAssignmentLeaseShadow(assignment.AssignmentLeaseShadowInput{
		Enabled: func() bool {
			return options.CellFlags != nil && appliedFlags(options).Flags.TicketCheck == "shadow"
		},
		Key: cfg.AssignmentSigningKey, CellID: cfg.CellID, Now: now,
	})
	var reserveAdmission connections.CellReserveAdmission
	if reserveBook != nil {
		reserveAdmission = &cellReserveAdmission{
			book: reserveBook, mode: effectiveAdmitMode,
			ticketEnforce: func() bool {
				return options.CellFlags != nil && appliedFlags(options).Flags.TicketCheck == "enforce"
			},
			dryRun: func() bool {
				return options.CellFlags != nil && appliedFlags(options).Flags.ReserveDryRun
			},
			directorContact: reserveDeadMan.Contact,
			reregisterInFlight: func() *int64 {
				if options.CellFlags == nil {
					return nil
				}
				return appliedFlags(options).Flags.ReregisterInFlight
			},
			phonePath: func() *string {
				if options.CellFlags == nil {
					return nil
				}
				path := appliedFlags(options).Flags.PhonePath
				return &path
			},
			databaseShedding: databaseShedding,
			verifyLease: func(input connections.LeaseVerifyInput) (assignment.AssignmentLeaseClass, error) {
				return assignment.ClassifyAssignmentLease(assignment.AssignmentLeaseInput{
					Lease: input.Lease, Key: cfg.AssignmentSigningKey, CellID: cfg.CellID,
					UserID: input.UserID, RelayHostID: input.RelayHostID, HelloEpoch: input.HelloEpoch,
				}), nil
			},
		}
	}
	verifyRelayToken := authn.CreateRelayTokenVerifier(cfg, jwks)
	sessions := connections.NewHostSessionRegistry(
		cfg,
		verifyRelayToken,
		store,
		assignments,
		queuedBytes,
		obs,
		&connections.Options{
			Now: now, Random: random, CellIncarnation: cellIncarnation,
			AssignmentLeaseShadow: leaseShadow, ReserveAdmission: reserveAdmission,
		},
	)
	var appliedAdmitMode string
	if reserveBook != nil {
		appliedAdmitMode = effectiveAdmitMode()
	}
	var admitEffective *reservations.CellAdmitEffectiveWriter
	if cfg.Role == "cell" && reserveBook != nil {
		admitEffective = reservations.NewCellAdmitEffectiveWriter(reservations.CellAdmitEffectiveWriterInput{
			Write: func(mode string) error {
				return assignments.RecordCellAdmitEffective(context.Background(), cfg.CellID, cellIncarnation, mode)
			},
			ClaimTrip: func(slots int64) (bool, error) {
				return assignments.ClaimDeadManTripSlot(context.Background(), assignment.DeadManTripInput{
					CellID: cfg.CellID, CellIncarnation: cellIncarnation, Slots: slots,
				})
			},
			DatabaseBusy: func() bool {
				return database.ReadRelayDatabasePoolPressure(db).DatabasePoolWaiting > 0
			},
			Now: now,
		})
	}
	var reserveSweepTimer *time.Ticker
	if reserveBook != nil {
		reserveSweepTimer = time.NewTicker(ReserveModeWatchMs * time.Millisecond)
		go guardWithFence(rejectionFence, func() {
			reserveSweepLoop(reserveSweepTimer, reserveBook, reserveDeadMan, admitEffective, sessions, &appliedAdmitMode, effectiveAdmitMode, options)
		})
	}

	appOperations := AppOperations{
		Store: store, Assignments: assignments,
		Drain: func(graceMs, paceWindowMs int64) { sessions.Drain(graceMs, paceWindowMs) },
		DrainHost: func(input connections.DrainHostInput) (assignment.RegionalHostDrainOutcome, error) {
			return sessions.DrainHost(input)
		},
		RegionalRehomeTrustProbeHostExists: func(identity assignment.AssignmentIdentity) bool {
			return sessions.Get(connections.RelayIdentityKey{UserID: identity.UserID, RelayHostID: identity.RelayHostID}) != nil
		},
		CellIncarnation:     cellIncarnation,
		CellSeatFeed:        sessions.SeatFeed,
		CellFlags:           options.CellFlags,
		CellFlagsConfigured: options.CellFlagsConfigured,
		ReservePlacement:    reservePlacement,
		EdgeAssignments:     edgeAssignments,
		IsDraining:          sessions.IsDraining,
		RuntimeCounts: func() observability.RelayRuntimeCounts {
			return runtimeCounts(ledger, sessions, queuedBytes, cfg.Role, store)
		},
		Ready:                func(ctx context.Context) bool { return ready(ctx) },
		ReadinessDegradation: readiness.DegradedDependencies,
		ReadinessLocal: func() bool {
			return options.CellFlags != nil && appliedFlags(options).Flags.ReadinessLocal
		},
		RelayJwks: jwks,
		RecordAssignmentAdmission: func(outcome observability.AssignmentAdmissionOutcome) {
			obs.RecordAssignmentAdmission(outcome)
		},
		RecordAssignmentRejectionReason: func(lane observability.AssignmentAdmissionLane, reason assignment.AssignmentAdmissionRejection) {
			obs.RecordAssignmentRejectionReason(lane, string(reason))
		},
		RecordDrainReturnRetryAfter: func(seconds float64) { obs.RecordDrainReturnRetryAfter(seconds) },
		RecordAdmissionServiceMs:    func(lane string, durationMs float64) { obs.RecordAdmissionServiceMs(lane, durationMs) },
		RecordStickySlot:            obs.RecordStickySlot,
		RecordAssignmentUnavailable: func(cause observability.AssignmentUnavailableCause) {
			obs.RecordAssignmentUnavailable(cause)
		},
		RecordRegionRequest:   obs.RecordRegionRequest,
		RecordRegionSelection: obs.RecordRegionSelection,
		ShadowSeats:           directory,
		CompareShadowSeats: func(route seats.ShadowCompareRoute, identity assignment.AssignmentIdentity, answer *seats.ShadowCompareDatabaseAnswer) {
			if shadowCompare != nil {
				shadowCompare.Compare(route, identity.UserID, identity.RelayHostID, answer)
			}
		},
		RegionalRehomeSafetySnapshot: func() observability.RegionalRehomeSafetySnapshot {
			safety := obs.RegionalRehomeRuntimeSafety()
			pressure := database.ReadRelayDatabasePoolPressure(db)
			return observability.RegionalRehomeSafetySnapshot{
				RegionalRehomeRuntimeSafety: safety,
				DatabasePoolWaiting:         int(pressure.DatabasePoolWaiting),
				DatabasePoolWaitersMax:      int(pressure.DatabasePoolWaitersMax),
				DatabasePoolWaitMsMax:       pressure.DatabasePoolWaitMsMax,
			}
		},
	}
	if reserveBook != nil && placementCeiling != nil {
		appOperations.CellReserve = sessions.Reserve
		appOperations.CellReserverPoll = reserveDeadMan.Contact
		appOperations.CellAdmitModeRaw = effectiveAdmitMode
		appOperations.CellAdmitModeEffective = func() string {
			if effectiveAdmitMode() == "reserve" || sessions.ReregistrationPending() > 0 {
				return "reserve"
			}
			return "db"
		}
		appOperations.CellPhonePathEffective = sessions.PhonePathEffective
		appOperations.CellDemote = sessions.Demote
		appOperations.CellReserveCounts = sessions.ReserveCounts
		appOperations.CellPlacementCeiling = placementCeiling
	}
	localReadiness := processlifecycle.CreateRelayLocalReadiness(processlifecycle.RelayLocalReadinessInput{
		Listening: func() bool { return listenState.Load() },
		Keys: processlifecycle.RelayLocalReadinessKeys{
			JWKS:   func() any { return jwks.JWKS() },
			Reload: jwks.Reload,
		},
		FailingDependencies: readiness.FailingDependencies,
	})
	appOperations.LocalReadiness = localReadiness
	appOperations.IdleRehome = func(input relaycontract.IdleRegionalRehomeRequest, cohortPercent int64, safety observability.RegionalRehomeSafetySnapshot) (relaycontract.IdleRegionalRehomeResult, error) {
		nowValue := now()
		if safety.ObservedAt > nowValue || nowValue-safety.ObservedAt > 60_000 {
			return relaycontract.IdleRegionalRehomeResult{
				Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred,
				Reason:  new(relaycontract.IdleRegionalRehomeDeferDirectorSafetyStale),
			}, nil
		}
		pressure := database.ReadRelayDatabasePoolPressure(db)
		runtimeSafety := obs.RegionalRehomeRuntimeSafety()
		processSafety := assignment.RegionalRehomeSafetySnapshot{
			ObservedAt: runtimeSafety.ObservedAt, SQLFailures: int64(runtimeSafety.SQLFailures),
			Reconnects:                      int64(runtimeSafety.Reconnects),
			ControlActivityRecoveryFailures: int64(runtimeSafety.ControlActivityRecoveryFailures),
			DatabasePoolWaiting:             int64(pressure.DatabasePoolWaiting),
			DatabasePoolWaitersMax:          int64(pressure.DatabasePoolWaitersMax),
			DatabasePoolWaitMsMax:           pressure.DatabasePoolWaitMsMax,
		}
		combined := assignment.CombineRegionalRehomeSafety(*assignmentSafety(safety), processSafety)
		result, err := sessions.IdleRehome(connections.IdleRehomeInput{
			AttemptID: input.AttemptID, UserID: input.UserID, RelayHostID: input.RelayHostID,
			SourceAssignmentEpoch: input.SourceAssignmentEpoch, SourceGeneration: input.SourceGeneration,
			SourceCellIncarnation: input.SourceCellIncarnation, TargetCellID: input.TargetCellID,
		}, func() (relaycontract.IdleRegionalRehomeCommit, error) {
			return assignments.CommitIdleRegionalRehome(context.Background(), input, &combined, cohortPercent)
		}, func() (string, error) {
			return assignments.ReconcileIdleRegionalRehome(context.Background(), input)
		})
		if err != nil {
			return relaycontract.IdleRegionalRehomeResult{}, err
		}
		return result, nil
	}

	app := CreateRelayApp(cfg, appOperations)
	server := &Server{
		Config: cfg, Store: store, Assignments: assignments, QueuedBytes: queuedBytes,
		Observability: obs, CellIncarnation: cellIncarnation, ShadowSeatPoller: shadowPoller,
		DirectorID: directorID, ReservePlacement: reservePlacement,
		EdgeEvacuation: edgeEvacuation, RehomeSwitch: rehomeSwitch, Listening: listenState,
		app: app, database: db, sessions: sessions,
		ledger: ledger, ledgerHardCap: ledgerHardCap, ledgerReserve: ledgerControlReserve,
		reserveBook: reserveBook, reserveDeadMan: reserveDeadMan,
		stopTimers: func() {
			if offWithReserveTicker != nil {
				offWithReserveTicker.Stop()
			}
			if offWithReserveStop != nil {
				close(offWithReserveStop)
			}
			if reserveSweepTimer != nil {
				reserveSweepTimer.Stop()
			}
		},
	}
	server.Handler = http.HandlerFunc(server.serveHTTP)
	return server, nil
}

// Server runtime state used by upgrades.
type Server struct {
	Config           config.RelayConfig
	Handler          http.Handler
	Store            *credentials.RelayCredentialStore
	Assignments      *assignment.RelayAssignmentStore
	QueuedBytes      *connections.ProcessQueuedByteBudget
	Observability    *observability.RelayObservability
	CellIncarnation  string
	ShadowSeatPoller *seats.ShadowSeatPoller
	DirectorID       string
	ReservePlacement *assignment.ReserveAssignment
	EdgeEvacuation   *edge.EdgeEvacuation
	RehomeSwitch     *assignment.ReserveRehomeSwitch
	Listening        *atomic.Bool

	app            *App
	database       database.RelayDatabase
	sessions       *connections.HostSessionRegistry
	ledger         *connections.RelayConnectionLedger
	ledgerHardCap  int64
	ledgerReserve  int64
	reserveBook    *reservations.CellReserveBook
	reserveDeadMan *reservations.ReserveDeadMan
	stopTimers     func()

	preAuthMu               sync.Mutex
	preAuthConnections      int
	totalConnections        int
	preAuthBySource         map[string]int
	preAuthAttemptsBySource map[string]preAuthAttemptWindow
}

type preAuthAttemptWindow struct {
	windowStartedAt int64
	count           int64
}

func (s *Server) serveHTTP(writer http.ResponseWriter, request *http.Request) {
	defer func() {
		if recovered := recover(); recovered != nil {
			warnJSON(map[string]any{"event": "orca_relay_http_handler_failed", "reason": fmt.Sprint(recovered)})
			http.Error(writer, "Internal Server Error", http.StatusInternalServerError)
		}
	}()
	if websocket.IsWebSocketUpgrade(request) {
		if s.handleUpgrade(writer, request) {
			return
		}
	}
	s.app.ServeHTTP(writer, request)
}

func (s *Server) handleUpgrade(writer http.ResponseWriter, request *http.Request) bool {
	url := request.URL
	if url.RawQuery != "" {
		rejectUpgrade(writer, request, http.StatusBadRequest, "Bad Request", nil)
		return true
	}
	switch {
	case strings.HasPrefix(url.Path, "/v1/connect/"):
		s.handlePhoneUpgrade(writer, request)
		return true
	case strings.HasPrefix(url.Path, "/v1/host/data/"):
		s.handleHostDataUpgrade(writer, request)
		return true
	case url.Path == "/v1/host/control":
		s.handleControlUpgrade(writer, request)
		return true
	default:
		rejectUpgrade(writer, request, http.StatusNotFound, "Not Found", nil)
		return true
	}
}

func rejectUpgrade(writer http.ResponseWriter, request *http.Request, status int, message string, retryAfter *int64) {
	hijacker, ok := writer.(http.Hijacker)
	if !ok {
		writer.WriteHeader(status)
		return
	}
	connection, buffer, err := hijacker.Hijack()
	if err != nil {
		return
	}
	defer connection.Close()
	extra := ""
	if retryAfter != nil {
		extra = fmt.Sprintf("Retry-After: %d\r\n", *retryAfter)
	}
	_, _ = buffer.WriteString(fmt.Sprintf("HTTP/1.1 %d %s\r\n%sConnection: close\r\nContent-Length: 0\r\n\r\n",
		status, message, extra))
	_ = buffer.Flush()
}

func upgradeSocket(writer http.ResponseWriter, request *http.Request, maxPayload int64) (*websocket.Conn, bool) {
	upgrader := websocket.Upgrader{ReadBufferSize: 4096, WriteBufferSize: 4096, CheckOrigin: func(*http.Request) bool { return true }}
	connection, err := upgrader.Upgrade(writer, request, nil)
	if err != nil {
		return nil, false
	}
	connection.SetReadLimit(maxPayload)
	return connection, true
}

func (s *Server) handlePhoneUpgrade(writer http.ResponseWriter, request *http.Request) {
	hostID, ok := decodePathSegment(strings.TrimPrefix(request.URL.Path, "/v1/connect/"))
	if !ok || !relayHostIDPattern.MatchString(hostID) {
		rejectUpgrade(writer, request, http.StatusTooManyRequests, "Too Many Requests", nil)
		return
	}
	source := admissionSource(request)
	var phoneAdmission *connections.PhoneConnectionAdmission
	if s.ledger != nil {
		phoneAdmission = s.ledger.TryReservePhone()
		if phoneAdmission == nil {
			rejectUpgrade(writer, request, http.StatusServiceUnavailable, "Service Unavailable", nil)
			return
		}
	}
	if !s.admit(source) {
		if phoneAdmission != nil {
			phoneAdmission.Upgrade.Release()
			phoneAdmission.HostData.Release()
		}
		rejectUpgrade(writer, request, http.StatusTooManyRequests, "Too Many Requests", nil)
		return
	}
	connection, upgraded := upgradeSocket(writer, request, relaycontract.RELAY_PROTOCOL_LIMITS.MaxFrameBytes)
	if !upgraded {
		s.releasePhoneAdmission(source, phoneAdmission)
		return
	}
	socket := connections.NewGorillaSocket(connection)
	socket.SetNoDelay()
	if phoneAdmission != nil {
		s.trackConnection(socket, phoneAdmission.Upgrade)
		socket.OnClose(func(int, string) { phoneAdmission.HostData.Release() })
	} else {
		s.trackConnection(socket, nil)
	}
	s.awaitFirstFrame(socket, source, func(raw []byte) {
		payload, ok := firstPayload(raw, false, "relay-auth")
		if !ok {
			if phoneAdmission != nil {
				phoneAdmission.HostData.Release()
			}
			s.Observability.RecordAuth(false)
			_ = socket.Send([]byte(`{"type":"relay-hello","ok":false,"code":4401}`), false)
			connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid relay auth")
			return
		}
		authFrame, err := relaycontract.ParseRelayAuth(payload)
		if err != nil {
			if phoneAdmission != nil {
				phoneAdmission.HostData.Release()
			}
			s.Observability.RecordAuth(false)
			_ = socket.Send([]byte(`{"type":"relay-hello","ok":false,"code":4401}`), false)
			connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid relay auth")
			return
		}
		if s.Config.Role == "director" {
			if err := s.handleDirectorPhone(socket, hostID, authFrame.Credential, phoneAdmission); err != nil {
				warnLine("[orca-relay] first frame handler failed " + err.Error())
				connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
			}
			return
		}
		var reservation connections.PendingHostDataReservation
		if phoneAdmission != nil {
			reservation = phoneAdmission.HostData
		}
		s.sessions.AcceptClient(socket, hostID, authFrame.Credential, reservation)
	})
}

func (s *Server) handleDirectorPhone(socket *connections.GorillaSocket, hostID, credential string, admission *connections.PhoneConnectionAdmission) error {
	invite, err := s.Store.ResolveInviteForMove(context.Background(), hostID, credential)
	if err != nil {
		return err
	}
	var identity *assignment.AssignmentIdentity
	if invite != nil {
		identity = &assignment.AssignmentIdentity{UserID: invite.UserID, RelayHostID: hostID}
	}
	var answer *assignment.RelayAssignment
	if identity != nil {
		if s.app.ops.EdgeAssignments != nil {
			edgeAnswer, err := s.app.ops.EdgeAssignments.EdgeAssignment(context.Background(), edge.Identity{
				UserID: identity.UserID, RelayHostID: identity.RelayHostID,
			})
			if err != nil {
				return err
			}
			if edgeAnswer != nil {
				answer = assignmentFromEdge(edgeAnswer)
			}
		}
		if answer == nil {
			resolved, err := s.Assignments.Resolve(context.Background(), *identity, false)
			if err != nil {
				return err
			}
			if resolved != nil {
				value := resolved.RelayAssignment
				answer = &value
			}
		}
		if answer == nil {
			assigned, err := s.Assignments.Assign(context.Background(), *identity, nil, nil, "", assignment.AssignOptions{})
			if err != nil {
				return err
			}
			value := assigned.RelayAssignment
			answer = &value
		}
	}
	if identity == nil || answer == nil {
		if admission != nil {
			admission.HostData.Release()
		}
		s.Observability.RecordAuth(false)
		_ = socket.Send([]byte(`{"type":"relay-hello","ok":false,"code":4401}`), false)
		connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid invite")
		return nil
	}
	if admission != nil {
		admission.HostData.Release()
	}
	s.Observability.RecordAuth(true)
	moved, _ := json.Marshal(map[string]any{
		"type": "relay-moved", "v": 1, "cellUrl": answer.CellURL, "assignmentEpoch": answer.AssignmentEpoch,
	})
	_ = socket.Send(moved, false)
	connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.DRAINING), "connect to assigned cell")
	return nil
}

func (s *Server) handleHostDataUpgrade(writer http.ResponseWriter, request *http.Request) {
	if s.Config.Role == "director" {
		rejectUpgrade(writer, request, http.StatusNotFound, "Not Found", nil)
		return
	}
	connID, ok := decodePathSegment(strings.TrimPrefix(request.URL.Path, "/v1/host/data/"))
	if !ok || connID == "" || len(connID) > 128 {
		rejectUpgrade(writer, request, http.StatusTooManyRequests, "Too Many Requests", nil)
		return
	}
	source := admissionSource(request)
	var dataUpgrade *connections.RelayConnectionUpgrade
	if s.ledger != nil {
		reservation, err := s.ledger.TryReserveHostData(connID)
		if err != nil || reservation == nil {
			rejectUpgrade(writer, request, http.StatusServiceUnavailable, "Service Unavailable", nil)
			return
		}
		dataUpgrade = reservation
	}
	if !s.admit(source) {
		if dataUpgrade != nil {
			dataUpgrade.Release()
		}
		rejectUpgrade(writer, request, http.StatusTooManyRequests, "Too Many Requests", nil)
		return
	}
	connection, upgraded := upgradeSocket(writer, request, relaycontract.RELAY_PROTOCOL_LIMITS.MaxFrameBytes)
	if !upgraded {
		s.authenticated(source)
		if dataUpgrade != nil {
			dataUpgrade.Release()
		}
		return
	}
	socket := connections.NewGorillaSocket(connection)
	socket.SetNoDelay()
	s.trackConnection(socket, dataUpgrade)
	s.awaitFirstFrame(socket, source, func(raw []byte) {
		payload, ok := firstPayload(raw, false, "host-data-auth")
		if !ok {
			s.Observability.RecordAuth(false)
			connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host data auth")
			return
		}
		authFrame, err := relaycontract.ParseHostDataAuth(payload)
		if err != nil {
			s.Observability.RecordAuth(false)
			connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "invalid host data auth")
			return
		}
		if s.sessions.AcceptHostData(socket, connID, authFrame.ConnTicket, authFrame.Generation) && dataUpgrade != nil {
			dataUpgrade.CommitHostData()
		}
	})
}

func (s *Server) handleControlUpgrade(writer http.ResponseWriter, request *http.Request) {
	if s.Config.Role == "director" {
		rejectUpgrade(writer, request, http.StatusNotFound, "Not Found", nil)
		return
	}
	bearer, ok := authn.ReadBearer(request.Header.Get("Authorization"))
	if !ok {
		s.Observability.RecordAuth(false)
		rejectUpgrade(writer, request, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	claims, valid := authn.CreateRelayTokenVerifier(s.Config, s.app.ops.RelayJwks)(bearer)
	if !valid {
		s.Observability.RecordAuth(false)
		rejectUpgrade(writer, request, http.StatusUnauthorized, "Unauthorized", nil)
		return
	}
	identity := connections.RelayIdentityKey{UserID: claims.Sub, RelayHostID: claims.RelayHostID}
	isRebind := s.sessions.HasActiveControl(identity)
	reserveAdmission := s.sessions.ReserveAdmissionFor(identity)
	if !isRebind && reserveAdmission == nil && s.databaseShedding() {
		s.Observability.RecordHostHelloShed()
		retry := int64(hostHelloShedRetryAfterSeconds)
		rejectUpgrade(writer, request, http.StatusServiceUnavailable, "Service Unavailable", &retry)
		return
	}
	var controlUpgrade *connections.RelayConnectionUpgrade
	if s.ledger != nil {
		rebindOrBooked := isRebind || (reserveAdmission != nil && *reserveAdmission == "booked")
		controlUpgrade = s.ledger.TryReserveControl(rebindOrBooked)
		if controlUpgrade != nil && reserveAdmission != nil && *reserveAdmission == "booked" && s.reserveBook != nil {
			s.reserveBook.HandOff(claims.Sub, claims.RelayHostID)
		}
	}
	if (s.ledger != nil && controlUpgrade == nil) ||
		(s.ledger == nil && s.currentTotalConnections() >= relaycontract.RELAY_ADMISSION_BUDGETS.CloudRunConcurrency) {
		status := http.StatusTooManyRequests
		message := "Too Many Requests"
		var retry *int64
		if s.ledger != nil {
			status, message = http.StatusServiceUnavailable, "Service Unavailable"
			if s.sessions.InReserveMode() {
				value := int64(cellFullRetryAfterSeconds)
				retry = &value
			}
		}
		rejectUpgrade(writer, request, status, message, retry)
		return
	}
	connection, upgraded := upgradeSocket(writer, request, 1024*1024)
	if !upgraded {
		if controlUpgrade != nil {
			controlUpgrade.Release()
		}
		return
	}
	socket := connections.NewGorillaSocket(connection)
	socket.SetNoDelay()
	s.trackConnection(socket, controlUpgrade)
	s.Observability.RecordAuth(true)
	options := &connections.ControlAcceptOptions{
		HostCapabilities: relaycontract.ParseRelayHostCapabilities(request.Header.Get(relaycontract.RELAY_HOST_CAPABILITIES_HEADER)),
	}
	if controlUpgrade != nil {
		options.ConnectionInclusionWatermark = &controlUpgrade.InclusionWatermark
	}
	if value := request.Header.Get(relaycontract.RELAY_ASSIGNMENT_LEASE_HEADER); value != "" {
		options.AssignmentLease = &value
	}
	s.sessions.AcceptControl(socket, authn.RelayTokenClaims{
		Sub: claims.Sub, Prof: claims.Prof, Org: claims.Org,
		RelayHostID: claims.RelayHostID, Purpose: claims.Purpose, Exp: claims.Exp,
	}, options)
}

func (s *Server) databaseShedding() bool {
	pressure := database.ReadRelayDatabasePoolPressure(s.database)
	return pressure.DatabasePoolWaiting >= s.Config.DatabasePoolMax &&
		database.ReadRelayDatabasePoolOldestWaitMs(s.database) >= HostHelloShedOldestWaitMs
}

func (s *Server) admit(source string) bool {
	nowValue := time.Now().UnixMilli()
	s.preAuthMu.Lock()
	defer s.preAuthMu.Unlock()
	if s.preAuthAttemptsBySource == nil {
		s.preAuthAttemptsBySource = make(map[string]preAuthAttemptWindow)
	}
	if s.preAuthBySource == nil {
		s.preAuthBySource = make(map[string]int)
	}
	window, present := s.preAuthAttemptsBySource[source]
	if !present || nowValue-window.windowStartedAt >= 60_000 {
		window = preAuthAttemptWindow{windowStartedAt: nowValue, count: 0}
	}
	total := int64(s.totalConnections)
	if s.ledger != nil {
		total = s.ledger.Counts().PhysicalConnections
	}
	var ceiling *int64
	if s.ledger != nil {
		value := s.ledgerHardCapValue() - s.ledgerControlReserve()
		ceiling = &value
	}
	if !relaycontract.HasAdmissionCapacity(relaycontract.HasAdmissionCapacityInput{
		TotalRequests:            total,
		PreAuthConnections:       int64(s.preAuthConnections),
		SourcePreAuthConnections: int64(s.preAuthBySource[source]),
		TotalRequestCeiling:      ceiling,
	}) || window.count >= relaycontract.RELAY_ADMISSION_BUDGETS.MaxPreAuthAttemptsPerSourcePerMinute {
		return false
	}
	window.count++
	delete(s.preAuthAttemptsBySource, source)
	s.preAuthAttemptsBySource[source] = window
	if len(s.preAuthAttemptsBySource) > 4096 {
		for oldest := range s.preAuthAttemptsBySource {
			delete(s.preAuthAttemptsBySource, oldest)
			break
		}
	}
	s.preAuthConnections++
	s.preAuthBySource[source]++
	return true
}

func (s *Server) authenticated(source string) {
	s.preAuthMu.Lock()
	defer s.preAuthMu.Unlock()
	if s.preAuthConnections > 0 {
		s.preAuthConnections--
	}
	next := s.preAuthBySource[source] - 1
	if next <= 0 {
		delete(s.preAuthBySource, source)
	} else {
		s.preAuthBySource[source] = next
	}
}

func (s *Server) trackConnection(socket connections.Socket, upgrade *connections.RelayConnectionUpgrade) {
	if upgrade != nil {
		_ = upgrade.Promote(socket)
		return
	}
	s.preAuthMu.Lock()
	s.totalConnections++
	s.preAuthMu.Unlock()
	socket.OnClose(func(int, string) {
		s.preAuthMu.Lock()
		if s.totalConnections > 0 {
			s.totalConnections--
		}
		s.preAuthMu.Unlock()
	})
}

func (s *Server) ledgerHardCapValue() int64   { return s.ledgerHardCap }
func (s *Server) ledgerControlReserve() int64 { return s.ledgerReserve }

func (s *Server) currentTotalConnections() int64 {
	if s.ledger != nil {
		return s.ledger.Counts().PhysicalConnections
	}
	s.preAuthMu.Lock()
	defer s.preAuthMu.Unlock()
	return int64(s.totalConnections)
}

func (s *Server) releasePhoneAdmission(source string, admission *connections.PhoneConnectionAdmission) {
	s.authenticated(source)
	if admission != nil {
		admission.Upgrade.Release()
		admission.HostData.Release()
	}
}

func (s *Server) awaitFirstFrame(socket *connections.GorillaSocket, source string, callback func(raw []byte)) {
	var once sync.Once
	finished := false
	timer := time.AfterFunc(time.Duration(relaycontract.RELAY_PROTOCOL_LIMITS.FirstFrameDeadlineMs)*time.Millisecond, func() {
		once.Do(func() {
			finished = true
			s.authenticated(source)
			s.Observability.RecordAuth(false)
			connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "first frame timeout")
		})
	})
	cancelMessage := socket.OnMessage(func(raw []byte, binary bool) {
		once.Do(func() {
			finished = true
			timer.Stop()
			s.authenticated(source)
			if binary {
				s.Observability.RecordAuth(false)
				connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.BAD_OUTER_CREDENTIAL), "first frame must be text")
				return
			}
			defer func() {
				if recovered := recover(); recovered != nil {
					warnLine("[orca-relay] first frame handler failed " + fmt.Sprint(recovered))
					connections.CloseRelayWebSocket(socket, int(relaycontract.RELAY_CLOSE_CODE.LIMIT_EXCEEDED), "relay temporarily unavailable")
				}
			}()
			callback(raw)
		})
	})
	_ = cancelMessage
	socket.OnClose(func(int, string) {
		once.Do(func() {
			if !finished {
				timer.Stop()
				s.authenticated(source)
			}
		})
	})
}

func firstPayload(raw []byte, binary bool, expectedType string) ([]byte, bool) {
	if binary {
		return nil, false
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return nil, false
	}
	typeRaw, ok := object["type"]
	if !ok {
		return nil, false
	}
	var frameType string
	if err := json.Unmarshal(typeRaw, &frameType); err != nil || frameType != expectedType {
		return nil, false
	}
	delete(object, "type")
	encoded, err := json.Marshal(object)
	return encoded, err == nil
}

func admissionSource(request *http.Request) string {
	forwarded := request.Header.Values("x-forwarded-for")
	chain := []string{}
	for _, value := range forwarded {
		for _, entry := range strings.Split(value, ",") {
			entry = strings.TrimSpace(entry)
			if entry != "" {
				chain = append(chain, entry)
			}
		}
	}
	if len(chain) >= 2 {
		return chain[len(chain)-2]
	}
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err != nil {
		return request.RemoteAddr
	}
	return host
}

func decodePathSegment(value string) (string, bool) {
	decoded, err := urlPathUnescape(value)
	if err != nil {
		return "", false
	}
	return decoded, true
}

func urlPathUnescape(value string) (string, error) {
	// path segment decoding, not query decoding: '+' stays literal.
	var builder strings.Builder
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character != '%' {
			builder.WriteByte(character)
			continue
		}
		if index+2 >= len(value) {
			return "", errors.New("invalid escape")
		}
		decoded, err := hexByte(value[index+1], value[index+2])
		if err != nil {
			return "", err
		}
		builder.WriteByte(decoded)
		index += 2
	}
	return builder.String(), nil
}

func hexByte(high, low byte) (byte, error) {
	parse := func(value byte) (byte, bool) {
		switch {
		case value >= '0' && value <= '9':
			return value - '0', true
		case value >= 'a' && value <= 'f':
			return value - 'a' + 10, true
		case value >= 'A' && value <= 'F':
			return value - 'A' + 10, true
		}
		return 0, false
	}
	highValue, okHigh := parse(high)
	lowValue, okLow := parse(low)
	if !okHigh || !okLow {
		return 0, errors.New("invalid hex")
	}
	return highValue<<4 | lowValue, nil
}

// ---- adapters and loops ----

type reserveClientAdapter struct {
	client *reservations.CellReserveClient
}

func (adapter reserveClientAdapter) Reserve(ctx context.Context, cell assignment.SeatFeedCell, item assignment.CellReserveItem, dryRun bool) (assignment.ReserveAttempt, error) {
	attempt := adapter.client.Reserve(ctx, reservations.ReserveTarget{CellID: cell.CellID, CellURL: cell.CellURL}, reservations.ReserveItem{
		UserID: item.UserID, RelayHostID: item.RelayHostID, Epoch: item.Epoch, TTLMs: item.TTLMs, Sticky: item.Sticky,
	}, dryRun)
	return assignment.ReserveAttempt{Outcome: attempt.Outcome, Epoch: attempt.Epoch}, nil
}

func (adapter reserveClientAdapter) Demote(ctx context.Context, cell assignment.SeatFeedCell, request assignment.DemoteRequest) (string, error) {
	return adapter.client.Demote(ctx, reservations.ReserveTarget{CellID: cell.CellID, CellURL: cell.CellURL}, reservations.DemoteRequest{
		V: int64(request.V), UserID: request.UserID, RelayHostID: request.RelayHostID,
		Epoch: request.Epoch, JoinedAt: request.JoinedAt,
	}), nil
}

type ledgerCapacity struct {
	ledger  *connections.RelayConnectionLedger
	ceiling int64
}

func (capacity ledgerCapacity) TryReserve() reservations.BookingUnit {
	return capacity.ledger.TryReserveBooking(capacity.ceiling)
}

func (capacity ledgerCapacity) CanReserve() bool {
	return capacity.ledger.CanReserveBooking(capacity.ceiling)
}

type cellReserveAdmission struct {
	book               *reservations.CellReserveBook
	mode               func() string
	ticketEnforce      func() bool
	dryRun             func() bool
	directorContact    func()
	reregisterInFlight func() *int64
	phonePath          func() *string
	databaseShedding   func() bool
	verifyLease        func(connections.LeaseVerifyInput) (assignment.AssignmentLeaseClass, error)
}

func (admission *cellReserveAdmission) Mode() reservations.CellAdmitMode {
	return reservations.CellAdmitMode(admission.mode())
}
func (admission *cellReserveAdmission) TicketEnforce() bool { return admission.ticketEnforce() }
func (admission *cellReserveAdmission) DryRunEnabled() bool { return admission.dryRun() }
func (admission *cellReserveAdmission) DirectorContact()    { admission.directorContact() }
func (admission *cellReserveAdmission) ReregisterInFlight() *int64 {
	return admission.reregisterInFlight()
}
func (admission *cellReserveAdmission) PhonePath() *string     { return admission.phonePath() }
func (admission *cellReserveAdmission) DatabaseShedding() bool { return admission.databaseShedding() }
func (admission *cellReserveAdmission) Book() *reservations.CellReserveBook {
	return admission.book
}
func (admission *cellReserveAdmission) VerifyLease(input connections.LeaseVerifyInput) (assignment.AssignmentLeaseClass, error) {
	return admission.verifyLease(input)
}

type directoryAdapter struct {
	directory *seats.ShadowSeatDirectory
}

func newDirectoryAdapter(directory *seats.ShadowSeatDirectory) *directoryAdapter {
	if directory == nil {
		return nil
	}
	return &directoryAdapter{directory: directory}
}

func (adapter *directoryAdapter) CellState(cellID string) *assignment.SeatFeedCellState {
	if adapter == nil || adapter.directory == nil {
		return nil
	}
	state := adapter.directory.CellState(cellID)
	if state == nil {
		return nil
	}
	converted := &assignment.SeatFeedCellState{
		CellID: state.CellID, Status: assignment.SeatFeedCellStatus(state.Status),
		Incarnation: state.Incarnation, Seq: state.Seq,
		LastAnsweredAt: state.LastAnsweredAt, LastLiveAt: state.LastLiveAt,
		LastFailure: state.LastFailure, Draining: state.Draining,
		ReportedSeats: state.ReportedSeats, ReportedControls: state.ReportedControls,
		FlagsIncarnation: state.FlagsIncarnation, PolledAt: state.PolledAt,
		Bookings: state.Bookings, Units: state.Units, Ceiling: state.Ceiling,
	}
	if state.AdmitModeEffective != "" {
		value := state.AdmitModeEffective
		converted.AdmitModeEffective = &value
	}
	if state.AdmitModeRaw != "" {
		value := state.AdmitModeRaw
		converted.AdmitModeRaw = &value
	}
	if state.Intake != nil {
		converted.Intake = &assignment.SeatFeedIntake{PerSec: state.Intake.PerSec, Burst: state.Intake.Burst, Tokens: state.Intake.Tokens}
	}
	return converted
}
func (adapter *directoryAdapter) PlacementModeOf(cellID string) string {
	return adapter.directory.PlacementModeOf(cellID)
}
func (adapter *directoryAdapter) AdmitModeOf(cellID string) string {
	return adapter.directory.AdmitModeOf(cellID)
}
func (adapter *directoryAdapter) SeatsOf(userID, relayHostID string) []assignment.ShadowSeat {
	seatsValue := adapter.directory.SeatsOf(userID, relayHostID)
	converted := make([]assignment.ShadowSeat, 0, len(seatsValue))
	for _, seat := range seatsValue {
		converted = append(converted, assignment.ShadowSeat{
			CellID: seat.CellID, Epoch: seat.Epoch, Generation: seat.Generation,
			State: seat.State, JoinedAt: seat.JoinedAt, ObservedAt: seat.ObservedAt,
			Incarnation: seat.Incarnation,
		})
	}
	return converted
}
func (adapter *directoryAdapter) RecentlyLeftOf(userID, relayHostID string, now int64) []assignment.RecentlyLeftSeat {
	values := adapter.directory.RecentlyLeftOf(userID, relayHostID, now)
	converted := make([]assignment.RecentlyLeftSeat, 0, len(values))
	for _, value := range values {
		var closeCode *int
		if value.CloseCode != nil {
			copied := int(*value.CloseCode)
			closeCode = &copied
		}
		converted = append(converted, assignment.RecentlyLeftSeat{
			CellID: value.CellID, Epoch: value.Epoch, Generation: value.Generation,
			Incarnation: value.Incarnation, CloseCode: closeCode, Resync: value.Resync, At: value.At,
		})
	}
	return converted
}
func (adapter *directoryAdapter) BookingOf(userID, relayHostID string) *assignment.BookedJoin {
	booking := adapter.directory.BookingOf(userID, relayHostID)
	if booking == nil {
		return nil
	}
	return &assignment.BookedJoin{
		CellID: booking.CellID, UserID: userID, RelayHostID: relayHostID, Epoch: booking.Epoch,
	}
}
func (adapter *directoryAdapter) CellIDs() []string { return adapter.directory.CellIDs() }
func (adapter *directoryAdapter) IsComplete() bool  { return adapter.directory.IsComplete() }

func seatSelection(value config.ShadowSeatFeedCells) *seats.ShadowSeatFeedSelection {
	return &seats.ShadowSeatFeedSelection{All: value.All, Cells: value.Cells}
}

func appliedFlags(options ServerOptions) controlflags.AppliedControlFlags[controlflags.CellFlags] {
	if options.CellFlags == nil {
		return controlflags.AppliedControlFlags[controlflags.CellFlags]{Flags: controlflags.CELL_FLAG_DEFAULTS}
	}
	return options.CellFlags()
}

func runtimeCounts(ledger *connections.RelayConnectionLedger, sessions *connections.HostSessionRegistry, queued *connections.ProcessQueuedByteBudget, role string, store *credentials.RelayCredentialStore) observability.RelayRuntimeCounts {
	controls, splices, pending := sessions.RuntimeCounts()
	counts := observability.RelayRuntimeCounts{
		Controls: int(controls), Splices: int(splices), PendingSplices: int(pending),
		QueuedBytes: int(queued.Current()),
	}
	if ledger != nil {
		ledgerCounts := ledger.Counts()
		total := int(ledgerCounts.PhysicalConnections)
		inFlight := int(ledgerCounts.InFlightConnections)
		reserved := int(ledgerCounts.ReservedConnectionUnits)
		enforced := int(ledgerCounts.EnforcedConnectionUnits)
		counts.TotalConnections = total
		counts.InFlightConnections = &inFlight
		counts.ReservedConnectionUnits = &reserved
		counts.EnforcedConnectionUnits = &enforced
	}
	if role == "cell" && store != nil {
		drops := store.ResumeAudit.Drops()
		value := int(drops.Overflow + drops.Aged)
		counts.ResumeAuditDropped = &value
	}
	return counts
}

func assignmentSafety(safety observability.RegionalRehomeSafetySnapshot) *assignment.RegionalRehomeSafetySnapshot {
	return &assignment.RegionalRehomeSafetySnapshot{
		ObservedAt: safety.ObservedAt, SQLFailures: int64(safety.SQLFailures),
		Reconnects:                      int64(safety.Reconnects),
		ControlActivityRecoveryFailures: int64(safety.ControlActivityRecoveryFailures),
		DatabasePoolWaiting:             int64(safety.DatabasePoolWaiting),
		DatabasePoolWaitersMax:          int64(safety.DatabasePoolWaitersMax),
		DatabasePoolWaitMsMax:           safety.DatabasePoolWaitMsMax,
	}
}

func reserveSweepLoop(ticker *time.Ticker, book *reservations.CellReserveBook, deadMan *reservations.ReserveDeadMan, writer *reservations.CellAdmitEffectiveWriter, sessions *connections.HostSessionRegistry, appliedMode *string, effective func() string, options ServerOptions) {
	for range ticker.C {
		book.Sweep(time.Now().UnixMilli())
		mode := effective()
		if *appliedMode == "reserve" && mode != "reserve" {
			book.Clear()
			sessions.ReregisterMemoryControls()
		}
		*appliedMode = mode
		if writer == nil {
			continue
		}
		switchReserve := options.CellFlags != nil && appliedFlags(options).Flags.AdmitMode == "reserve"
		var trip *reservations.TripClaim
		if deadMan != nil {
			if pending := deadMan.PendingTrip(); pending != nil {
				generation := pending.Generation
				trip = &reservations.TripClaim{Slots: pending.Slots, Permit: func() { deadMan.Permit(generation) }}
			}
		}
		writer.Tick(mode, switchReserve, trip)
	}
}

func reconcileReserveLedgerLoop(db database.RelayDatabase, assignments *assignment.RelayAssignmentStore, writer *assignment.ReserveLedgerWriter, directory *seats.ShadowSeatDirectory, placement *assignment.ReserveAssignment, now func() int64, random func() float64) {
	var run func()
	run = func() {
		seatsList := make([]assignment.ReconcileSeat, 0)
		for _, cellID := range directory.CellIDs() {
			if directory.AdmitModeOf(cellID) != "reserve" {
				continue
			}
			for _, entry := range directory.SeatsOnCell(cellID) {
				seatsList = append(seatsList, assignment.ReconcileSeat{
					UserID: entry.UserID, RelayHostID: entry.RelayHostID,
					CellID: cellID, Epoch: entry.Seat.Epoch, JoinedAt: entry.Seat.JoinedAt,
				})
			}
		}
		_, err := assignment.ReconcileReserveLedger(context.Background(), assignment.ReserveLedgerReconcileInput{
			Writer: writer,
			Seats:  func() []assignment.ReconcileSeat { return seatsList },
			Demote: func(seat assignment.ReconcileSeat, row struct {
				CellID string
				Epoch  int64
			}) {
				if placement != nil {
					placement.DemoteSeat(assignment.DemotedSeat{
						CellID: seat.CellID, UserID: seat.UserID,
						RelayHostID: seat.RelayHostID, Epoch: seat.Epoch, JoinedAt: seat.JoinedAt,
					}, assignment.DemoteVia("reconcile"))
					placement.RaiseEpochFloor(assignment.AssignmentIdentity{
						UserID: seat.UserID, RelayHostID: seat.RelayHostID,
					}, row.Epoch)
				}
				warnJSON(map[string]any{
					"event":  "orca_relay_reserve_ledger_seat_behind_row",
					"cellId": seat.CellID, "epoch": seat.Epoch, "rowEpoch": row.Epoch,
				})
			},
			Now: now(),
		})
		if err != nil {
			warnLine("[orca-relay] reserve ledger reconcile deferred")
		}
		delay := time.Duration(assignment.ReserveLedgerReconcileMS+int64(random()*60_000)) * time.Millisecond
		time.AfterFunc(delay, run)
	}
	bootedAt := now()
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for range ticker.C {
			if !directory.IsComplete() && now()-bootedAt < assignment.ReserveLedgerReconcileMS {
				continue
			}
			run()
			return
		}
	}()
}

// rejectionFence mirrors cellFlagsApplied?.().rejectionFence ?? true.
func (s *Server) rejectionFence() bool {
	if s.app == nil || s.app.ops.CellFlags == nil {
		return true
	}
	return s.app.ops.CellFlags().Flags.RejectionFence
}

// guardBackground is the Go equivalent of process.on('unhandledRejection'):
// a background panic that is a fenced database rejection is logged and
// swallowed when the switch allows it; anything else is fatal as before.
func (s *Server) guardBackground(name string, work func()) {
	guardWithFence(s.rejectionFence, work)
}

func guardWithFence(fenced func() bool, work func()) {
	defer func() {
		recovered := recover()
		if recovered == nil {
			return
		}
		reason, ok := recovered.(error)
		if !ok {
			reason = fmt.Errorf("%v", recovered)
		}
		if handled := database.HandleRelayUnhandledRejection(reason, fenced()); handled != nil {
			panic(handled)
		}
	}()
	work()
}

func (s *Server) Stop() {
	s.stopTimers()
	s.Store.ResumeAudit.Stop()
	if s.RehomeSwitch != nil {
		s.RehomeSwitch.Stop()
	}
	if s.EdgeEvacuation != nil {
		s.EdgeEvacuation.Stop()
	}
	if s.ShadowSeatPoller != nil {
		s.ShadowSeatPoller.Stop()
	}
}

func randomUUID() string {
	var buffer [16]byte
	if _, err := crand.Read(buffer[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	buffer[6] = (buffer[6] & 0x0f) | 0x40
	buffer[8] = (buffer[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buffer[0:4], buffer[4:6], buffer[6:8], buffer[8:10], buffer[10:16])
}

func warnLine(line string) { log.Print(line) }

func warnJSON(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	log.Print(string(encoded))
}
