package relayapp

// Port of cloud/apps/relay/src/index.ts: process startup, background timers,
// heartbeat, and shutdown.

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/admission"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/controlflags"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/connections"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/edge"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/processlifecycle"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	shutdownSocketGraceMs      = 5_000
	shutdownExitBackstopMs     = 10_000
	shutdownPoolSettleDeadline = 9_000
)

// Run loads the configuration and serves until SIGTERM/SIGINT.
func Run() error {
	cfg, err := config.LoadRelayConfig(nil)
	if err != nil {
		return err
	}
	ctx := context.Background()
	databaseConnection, err := database.OpenRelayDatabaseAtBoot(ctx, database.RelayDatabaseOpenInput{
		DatabaseURL:            cfg.DatabaseURL,
		DataDir:                cfg.DataDir,
		PoolMax:                new(cfg.DatabasePoolMax),
		ApplicationName:        "orca-relay/" + cfg.Role + "/" + cfg.CellID,
		AppliesPostgresSchema:  new(cfg.Role != "cell"),
		RetiresSlowConnections: cfg.Role != "cell",
		ReadTimeoutMarginOverrideMs: func() (int64, bool) {
			if appliedCellFlags != nil {
				if margin := appliedCellFlags().Flags.ReadTimeoutMarginMs; margin != nil {
					return *margin, true
				}
			}
			return 0, false
		},
	}, nil)
	if err != nil {
		return err
	}

	startupAssignments := assignment.NewRelayAssignmentStore(databaseConnection, nil, assignment.RelayAssignmentStoreOptions{})
	if err := admission.ReconcileCellAdmissionAtStartup(ctx, admission.CellAdmissionStartupConfig{
		Role: cfg.Role, Cells: admissionCells(cfg.Cells),
	}, startupAssignments); err != nil {
		_ = databaseConnection.Close()
		return err
	}

	var cellFlagChannel *controlflags.ControlFlagChannel[controlflags.CellFlags]
	if cfg.Role == "cell" {
		cellFlagChannel = controlflags.StartControlFlagChannel(controlflags.ControlFlagChannelInput[controlflags.CellFlags]{
			ObjectName:   controlflags.CellFlagObjectName(cfg.CellID),
			Defaults:     controlflags.CELL_FLAG_DEFAULTS,
			Parse:        controlflags.CellFlagParser(cfg.CellID),
			AppliedEvent: controlflags.CELL_FLAGS_APPLIED_EVENT,
		})
	}
	cellFlags := CellFlagsFunc(nil)
	if cellFlagChannel != nil {
		cellFlags = cellFlagChannel.Applied
		appliedCellFlags = cellFlags
	}
	var edgeControl *edge.EdgeControl
	if cfg.Role == "director" && cfg.Edge != nil {
		edgeControl = edge.StartEdgeControl(edge.StartEdgeControlInput{})
		cfg.Edge.Control = edgeControl.Flags
	}

	server, err := CreateRelayServer(cfg, databaseConnection, ServerOptions{
		CellFlags: cellFlags, CellFlagsConfigured: cellFlagChannel != nil, EdgeControl: edgeControl,
	})
	if err != nil {
		if cellFlagChannel != nil {
			cellFlagChannel.Stop()
		}
		_ = databaseConnection.Close()
		return err
	}

	// Cloud Run sets K_SERVICE; GCE cells and local runs skip the metadata read.
	if os.Getenv("K_SERVICE") != "" {
		go func() {
			if zone, ok := processlifecycle.ReadCloudRunInstanceZone(context.Background()); ok {
				server.Observability.SetInstanceZone(zone)
			}
		}()
		server.Observability.SetTcpCounterReader(func() (observability.SandboxTcpCounters, bool) {
			return observability.ReadSandboxTcpCounters(nil)
		})
	}

	maintenance := admission.RoleOwnsAssignmentMaintenance(cfg.Role)
	var cleanupTimer, assignmentCleanupTimer, inventorySnapshotTimer, migrationInventoryTimer, lockWaitSampleTimer *time.Timer
	if maintenance {
		cleanupTimer = time.AfterFunc(jitteredInterval(30_000), func() {})
		assignmentCleanupTimer = time.AfterFunc(jitteredInterval(30_000), func() {})
		inventorySnapshotTimer = time.AfterFunc(60_000*time.Millisecond, func() {})
		migrationInventoryTimer = time.AfterFunc(5*60_000*time.Millisecond, func() {})
		lockWaitSampleTimer = time.AfterFunc(5_000*time.Millisecond, func() {})
		_ = cleanupTimer
		_ = assignmentCleanupTimer
		_ = inventorySnapshotTimer
		_ = migrationInventoryTimer
		_ = lockWaitSampleTimer
	}
	stopTimers := make(chan struct{})
	go maintenanceLoop(server, cfg, maintenance, stopTimers)
	_ = cleanupTimer
	_ = assignmentCleanupTimer
	_ = inventorySnapshotTimer
	_ = migrationInventoryTimer
	_ = lockWaitSampleTimer

	server.Observability.Start(func() observability.RelayProcessCounts {
		counts := server.runtimeCounts()
		pressure := database.ConsumeRelayDatabasePoolPressure(databaseConnection)
		hold := database.ConsumeRelayCellInventoryHold(databaseConnection)
		return observability.RelayProcessCounts{
			RelayRuntimeCounts:         counts,
			PostgresPoolPressureCounts: pressure,
			CellInventoryHoldCounts:    &hold,
		}
	})

	var regionalWorker *assignment.RegionalRehomeWorker
	if cfg.Role == "director" {
		regionalWorker = assignment.StartRegionalRehomeWorker(assignment.RegionalRehomeWorkerConfig{
			Role:                          cfg.Role,
			RehomeAudience:                optionalString(cfg.RehomeAudience),
			RehomeDirectorServiceAccount:  optionalString(cfg.RehomeDirectorServiceAccount),
			RegionCorrectionCohortPercent: new(int64(cfg.RegionCorrectionCohortPercent)),
		}, server.Assignments, assignment.RegionalRehomeWorkerOptions{
			SafetySnapshot: func() assignment.RegionalRehomeSafetySnapshot {
				snapshot := wholeAssignmentSafety(server)
				return *snapshot
			},
		})
	}
	var heartbeat *cell.CellHeartbeatClient
	if cfg.Role == "cell" {
		var hardCap *int64
		if cfg.ConnectionHardCap != nil {
			value := int64(*cfg.ConnectionHardCap)
			hardCap = &value
		}
		var unobserved *int64
		if cfg.ConnectionUnobservedBound != nil {
			value := int64(*cfg.ConnectionUnobservedBound)
			unobserved = &value
		}
		heartbeat = cell.StartCellHeartbeat(cell.HeartbeatConfig{
			Role: cfg.Role, DirectorURL: cfg.DirectorURL, HeartbeatAudience: cfg.HeartbeatAudience,
			CellID: cfg.CellID, CellURL: cfg.CellURL, Region: &cfg.Region,
			ConnectionHardCap: hardCap, ConnectionUnobservedBound: unobserved,
			RehomeAudience:               cfg.RehomeAudience,
			RehomeDirectorServiceAccount: cfg.RehomeDirectorServiceAccount,
		}, cell.HeartbeatClientOptions{
			Ready: func() (bool, error) { return server.ready(context.Background()), nil },
			ObservedRequests: func() int64 {
				return int64(observability.ObservedRelayRequests(server.runtimeCounts()))
			},
			ConnectionCounts: func() cell.ConnectionCounts {
				counts := server.runtimeCounts()
				snapshot := server.connectionSnapshot()
				result := cell.ConnectionCounts{
					TotalConnections: int64(counts.TotalConnections),
				}
				if snapshot != nil {
					result.TotalConnections = snapshot.PhysicalConnections
					result.InFlightConnections = snapshot.InFlightConnections
					result.ReservedConnectionUnits = snapshot.ReservedConnectionUnits
					result.EnforcedConnectionUnits = snapshot.EnforcedConnectionUnits
					watermark := snapshot.InclusionWatermark
					result.InclusionWatermark = &watermark
				} else {
					if counts.InFlightConnections != nil {
						result.InFlightConnections = int64(*counts.InFlightConnections)
					}
					if counts.ReservedConnectionUnits != nil {
						result.ReservedConnectionUnits = int64(*counts.ReservedConnectionUnits)
					}
					if counts.EnforcedConnectionUnits != nil {
						result.EnforcedConnectionUnits = int64(*counts.EnforcedConnectionUnits)
					} else {
						result.EnforcedConnectionUnits = int64(counts.TotalConnections)
					}
				}
				return result
			},
			RegionalRehomeSafety: func() cell.RegionalRehomeSafetySnapshot {
				snapshot := server.safetySnapshot()
				return cell.RegionalRehomeSafetySnapshot{
					ObservedAt: snapshot.ObservedAt, SQLFailures: int64(snapshot.SQLFailures),
					Reconnects:                      int64(snapshot.Reconnects),
					ControlActivityRecoveryFailures: int64(snapshot.ControlActivityRecoveryFailures),
					DatabasePoolWaiting:             int64(snapshot.DatabasePoolWaiting),
					DatabasePoolWaitersMax:          int64(snapshot.DatabasePoolWaitersMax),
					DatabasePoolWaitMsMax:           snapshot.DatabasePoolWaitMsMax,
				}
			},
		})
	}

	listenAddr := ":" + strconv.Itoa(cfg.Port)
	if cfg.BindHost != "" {
		listenAddr = net.JoinHostPort(cfg.BindHost, strconv.Itoa(cfg.Port))
	}
	listener, err := net.Listen("tcp", listenAddr)
	if err != nil {
		server.Stop()
		if cellFlagChannel != nil {
			cellFlagChannel.Stop()
		}
		if edgeControl != nil {
			edgeControl.Stop()
		}
		_ = databaseConnection.Close()
		return err
	}
	server.Listening.Store(true)
	httpServer := &http.Server{Handler: server.Handler}
	log.Printf("[orca-relay] listening on %s (port %d)", cfg.PublicURL, cfg.Port)
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpServer.Serve(listener) }()

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-signals:
	}
	signal.Stop(signals)
	server.Listening.Store(false)
	shutdownStartedAt := time.Now()
	backstop := time.AfterFunc(shutdownExitBackstopMs*time.Millisecond, func() { os.Exit(0) })
	defer backstop.Stop()
	for _, timer := range []*time.Timer{cleanupTimer, assignmentCleanupTimer, inventorySnapshotTimer, migrationInventoryTimer, lockWaitSampleTimer} {
		if timer != nil {
			timer.Stop()
		}
	}
	close(stopTimers)
	server.Observability.Stop()
	if heartbeat != nil {
		heartbeat.Stop()
	}
	if regionalWorker != nil {
		regionalWorker.Stop()
	}
	if cellFlagChannel != nil {
		cellFlagChannel.Stop()
	}
	if edgeControl != nil {
		edgeControl.Stop()
	}
	server.sessions.Drain(0, 0)
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownSocketGraceMs*time.Millisecond)
	_ = httpServer.Shutdown(shutdownCtx)
	cancel()
	for databasePoolBusy(databaseConnection) && time.Since(shutdownStartedAt) < shutdownPoolSettleDeadline*time.Millisecond {
		time.Sleep(50 * time.Millisecond)
	}
	server.Stop()
	_ = databaseConnection.Close()
	return nil
}

var appliedCellFlags CellFlagsFunc

func (s *Server) ready(ctx context.Context) bool {
	if s.app.ops.Ready == nil {
		return false
	}
	return s.app.ops.Ready(ctx)
}

func (s *Server) runtimeCounts() observability.RelayRuntimeCounts {
	if s.app.ops.RuntimeCounts == nil {
		return observability.RelayRuntimeCounts{}
	}
	return s.app.ops.RuntimeCounts()
}

func (s *Server) connectionSnapshot() *connections.RelayConnectionLedgerSnapshot {
	if s.ledger == nil {
		return nil
	}
	snapshot := s.ledger.Snapshot()
	return &snapshot
}

func (s *Server) safetySnapshot() observability.RegionalRehomeSafetySnapshot {
	if s.app.ops.RegionalRehomeSafetySnapshot == nil {
		return observability.RegionalRehomeSafetySnapshot{}
	}
	return s.app.ops.RegionalRehomeSafetySnapshot()
}

func wholeAssignmentSafety(server *Server) *assignment.RegionalRehomeSafetySnapshot {
	return assignmentSafety(server.safetySnapshot())
}

func maintenanceLoop(server *Server, cfg config.RelayConfig, maintenance bool, stop <-chan struct{}) {
	if !maintenance {
		return
	}
	interval := jitteredInterval(30_000)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	snapshotTicker := time.NewTicker(time.Minute)
	defer snapshotTicker.Stop()
	migrationTicker := time.NewTicker(5 * time.Minute)
	defer migrationTicker.Stop()
	lockTicker := time.NewTicker(5 * time.Second)
	defer lockTicker.Stop()
	sampling := &atomic.Bool{}
	runStep := func(work func() error, message string) {
		server.guardBackground("maintenance", func() {
			processlifecycle.RunRelayBackgroundOperation(work, message, warnLine)
		})
	}
	runTask := func(work func()) {
		server.guardBackground("maintenance", work)
	}
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			runStep(func() error {
				return server.Store.Cleanup(context.Background())
			}, "[orca-relay] credential cleanup failed")
			runTask(func() {
				assignment.RunAssignmentCleanup(context.Background(), server.Assignments, warnLine)
			})
		case <-snapshotTicker.C:
			runStep(func() error {
				snapshot, err := assignment.ReadAssignmentInventorySnapshot(context.Background(), server.database, time.Now().UnixMilli())
				if err != nil {
					return err
				}
				for _, line := range assignment.FormatAssignmentInventorySnapshot(snapshot) {
					log.Print(line)
				}
				return nil
			}, "[orca-relay] inventory snapshot failed")
		case <-migrationTicker.C:
			runStep(func() error {
				inventory, err := assignment.ReadRegisteredMigrationInventory(context.Background(), server.database, time.Now().UnixMilli())
				if err != nil {
					return err
				}
				for _, line := range assignment.FormatRegisteredMigrationInventory(inventory) {
					log.Print(line)
				}
				outcomes, err := assignment.ReadRegionCorrectionOutcomes(context.Background(), server.database, time.Now().UnixMilli())
				if err != nil {
					return err
				}
				warnJSON(map[string]any{
					"event": "orca_relay_region_correction_outcomes", "observedAt": time.Now().UnixMilli(),
					"outcomes": encodeRegionCorrectionOutcomes(outcomes),
				})
				return nil
			}, "[orca-relay] migration inventory failed")
		case <-lockTicker.C:
			if server.database.Dialect() != "postgres" || !sampling.CompareAndSwap(false, true) {
				continue
			}
			runStep(func() error {
				sample, err := database.ReadPostgresLockWaitSample(context.Background(), server.database)
				if err != nil {
					return err
				}
				converted := make(observability.DatabaseLockWaitSample, 0, len(sample))
				for _, row := range sample {
					converted = append(converted, observability.DatabaseLockWaitRow{
						WaiterRole: row.WaiterRole, Table: row.Table,
						HolderRole: row.HolderRole, Waiters: row.Waiters,
					})
				}
				server.Observability.RecordDatabaseLockWaitSample(converted)
				return nil
			}, "[orca-relay] lock wait sample failed")
			sampling.Store(false)
		}
	}
}

func admissionCells(cells []config.RelayCellConfig) []admission.RelayCellConfig {
	converted := make([]admission.RelayCellConfig, len(cells))
	for index, cell := range cells {
		var hardCap *int64
		if cell.ConnectionHardCap != nil {
			value := int64(*cell.ConnectionHardCap)
			hardCap = &value
		}
		var unobserved *int64
		if cell.ConnectionUnobservedBound != nil {
			value := int64(*cell.ConnectionUnobservedBound)
			unobserved = &value
		}
		region := cell.Region
		converted[index] = admission.RelayCellConfig{
			ID: cell.ID, URL: cell.URL, CapacityRequests: int64(cell.CapacityRequests),
			Region: &region, InitiallyEnabled: cell.InitiallyEnabled,
			ConnectionHardCap: hardCap, ConnectionUnobservedBound: unobserved,
		}
	}
	return converted
}

func jitteredInterval(baseMs int64) time.Duration {
	return time.Duration(processlifecycle.JitteredSweepIntervalMs(baseMs, nil)) * time.Millisecond
}

func databasePoolBusy(db database.RelayDatabase) bool {
	pressure := database.ReadRelayDatabasePoolPressure(db)
	return pressure.DatabasePoolWaiting > 0 || pressure.DatabasePoolTotal > pressure.DatabasePoolIdle
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

var _ = relaycontract.RELAY_DEFAULT_REGION
