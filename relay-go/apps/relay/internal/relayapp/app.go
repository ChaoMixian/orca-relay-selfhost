package relayapp

// Port of cloud/apps/relay/src/app.ts: the HTTP surface and middleware.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/reservations"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/edge"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/processlifecycle"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	assignmentRejectionLogWindowMs = 10_000
	// A release holds the row for about one lock timeout, so one second is enough.
	assignmentRowBusyRetryAfterSeconds = 1
	regionCatalogCacheMs               = 30_000
	// Drain pace must fit the roll-step timeout, including its slowest same-cap wave.
	drainPaceWindowMaxMs = 20 * 60 * 1_000
)

type admissionRejectionLogEntry struct {
	Route             string
	Lane              string
	Hinted            bool
	RelayHostID       string
	Reason            string
	RetryAfterSeconds *int64
	Cause             *string
	Cell              *string
	Suppressed        *int64
}

// App is the ported createRelayApp result.
type App struct {
	cfg    appConfig
	rawCfg config.RelayConfig
	ops    *AppOperations

	verifyAdminToken                 func(token string, route string) bool
	verifyReadOnlyAdminToken         func(token string) bool
	verifyRegionalRehomeControlApply func(token string) bool
	verifyRuntimeToken               func(token string) bool
	verifyRegionalRehomeToken        func(token string) bool
	verifyRegionalRehomeRuntimeToken func(token string) bool
	verifyRelayToken                 func(token string) (authn.RelayTokenClaims, bool)
	regionalRehomeFetch              func(ctx context.Context, request *http.Request) (*http.Response, error)
	regionalRehomeIdentityToken      func(ctx context.Context, audience string) (string, error)
	assignmentLeaseKid               string
	publicAssignmentAdmission        *assignment.RelayPublicAssignmentAdmission
	stickyAssignmentAdmission        *assignment.RelayPublicAssignmentAdmission
	drainReturnAdmission             *assignment.RelayDrainReturnAdmission
	drainReturnConcurrency           int64
	rejectionLogWindow               *assignment.AssignmentRejectionLogWindow[admissionRejectionLogEntry]
	cellRoutes                       http.Handler
	regionMu                         sync.Mutex
	regionCatalogCache               []assignment.RelayRegionCatalogEntry
	regionCatalogCacheExpiresAt      int64
	regionCatalogRefresh             chan struct{}
	regionCatalogRefreshResult       []assignment.RelayRegionCatalogEntry
	regionCatalogRefreshErr          error
}

// CreateRelayApp builds the HTTP app exactly as createRelayApp does.
func CreateRelayApp(cfg config.RelayConfig, operations AppOperations) *App {
	app := &App{cfg: configSubset(cfg), rawCfg: cfg, ops: &operations}
	app.verifyAdminToken = authn.CreateAdminTokenVerifier(cfg)
	app.verifyReadOnlyAdminToken = authn.CreateReadOnlyAdminTokenVerifier(cfg)
	app.verifyRegionalRehomeControlApply = authn.CreateRegionalRehomeControlApplyTokenVerifier(cfg)
	app.verifyRuntimeToken = authn.CreateRuntimeTokenVerifier(cfg)
	app.verifyRegionalRehomeToken = authn.CreateRegionalRehomeTokenVerifier(cfg)
	app.verifyRegionalRehomeRuntimeToken = authn.CreateRegionalRehomeRuntimeTokenVerifier(cfg)
	app.verifyRelayToken = authn.CreateRelayTokenVerifier(cfg, operations.RelayJwks)
	app.assignmentLeaseKid = assignment.AssignmentLeaseKeyID(cfg.AssignmentSigningKey)
	app.regionalRehomeFetch = operations.RegionalRehomeFetch
	if app.regionalRehomeFetch == nil {
		app.regionalRehomeFetch = func(ctx context.Context, request *http.Request) (*http.Response, error) {
			return http.DefaultClient.Do(request.WithContext(ctx))
		}
	}
	app.regionalRehomeIdentityToken = operations.RegionalRehomeIdentityToken
	if app.regionalRehomeIdentityToken == nil {
		app.regionalRehomeIdentityToken = func(ctx context.Context, audience string) (string, error) {
			return authn.GoogleMetadataIdentityToken(ctx, audience, nil)
		}
	}

	// Drain returns borrow placement permits and always leave placement one, so
	// placement + sticky still bounds the director's database pool.
	app.drainReturnConcurrency = int64(minInt(cfg.DrainReturnConcurrency, cfg.PublicAssignmentConcurrency-1))
	if app.drainReturnConcurrency < 1 {
		app.drainReturnConcurrency = 1
	}
	retryAfter := int64(cfg.PublicAssignmentRetryAfterSeconds)
	app.publicAssignmentAdmission = assignment.NewRelayPublicAssignmentAdmission(
		assignment.RelayPublicAssignmentAdmissionOptions{
			MaxConcurrent:            int64(cfg.PublicAssignmentConcurrency),
			MaxQueued:                new(int64(cfg.PublicAssignmentQueueMax)),
			WaitMs:                   new(int64(cfg.PublicAssignmentWaitMs)),
			MaxReservedConcurrent:    new(int64(cfg.PublicResolveConcurrency)),
			ReservedWaitMs:           new(int64(cfg.PublicResolveWaitMs)),
			MaxDrainReturnConcurrent: new(app.drainReturnConcurrency),
			MaxDrainReturnQueued:     new(int64(cfg.DrainReturnQueueMax)),
			DrainReturnWaitMs:        new(int64(cfg.DrainReturnWaitMs)),
			DrainReturnMinIntervalMs: new(assignment.DrainReturnMinRetryAfterSeconds * 1_000),
			MinIntervalMs:            retryAfter * 1_000,
			OnRejected: func(reason assignment.AssignmentAdmissionRejection) {
				if operations.RecordAssignmentRejectionReason != nil {
					operations.RecordAssignmentRejectionReason(observability.AssignmentAdmissionLanePlacement, reason)
				}
			},
		},
	)
	app.stickyAssignmentAdmission = assignment.NewRelayPublicAssignmentAdmission(
		assignment.RelayPublicAssignmentAdmissionOptions{
			MaxConcurrent: int64(cfg.PublicStickyConcurrency),
			MaxQueued:     new(int64(cfg.PublicStickyQueueMax)),
			WaitMs:        new(int64(cfg.PublicStickyWaitMs)),
			MinIntervalMs: int64(cfg.PublicStickyRetryAfterSeconds) * 1_000,
			OnRejected: func(reason assignment.AssignmentAdmissionRejection) {
				if operations.RecordAssignmentRejectionReason != nil {
					operations.RecordAssignmentRejectionReason(observability.AssignmentAdmissionLaneSticky, reason)
				}
			},
		},
	)
	app.drainReturnAdmission = assignment.NewRelayDrainReturnAdmission(app.publicAssignmentAdmission,
		assignment.RelayDrainReturnAdmissionOptions{
			MaxConcurrent:        app.drainReturnConcurrency,
			MaxRetryAfterSeconds: int64(cfg.DrainReturnMaxRetryAfterSeconds),
			OnServiceMs: func(durationMs float64) {
				if operations.RecordAdmissionServiceMs != nil {
					operations.RecordAdmissionServiceMs("drain-return", durationMs)
				}
			},
		})
	app.rejectionLogWindow = assignment.NewAssignmentRejectionLogWindow(
		assignment.AssignmentRejectionLogWindowOptions[admissionRejectionLogEntry]{
			WindowMs: assignmentRejectionLogWindowMs,
			OnWindowClosed: func(_ string, suppressed int64, sample admissionRejectionLogEntry) {
				sample.Suppressed = &suppressed
				logAssignmentRejection(sample)
			},
		})

	// The two ported sub-routers keep their own net/http handlers.
	mux := http.NewServeMux()
	seats.RegisterCellSeatFeedRoute(mux, seats.CellSeatFeedRouteConfig{
		Role:                         cfg.Role,
		CellID:                       cfg.CellID,
		RehomeAudience:               cfg.RehomeAudience,
		RehomeDirectorServiceAccount: cfg.RehomeDirectorServiceAccount,
	}, seats.CellSeatFeedRouteInput{
		VerifyRegionalRehomeToken: func(ctx context.Context, token string) (bool, error) {
			return app.verifyRegionalRehomeToken(token), nil
		},
		CellIncarnation: operations.CellIncarnation,
		SeatFeed:        operations.CellSeatFeed,
		IsDraining:      operations.IsDraining,
		RuntimeCounts: func() seats.RuntimeCounts {
			var controls, units int64
			if operations.RuntimeCounts != nil {
				counts := operations.RuntimeCounts()
				controls = int64(counts.Controls + counts.Splices)
				_ = controls
				controls = int64(counts.Controls)
				if counts.EnforcedConnectionUnits != nil {
					units = int64(*counts.EnforcedConnectionUnits)
				}
			}
			return seats.RuntimeCounts{Controls: controls, EnforcedConnectionUnits: units}
		},
		CellFlags:          operations.CellFlags,
		OnReserverPoll:     operations.CellReserverPoll,
		AdmitModeEffective: operations.CellAdmitModeEffective,
		AdmitModeRaw:       operations.CellAdmitModeRaw,
		ReserveCounts:      operations.CellReserveCounts,
		PlacementCeiling:   operations.CellPlacementCeiling,
	})
	reservations.RegisterCellReserveRoutes(mux, reservations.ReserveRouteConfig{
		Role:                         cfg.Role,
		RehomeAudience:               cfg.RehomeAudience,
		RehomeDirectorServiceAccount: cfg.RehomeDirectorServiceAccount,
	}, struct {
		VerifyRegionalRehomeToken func(ctx context.Context, token string) (bool, error)
		Reserve                   func(request reservations.ReserveRequest) []reservations.ReserveOutcome
		Demote                    func(request reservations.DemoteRequest) string
	}{
		VerifyRegionalRehomeToken: func(ctx context.Context, token string) (bool, error) {
			return app.verifyRegionalRehomeToken(token), nil
		},
		Reserve: func(request reservations.ReserveRequest) []reservations.ReserveOutcome {
			if operations.CellReserve == nil {
				outcomes := make([]reservations.ReserveOutcome, len(request.Items))
				for index := range outcomes {
					outcomes[index] = reservations.OffOutcome()
				}
				return outcomes
			}
			return operations.CellReserve(request)
		},
		Demote: func(request reservations.DemoteRequest) string {
			if operations.CellDemote == nil {
				return "off"
			}
			return operations.CellDemote(request)
		},
	})
	app.cellRoutes = mux
	return app
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}

// ServeHTTP applies the app middleware then the route table.
func (a *App) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	path := request.URL.Path
	// Content-Length checks alone miss chunked bodies, which req.json would buffer whole.
	var body []byte
	if _, isReserve := reservations.CELL_RESERVE_ROUTE_PATHS[path]; !isReserve {
		read, tooLarge := readLimitedBody(writer, request, relaycontract.RELAY_PROTOCOL_LIMITS.MaxHTTPBodyBytes)
		if tooLarge {
			writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
			return
		}
		body = read
	}
	if strings.HasPrefix(path, "/v1/admin/") &&
		path != "/v1/admin/cell-heartbeat" &&
		path != "/v1/admin/cell-rehome-status" &&
		// Its own route checks the rehome identity; an admin check first would verify each poll twice.
		path != "/v1/admin/cell-seats" {
		bearer, ok := authn.ReadBearer(request.Header.Get("Authorization"))
		if ok && a.verifyAdminToken(bearer, "") && !a.verifyAdminToken(bearer, path) {
			writeJSON(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
			return
		}
	}
	if _, isReserve := reservations.CELL_RESERVE_ROUTE_PATHS[path]; isReserve {
		a.cellRoutes.ServeHTTP(writer, request)
		return
	}
	if path == "/v1/admin/cell-seats" {
		a.cellRoutes.ServeHTTP(writer, request)
		return
	}
	a.route(writer, request, body)
}

func readLimitedBody(writer http.ResponseWriter, request *http.Request, maximum int64) ([]byte, bool) {
	if request.ContentLength > maximum {
		return nil, true
	}
	reader := io.LimitReader(request.Body, maximum+1)
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, false
	}
	return body, int64(len(body)) > maximum
}

func (a *App) route(writer http.ResponseWriter, request *http.Request, requestBody []byte) {
	path := request.URL.Path
	method := request.Method
	switch {
	case method == http.MethodGet && path == "/health":
		a.health(writer)
	case method == http.MethodGet && path == "/ready":
		a.ready(writer, request)
	case method == http.MethodGet && path == "/v1/regions":
		a.regions(writer, request)
	case method == http.MethodPost && path == "/v1/assign":
		a.assign(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/resolve":
		a.resolve(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/drain":
		a.adminDrain(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/host-idle-rehome":
		a.adminHostIdleRehome(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/host-drain":
		a.adminHostDrain(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/runtime-status":
		a.adminRuntimeStatus(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-heartbeat":
		a.adminCellHeartbeat(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-rehome-status":
		a.adminCellRehomeStatus(writer, request, requestBody)
	case method == http.MethodGet && path == "/v1/admin/regional-rehome-preview":
		a.adminRegionalRehomePreview(writer, request)
	case method == http.MethodPost && path == "/v1/admin/regional-rehome-control":
		a.adminRegionalRehomeControl(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/regional-rehome-trust-probe":
		a.adminRegionalRehomeTrustProbe(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/evacuate":
		a.adminEvacuate(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/migration-complete":
		a.adminMigrationComplete(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/migration-supersede-cell":
		a.adminMigrationSupersedeCell(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/rebalance-dormant":
		a.adminRebalanceDormant(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/admission-selector/apply":
		a.adminAdmissionSelectorApply(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/admission-selector/apply-staging-asia-proof":
		a.adminAdmissionSelectorStagingAsiaProof(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/admission-selector/status":
		a.adminAdmissionSelectorStatus(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/admission-selector/add-migration-cells":
		a.adminAdmissionSelectorAddMigrationCells(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-state":
		a.adminCellState(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-admit-mode":
		a.adminCellAdmitMode(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-adopt-legacy":
		a.adminCellFenceAdoptLegacy(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-commit-legacy-adoption":
		a.adminCellFenceCommitLegacyAdoption(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attest":
		a.adminCellFenceAttest(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attempt-prepare":
		a.adminCellFenceAttemptPrepare(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attempt-start":
		a.adminCellFenceAttemptStart(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attempt-plan":
		a.adminCellFenceAttemptPlan(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attempt-operation":
		a.adminCellFenceAttemptOperation(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attempt-status":
		a.adminCellFenceAttemptStatus(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-fence-attempt-abort":
		a.adminCellFenceAttemptAbort(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/drain-attempt-prepare":
		a.adminDrainAttemptPrepare(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/drain-attempt-send":
		a.adminDrainAttemptSend(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/drain-attempt-receipt":
		a.adminDrainAttemptReceipt(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/drain-attempt-recover-forward":
		a.adminDrainAttemptRecover(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-config":
		a.adminCellConfig(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/evacuate-cell":
		a.adminEvacuateCell(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/evacuation-capacity":
		a.adminEvacuationCapacity(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/evacuation-status":
		a.adminEvacuationStatus(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/host-whereabouts":
		a.adminHostWhereabouts(writer, request, requestBody)
	case method == http.MethodPost && path == "/v1/admin/cell-status":
		a.adminCellStatus(writer, request, requestBody)
	default:
		// Hono's default not-found response.
		writer.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		writer.WriteHeader(http.StatusNotFound)
		_, _ = writer.Write([]byte("404 Not Found"))
	}
}

func (a *App) health(writer http.ResponseWriter) {
	body := map[string]any{
		"ok":                         true,
		"connectionCapacityProtocol": 2,
		"drainPaceWindowMaxMs":       drainPaceWindowMaxMs,
	}
	if a.cfg.Role != "cell" {
		body["capacityReportedCapMin"] = true
	}
	writeJSON(writer, http.StatusOK, body)
}

func (a *App) ready(writer http.ResponseWriter, request *http.Request) {
	ready := false
	if a.ops.Ready != nil {
		ready = a.ops.Ready(request.Context())
	}
	if a.ops.LocalReadiness != nil && a.ops.ReadinessLocal != nil && a.ops.ReadinessLocal() {
		local := a.ops.LocalReadiness()
		if !local.Ready {
			writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": local.Reason})
			return
		}
		if len(local.Failing) == 0 {
			writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
			return
		}
		writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "degraded": true, "dependency": local.Failing})
		return
	}
	if !ready {
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "dependency_unavailable"})
		return
	}
	var dependency []processlifecycle.RelayReadinessDependency
	if a.ops.ReadinessDegradation != nil {
		dependency = a.ops.ReadinessDegradation()
	}
	if len(dependency) == 0 {
		writeJSON(writer, http.StatusOK, map[string]any{"ok": true})
		return
	}
	writeJSON(writer, http.StatusOK, map[string]any{"ok": true, "degraded": true, "dependency": dependency})
}

func (a *App) regions(writer http.ResponseWriter, request *http.Request) {
	if a.cfg.Role == "cell" {
		writeJSON(writer, http.StatusNotFound, map[string]any{"error": "director_only"})
		return
	}
	regions, err := a.regionCatalog(request.Context())
	if err != nil {
		if !database.IsRelayDatabaseTransientError(err) {
			panic(err)
		}
		writer.Header().Set("Retry-After", fmt.Sprint(a.cfg.PublicAssignmentRetryAfterSeconds))
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "region_catalog_temporarily_unavailable"})
		return
	}
	encoded := make([]map[string]any, 0, len(regions))
	for _, region := range regions {
		encoded = append(encoded, map[string]any{"region": region.Region, "probeOrigins": region.ProbeOrigins})
	}
	writeJSON(writer, http.StatusOK, map[string]any{"v": 1, "regions": encoded})
}

func (a *App) regionCatalog(ctx context.Context) ([]assignment.RelayRegionCatalogEntry, error) {
	now := time.Now().UnixMilli()
	a.regionMu.Lock()
	if a.regionCatalogCache != nil && a.regionCatalogCacheExpiresAt > now {
		value := a.regionCatalogCache
		a.regionMu.Unlock()
		return value, nil
	}
	if a.regionCatalogRefresh != nil {
		wait := a.regionCatalogRefresh
		a.regionMu.Unlock()
		<-wait
		a.regionMu.Lock()
		value, err := a.regionCatalogRefreshResult, a.regionCatalogRefreshErr
		a.regionMu.Unlock()
		return value, err
	}
	a.regionCatalogRefresh = make(chan struct{})
	a.regionMu.Unlock()
	value, err := a.ops.Assignments.RegionCatalog(ctx)
	a.regionMu.Lock()
	if err == nil {
		a.regionCatalogCache = value
		a.regionCatalogCacheExpiresAt = time.Now().UnixMilli() + regionCatalogCacheMs
	}
	a.regionCatalogRefreshResult = value
	a.regionCatalogRefreshErr = err
	close(a.regionCatalogRefresh)
	a.regionCatalogRefresh = nil
	a.regionMu.Unlock()
	return value, err
}

func writeJSON(writer http.ResponseWriter, status int, body any) {
	encoded, err := json.Marshal(body)
	if err != nil {
		http.Error(writer, "internal server error", http.StatusInternalServerError)
		return
	}
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_, _ = writer.Write(encoded)
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]any{"error": message})
}

func (a *App) rejectPublicAssignment(writer http.ResponseWriter) {
	writer.Header().Set("Retry-After", fmt.Sprint(a.cfg.PublicAssignmentRetryAfterSeconds))
	writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignments_temporarily_unavailable"})
}

func (a *App) rejectStickyAssignment(writer http.ResponseWriter) {
	writer.Header().Set("Retry-After", fmt.Sprint(a.cfg.PublicStickyRetryAfterSeconds))
	writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignments_temporarily_unavailable"})
}

func (a *App) recordAdmission(outcome observability.AssignmentAdmissionOutcome) {
	if a.ops.RecordAssignmentAdmission != nil {
		a.ops.RecordAssignmentAdmission(outcome)
	}
}

func (a *App) recordUnavailable(cause observability.AssignmentUnavailableCause) {
	if a.ops.RecordAssignmentUnavailable != nil {
		a.ops.RecordAssignmentUnavailable(cause)
	}
}

func (a *App) recordSelection(input observability.RegionSelectionInput) {
	if a.ops.RecordRegionSelection != nil {
		a.ops.RecordRegionSelection(input)
	}
}

func (a *App) logAdmissionRejection(input admissionRejectionLogEntry) {
	if input.Reason == "" {
		return
	}
	key := input.Route + ":" + input.Lane + ":" + input.Reason
	if !a.rejectionLogWindow.Admit(key, input) {
		return
	}
	logAssignmentRejection(input)
}

func logAssignmentRejection(input admissionRejectionLogEntry) {
	var builder strings.Builder
	builder.WriteString("[orca-relay] assignment rejected route=")
	builder.WriteString(input.Route)
	builder.WriteString(" lane=")
	builder.WriteString(input.Lane)
	builder.WriteString(" hinted=")
	builder.WriteString(fmt.Sprint(input.Hinted))
	builder.WriteString(" reason=")
	builder.WriteString(input.Reason)
	builder.WriteString(" host=")
	builder.WriteString(observability.RelayHostLogDigest(input.RelayHostID))
	if input.RetryAfterSeconds != nil {
		builder.WriteString(" retryAfter=")
		builder.WriteString(fmt.Sprint(*input.RetryAfterSeconds))
	}
	if input.Cause != nil {
		builder.WriteString(" cause=")
		builder.WriteString(*input.Cause)
	}
	if input.Cell != nil {
		builder.WriteString(" cell=")
		builder.WriteString(*input.Cell)
	}
	if input.Suppressed != nil {
		builder.WriteString(" suppressed=")
		builder.WriteString(fmt.Sprint(*input.Suppressed))
	}
	warnLine(builder.String())
}

// signLease mints the assignment lease exactly as signLease does.
func (a *App) signLease(subject string, assignmentValue assignment.RelayAssignment, relayHostID string) (string, error) {
	claims := jwt.MapClaims{
		"purpose":         "cell-assignment",
		"cellId":          assignmentValue.CellID,
		"cellUrl":         assignmentValue.CellURL,
		"assignmentEpoch": assignmentValue.AssignmentEpoch,
		"relayHostId":     relayHostID,
		"iss":             a.cfg.PublicURL,
		"aud":             assignment.AssignmentLeaseAudience,
		"sub":             subject,
		"iat":             time.Now().Unix(),
		"exp":             time.Now().Add(5 * time.Minute).Unix(),
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	token.Header["kid"] = a.assignmentLeaseKid
	return token.SignedString(a.cfg.AssignmentSigningKey)
}

func edgeIdentity(identity assignment.AssignmentIdentity) edge.Identity {
	return edge.Identity{UserID: identity.UserID, RelayHostID: identity.RelayHostID}
}

func assignmentFromEdge(value *edge.RelayAssignment) *assignment.RelayAssignment {
	if value == nil {
		return nil
	}
	return &assignment.RelayAssignment{
		UserID: value.UserID, RelayHostID: value.RelayHostID,
		CellID: value.CellID, CellURL: value.CellURL,
		AssignmentEpoch: value.AssignmentEpoch, LeaseExpiresAt: value.LeaseExpiresAt,
		Region: value.Region,
	}
}

func edgeAssignmentFromAssignment(value assignment.RelayAssignment) *edge.RelayAssignment {
	return &edge.RelayAssignment{
		UserID: value.UserID, RelayHostID: value.RelayHostID,
		CellID: value.CellID, CellURL: value.CellURL,
		AssignmentEpoch: value.AssignmentEpoch, LeaseExpiresAt: value.LeaseExpiresAt,
		Region: value.Region,
	}
}

func assignmentErrorCause(err error) (string, bool) {
	if err == nil {
		return "", false
	}
	for _, message := range []string{
		"relay_capacity_exhausted",
		"relay_connection_headroom_exhausted",
		"relay_home_cell_unavailable",
		"relay_assignment_row_busy",
	} {
		if err.Error() == message {
			return message, true
		}
	}
	return "", false
}

func isRelayAssignmentUnavailableError(err error) bool {
	_, ok := assignmentErrorCause(err)
	return ok
}

func homeCellRejectionDetail(err error) (cause *string, cell *string) {
	var homeCell *assignment.RelayHomeCellUnavailableError
	if errors.As(err, &homeCell) {
		value := string(homeCell.UnavailableCause)
		cellValue := homeCell.CellID
		return &value, &cellValue
	}
	return nil, nil
}

func operationError(err error) string {
	if err == nil {
		return "operation_failed"
	}
	return err.Error()
}

func (a *App) assign(writer http.ResponseWriter, request *http.Request, body []byte) {
	if a.cfg.Role == "cell" {
		writeJSON(writer, http.StatusNotFound, map[string]any{"error": "director_only"})
		return
	}
	if !a.cfg.PublicAssignmentsEnabled {
		a.recordUnavailable(observability.AssignmentUnavailableDisabled)
		a.rejectPublicAssignment(writer)
		return
	}
	bearer, ok := authn.ReadBearer(request.Header.Get("Authorization"))
	if !ok {
		writeJSON(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	claims, valid := a.verifyRelayToken(bearer)
	if !valid {
		writeJSON(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	if request.ContentLength > 4*1024 {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	parsed, err := relaycontract.ParseAssignmentRequest(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	if parsed.RelayHostID != claims.RelayHostID {
		writeJSON(writer, http.StatusForbidden, map[string]any{"error": "host_identity_mismatch"})
		return
	}
	identity := assignment.AssignmentIdentity{UserID: claims.Sub, RelayHostID: claims.RelayHostID}
	reconnect := parsed.Reconnect != nil && *parsed.Reconnect
	var requestedRegion *relaycontract.RelayRegion
	if parsed.RegionCorrection == nil || parsed.RegionCorrection.Action != relaycontract.RegionCorrectionActionReport {
		requestedRegion = parsed.PreferredRegion
	}
	targetRegion := relaycontract.RELAY_DEFAULT_REGION
	if a.cfg.RegionalPlacementEnabled && requestedRegion != nil {
		targetRegion = *requestedRegion
	}
	if a.ops.RecordRegionRequest != nil {
		a.ops.RecordRegionRequest(requestedRegion)
	}
	recordSelection := func(value assignment.RelayAssignment, placed bool) {
		selected := value.Region
		a.recordSelection(observability.RegionSelectionInput{
			TargetRegion:   targetRegion,
			SelectedRegion: selected,
			Fallback:       placed && (selected == nil || *selected != targetRegion),
		})
	}
	leftEdge := false
	signAssignment := func(value assignment.RelayAssignment) (string, error) {
		if leftEdge && value.CellID != edge.EDGE_CELL_ID {
			leftEdge = false
			if a.ops.EdgeAssignments != nil {
				_, _ = a.ops.EdgeAssignments.FenceAway(request.Context(), edgeIdentity(identity), value.CellID, value.AssignmentEpoch)
			}
		}
		return a.signLease(identity.UserID, value, identity.RelayHostID)
	}
	// Relay edge: a host in the cohort is moved (or kept) there before any other lane.
	edgeAssignments := a.ops.EdgeAssignments
	toEdge := edgeAssignments != nil && edgeAssignments.Ready() &&
		(parsed.RegionCorrection == nil || parsed.RegionCorrection.Action != relaycontract.RegionCorrectionActionReport) &&
		edge.InEdgeCohort(&edgeAssignments.Config, claims.RelayHostID, edge.EdgeRequestedRegion(requestedRegion), &claims.Sub)
	if edgeAssignments != nil && edgeAssignments.Pushes() && !toEdge &&
		edge.MayBeOnEdge(&edgeAssignments.Config, claims.RelayHostID, &claims.Sub) {
		left, err := edgeAssignments.LeaveEdge(request.Context(), edgeIdentity(identity))
		if err != nil {
			var busy *edge.EdgeMoveBusyError
			if !errors.As(err, &busy) && !database.IsRelayDatabaseTransientError(err) {
				panic(err)
			}
			a.logAdmissionRejection(admissionRejectionLogEntry{
				Route: "assign", Lane: "none", Hinted: reconnect,
				RelayHostID: claims.RelayHostID, Reason: operationError(err),
			})
			writer.Header().Set("Retry-After", fmt.Sprint(edge.EDGE_MOVE_BUSY_RETRY_AFTER_SECONDS))
			writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignment_temporarily_unavailable"})
			return
		}
		leftEdge = left
	}
	if edgeAssignments != nil && toEdge {
		floor := int64(0)
		if a.ops.ReservePlacement != nil {
			floor = a.ops.ReservePlacement.RowEpochFloor(identity)
		}
		if a.ops.ShadowSeats != nil {
			shadowFloor := edge.MapEpochFloor(newDirectoryAdapter(a.ops.ShadowSeats), edgeIdentity(identity), time.Now().UnixMilli())
			if shadowFloor > floor {
				floor = shadowFloor
			}
		}
		moved, err := edgeAssignments.MoveToEdge(request.Context(), edgeIdentity(identity), floor, requestedRegion)
		if err != nil {
			var deferred *edge.EdgeMoveDeferredError
			if errors.As(err, &deferred) {
				warnJSON(map[string]any{"event": "orca_relay_edge_move_deferred", "reason": deferred.Reason})
				moved = nil
			} else {
				var busy *edge.EdgeMoveBusyError
				if !errors.As(err, &busy) && !database.IsRelayDatabaseTransientError(err) {
					panic(err)
				}
				a.logAdmissionRejection(admissionRejectionLogEntry{
					Route: "assign", Lane: "none", Hinted: reconnect,
					RelayHostID: claims.RelayHostID, Reason: operationError(err),
				})
				writer.Header().Set("Retry-After", fmt.Sprint(edge.EDGE_MOVE_BUSY_RETRY_AFTER_SECONDS))
				writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignment_temporarily_unavailable"})
				return
			}
		}
		if moved != nil {
			converted := *assignmentFromEdge(moved)
			if a.ops.ReservePlacement != nil {
				a.ops.ReservePlacement.RaiseEpochFloor(identity, converted.AssignmentEpoch)
			}
			lease, err := signAssignment(converted)
			if err != nil {
				panic(err)
			}
			writeJSON(writer, http.StatusOK, map[string]any{
				"v": 1, "cellUrl": converted.CellURL, "assignmentEpoch": converted.AssignmentEpoch, "lease": lease,
			})
			return
		}
	}
	// Step 5: switched-on cells answer from the map; anything else keeps today's path below.
	var step5 assignment.AssignOptions
	if a.ops.ReservePlacement != nil && (parsed.RegionCorrection == nil || parsed.RegionCorrection.Action != relaycontract.RegionCorrectionActionReport) {
		plan, err := a.ops.ReservePlacement.Plan(request.Context(), identity, assignment.ReservePlanRequest{
			Reconnect: reconnect, Region: targetRegion,
			RegionCorrection: parsed.RegionCorrection != nil,
			Preferred:        a.cfg.RegionalPlacementEnabled && requestedRegion != nil,
		})
		if err != nil {
			var pace *assignment.ReservePaceError
			if !errors.As(err, &pace) {
				panic(err)
			}
			reason := "paced"
			if pace.Drained {
				reason = "paced-drained"
			}
			plan = assignment.ReservePlan{Kind: "retry", RetryAfterSeconds: pace.RetryAfterSeconds, Reason: reason}
		}
		if plan.Kind == "answer" && plan.Assignment != nil {
			lane := observability.AssignmentAdmissionPlacement
			if plan.Lane == "sticky" {
				lane = observability.AssignmentAdmissionSticky
			}
			a.recordAdmission(lane)
			recordSelection(*plan.Assignment, plan.Lane != "sticky")
			lease, err := signAssignment(*plan.Assignment)
			if err != nil {
				panic(err)
			}
			writeJSON(writer, http.StatusOK, map[string]any{
				"v": 1, "cellUrl": plan.Assignment.CellURL,
				"assignmentEpoch": plan.Assignment.AssignmentEpoch, "lease": lease,
			})
			return
		}
		if plan.Kind == "retry" {
			a.recordSelection(observability.RegionSelectionInput{TargetRegion: targetRegion, Fallback: false})
			a.recordUnavailable(reserveRetryCause(plan.Reason))
			writer.Header().Set("Retry-After", fmt.Sprint(plan.RetryAfterSeconds))
			writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignment_temporarily_unavailable"})
			return
		}
		step5 = assignment.AssignOptions{
			EpochFloor: plan.EpochFloor, PlaceFresh: plan.PlaceFresh,
			RegionReserve: plan.RegionReserve, ReserveSpill: plan.ReserveSpill,
		}
	}
	var admissionLease *assignment.AssignmentAdmissionLease
	lane := observability.AssignmentAdmissionLanePlacement
	if reconnect {
		var rejection assignment.AssignmentAdmissionRejection
		queuedAt := time.Now()
		stickySlot, _ := a.stickyAssignmentAdmission.Acquire(request.Context(), claims.RelayHostID, func(reason assignment.AssignmentAdmissionRejection) {
			rejection = reason
		})
		if stickySlot == nil {
			a.recordAdmission(observability.AssignmentAdmissionStickyRejected)
			a.recordUnavailable(observability.AssignmentUnavailableStickyLane)
			a.logAdmissionRejection(admissionRejectionLogEntry{
				Route: "assign", Lane: "sticky", Hinted: true,
				RelayHostID: claims.RelayHostID, Reason: string(rejection),
			})
			a.rejectStickyAssignment(writer)
			return
		}
		fastLane := a.timeStickySlot(stickySlot, float64(time.Since(queuedAt).Microseconds())/1000)
		verified, err := fastLane.measureResolve(func(ctx context.Context) (assignment.ResolvedRelayAssignment, error) {
			value, err := a.ops.Assignments.Resolve(ctx, identity, true)
			if value == nil {
				return assignment.ResolvedRelayAssignment{}, err
			}
			return *value, err
		})
		if err != nil {
			fastLane.release()
			a.recordAdmission(observability.AssignmentAdmissionStickyRejected)
			if database.IsRelayDatabaseTransientError(err) {
				a.logAdmissionRejection(admissionRejectionLogEntry{
					Route: "assign-verify", Lane: "none", Hinted: true,
					RelayHostID: claims.RelayHostID, Reason: operationError(err),
				})
				a.recordUnavailable(observability.AssignmentUnavailableStickyVerifyDatabase)
				a.rejectStickyAssignment(writer)
				return
			}
			panic(err)
		}
		verifiedPtr := &verified
		if err == nil && verified.CellID == "" {
			verifiedPtr = nil
		}
		var verifyAnswer *seats.ShadowCompareDatabaseAnswer
		if verifiedPtr != nil {
			verifyAnswer = &seats.ShadowCompareDatabaseAnswer{CellID: verifiedPtr.CellID, AssignmentEpoch: verifiedPtr.AssignmentEpoch}
		}
		a.compareShadowSeats(seats.ShadowCompareStickyVerify, identity, verifyAnswer)
		if err == nil && verifiedPtr != nil && verified.HomeCellRollIsolated && a.drainReturnConcurrency > 0 {
			fastLane.release()
			lane = observability.AssignmentAdmissionLaneDrainReturn
			grant := a.drainReturnAdmission.Acquire(request.Context(), claims.RelayHostID)
			if grant.Kind == "deferred" {
				a.recordAdmission(observability.AssignmentAdmissionDrainReturnDeferred)
				if a.ops.RecordAssignmentRejectionReason != nil {
					a.ops.RecordAssignmentRejectionReason(observability.AssignmentAdmissionLaneDrainReturn, grant.Reason)
				}
				if a.ops.RecordDrainReturnRetryAfter != nil {
					a.ops.RecordDrainReturnRetryAfter(float64(grant.RetryAfterSeconds))
				}
				a.recordUnavailable(observability.AssignmentUnavailableDrainReturnDeferred)
				retry := grant.RetryAfterSeconds
				reason := string(grant.Reason)
				a.logAdmissionRejection(admissionRejectionLogEntry{
					Route: "assign", Lane: string(lane), Hinted: true,
					RelayHostID: claims.RelayHostID, Reason: reason, RetryAfterSeconds: &retry,
				})
				writer.Header().Set("Retry-After", fmt.Sprint(grant.RetryAfterSeconds))
				writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignments_temporarily_unavailable"})
				return
			}
			admissionLease = grant.Lease
			a.recordAdmission(observability.AssignmentAdmissionDrainReturn)
		} else if err == nil && verifiedPtr != nil {
			lane = observability.AssignmentAdmissionLaneSticky
			admissionLease = fastLane.lease
			a.recordAdmission(observability.AssignmentAdmissionSticky)
		} else {
			fastLane.release()
		}
	}
	if admissionLease == nil {
		var rejection assignment.AssignmentAdmissionRejection
		lease, _ := a.publicAssignmentAdmission.Acquire(request.Context(), claims.RelayHostID, func(reason assignment.AssignmentAdmissionRejection) {
			rejection = reason
		})
		if lease == nil {
			a.recordAdmission(observability.AssignmentAdmissionPlacementRejected)
			a.logAdmissionRejection(admissionRejectionLogEntry{
				Route: "assign", Lane: "placement", Hinted: reconnect,
				RelayHostID: claims.RelayHostID, Reason: string(rejection),
			})
			a.recordUnavailable(observability.AssignmentUnavailablePlacementLane)
			a.rejectPublicAssignment(writer)
			return
		}
		a.recordAdmission(observability.AssignmentAdmissionPlacement)
		admissionLease = lease
	}
	defer admissionLease.Release()

	var assigned assignment.AssignedRelayAssignment
	var regionCorrection *relaycontract.RegionCorrectionResponse
	if parsed.RegionCorrection != nil && parsed.RegionCorrection.Action == relaycontract.RegionCorrectionActionReport {
		current, err := a.ops.Assignments.Resolve(request.Context(), identity, false)
		if err != nil {
			a.finishAssignError(writer, request, err, lane, reconnect, claims.RelayHostID, targetRegion)
			return
		}
		if current == nil {
			writeJSON(writer, http.StatusConflict, map[string]any{"error": "assignment_not_found"})
			return
		}
		assigned = assignment.AssignedRelayAssignment{RelayAssignment: current.RelayAssignment}
	} else {
		value, err := a.ops.Assignments.Assign(request.Context(), identity, requestedRegion,
			func() *relaycontract.RelayRegion {
				if requestedRegion != nil {
					target := targetRegion
					return &target
				}
				return nil
			}(), "", withHostRequested(step5))
		if err != nil {
			if a.finishAssignError(writer, request, err, lane, reconnect, claims.RelayHostID, targetRegion) {
				return
			}
		}
		assigned = value
	}
	if parsed.RegionCorrection != nil {
		correction := *parsed.RegionCorrection
		response, err := a.ops.Assignments.ExchangeRegionCorrection(request.Context(), identity, correction, assigned.AssignmentEpoch)
		if err != nil {
			if correction.Action == relaycontract.RegionCorrectionActionReport {
				a.finishAssignError(writer, request, err, lane, reconnect, claims.RelayHostID, targetRegion)
				return
			}
			warnJSON(map[string]any{"event": "orca_relay_region_window_unavailable"})
		} else {
			regionCorrection = &response
		}
	}
	recordSelection(assigned.RelayAssignment, assigned.Placed)
	if reconnect {
		warnLine(fmt.Sprintf("[orca-relay] assignment granted lane=%s hinted=true host=%s cell=%s",
			lane, observability.RelayHostLogDigest(claims.RelayHostID), assigned.CellID))
	}
	lease, err := signAssignment(assigned.RelayAssignment)
	if err != nil {
		panic(err)
	}
	response := map[string]any{
		"v": 1, "cellUrl": assigned.CellURL,
		"assignmentEpoch": assigned.AssignmentEpoch, "lease": lease,
	}
	if regionCorrection != nil {
		response["regionCorrection"] = encodeRegionCorrection(*regionCorrection)
	}
	writeJSON(writer, http.StatusOK, response)
}

func withHostRequested(options assignment.AssignOptions) assignment.AssignOptions {
	options.HostRequested = true
	return options
}

// finishAssignError mirrors the assign catch block. It reports whether a
// response was written.
func (a *App) finishAssignError(
	writer http.ResponseWriter,
	request *http.Request,
	err error,
	lane observability.AssignmentAdmissionLane,
	hinted bool,
	relayHostID string,
	targetRegion relaycontract.RelayRegion,
) bool {
	var pace *assignment.ReservePaceError
	if errors.As(err, &pace) {
		a.recordSelection(observability.RegionSelectionInput{TargetRegion: targetRegion, Fallback: false})
		cause := observability.AssignmentUnavailableReservePaced
		if pace.Drained {
			cause = observability.AssignmentUnavailableReservePacedDrained
		}
		a.recordUnavailable(cause)
		writer.Header().Set("Retry-After", fmt.Sprint(pace.RetryAfterSeconds))
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignment_temporarily_unavailable"})
		return true
	}
	var rowBusy *assignment.RelayAssignmentRowBusyError
	if errors.As(err, &rowBusy) {
		a.logAdmissionRejection(admissionRejectionLogEntry{
			Route: "assign", Lane: string(lane), Hinted: hinted,
			RelayHostID: relayHostID, Reason: operationError(err),
		})
		writer.Header().Set("Retry-After", fmt.Sprint(assignmentRowBusyRetryAfterSeconds))
		a.recordUnavailable(observability.AssignmentUnavailableRelayAssignmentRowBusy)
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": "assignment_row_busy"})
		return true
	}
	if isRelayAssignmentUnavailableError(err) || database.IsRelayDatabaseTransientError(err) {
		cause, cell := homeCellRejectionDetail(err)
		a.logAdmissionRejection(admissionRejectionLogEntry{
			Route: "assign", Lane: string(lane), Hinted: hinted,
			RelayHostID: relayHostID, Reason: operationError(err), Cause: cause, Cell: cell,
		})
	}
	if cause, ok := assignmentErrorCause(err); ok {
		if lane == observability.AssignmentAdmissionLanePlacement {
			a.recordSelection(observability.RegionSelectionInput{TargetRegion: targetRegion, Fallback: false})
		}
		a.recordUnavailable(observability.AssignmentUnavailableCause(cause))
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": operationError(err)})
		return true
	}
	if database.IsRelayDatabaseTransientError(err) {
		a.recordUnavailable(observability.AssignmentUnavailableDatabase)
		if lane == observability.AssignmentAdmissionLanePlacement {
			a.rejectPublicAssignment(writer)
		} else {
			a.rejectStickyAssignment(writer)
		}
		return true
	}
	panic(err)
}

func reserveRetryCause(reason string) observability.AssignmentUnavailableCause {
	switch reason {
	case "map-incomplete":
		return observability.AssignmentUnavailableReserveMapIncomplete
	case "database":
		return observability.AssignmentUnavailableReserveDatabase
	case "paced-drained":
		return observability.AssignmentUnavailableReservePacedDrained
	default:
		return observability.AssignmentUnavailableReservePaced
	}
}

func (a *App) resolve(writer http.ResponseWriter, request *http.Request, body []byte) {
	if a.cfg.Role == "cell" {
		writeJSON(writer, http.StatusNotFound, map[string]any{"error": "director_only"})
		return
	}
	if !a.cfg.PublicAssignmentsEnabled {
		a.rejectPublicAssignment(writer)
		return
	}
	if request.ContentLength > relaycontract.RELAY_PROTOCOL_LIMITS.MaxHTTPBodyBytes {
		writeJSON(writer, http.StatusRequestEntityTooLarge, map[string]any{"error": "request_too_large"})
		return
	}
	parsed, err := relaycontract.ParseResolveRequest(body)
	if err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]any{"error": "invalid_request"})
		return
	}
	var rejection assignment.AssignmentAdmissionRejection
	lease, _ := a.publicAssignmentAdmission.AcquireReserved(request.Context(), parsed.RelayHostID, func(reason assignment.AssignmentAdmissionRejection) {
		rejection = reason
	})
	if lease == nil {
		a.logAdmissionRejection(admissionRejectionLogEntry{
			Route: "resolve", Lane: "placement", Hinted: false,
			RelayHostID: parsed.RelayHostID, Reason: string(rejection),
		})
		a.rejectPublicAssignment(writer)
		return
	}
	defer lease.Release()
	resolved, err := a.ops.Store.ResolveResume(request.Context(), parsed.RelayHostID, parsed.ResumeToken)
	if err != nil {
		a.finishResolveError(writer, err, parsed.RelayHostID)
		return
	}
	if resolved == nil {
		writeJSON(writer, http.StatusUnauthorized, map[string]any{"error": "invalid_credential"})
		return
	}
	identity := assignment.AssignmentIdentity{UserID: resolved.UserID, RelayHostID: parsed.RelayHostID}
	edgeAssignments := a.ops.EdgeAssignments
	if edgeAssignments != nil && edge.MayBeOnEdge(&edgeAssignments.Config, identity.RelayHostID, &identity.UserID) {
		onEdge, err := edgeAssignments.EdgeAssignment(request.Context(), edgeIdentity(identity))
		if err != nil {
			a.finishResolveError(writer, err, parsed.RelayHostID)
			return
		}
		if onEdge != nil {
			writeJSON(writer, http.StatusOK, map[string]any{
				"v": 1, "cellUrl": onEdge.CellURL,
				"assignmentEpoch": onEdge.AssignmentEpoch,
				"leaseExpiresAt":  onEdge.LeaseExpiresAt,
			})
			return
		}
	}
	resolvedAssignment, err := a.ops.Assignments.Resolve(request.Context(), identity, false)
	if err != nil {
		a.finishResolveError(writer, err, parsed.RelayHostID)
		return
	}
	var shadowAnswer *seats.ShadowCompareDatabaseAnswer
	if resolvedAssignment != nil {
		shadowAnswer = &seats.ShadowCompareDatabaseAnswer{
			CellID: resolvedAssignment.CellID, AssignmentEpoch: resolvedAssignment.AssignmentEpoch,
		}
	}
	a.compareShadowSeats(seats.ShadowCompareResolve, identity, shadowAnswer)
	var final assignment.RelayAssignment
	if resolvedAssignment != nil {
		final = resolvedAssignment.RelayAssignment
	} else {
		assigned, err := a.ops.Assignments.Assign(request.Context(), identity, nil, nil, "", assignment.AssignOptions{})
		if err != nil {
			a.finishResolveError(writer, err, parsed.RelayHostID)
			return
		}
		final = assigned.RelayAssignment
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"v": 1, "cellUrl": final.CellURL,
		"assignmentEpoch": final.AssignmentEpoch,
		"leaseExpiresAt":  final.LeaseExpiresAt,
	})
}

func (a *App) finishResolveError(writer http.ResponseWriter, err error, relayHostID string) {
	if isRelayAssignmentUnavailableError(err) || database.IsRelayDatabaseTransientError(err) {
		cause, cell := homeCellRejectionDetail(err)
		a.logAdmissionRejection(admissionRejectionLogEntry{
			Route: "resolve", Lane: "none", Hinted: false,
			RelayHostID: relayHostID, Reason: operationError(err), Cause: cause, Cell: cell,
		})
	}
	if isRelayAssignmentUnavailableError(err) {
		var rowBusy *assignment.RelayAssignmentRowBusyError
		if errors.As(err, &rowBusy) {
			writer.Header().Set("Retry-After", fmt.Sprint(assignmentRowBusyRetryAfterSeconds))
		}
		writeJSON(writer, http.StatusServiceUnavailable, map[string]any{"error": operationError(err)})
		return
	}
	if database.IsRelayDatabaseTransientError(err) {
		a.rejectPublicAssignment(writer)
		return
	}
	panic(err)
}

func (a *App) compareShadowSeats(route seats.ShadowCompareRoute, identity assignment.AssignmentIdentity, answer *seats.ShadowCompareDatabaseAnswer) {
	if a.ops.CompareShadowSeats == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			reason := "unknown"
			if errValue, ok := recovered.(error); ok {
				reason = errValue.Error()
			}
			warnJSON(map[string]any{"event": "orca_relay_shadow_compare_failed", "route": route, "reason": reason})
		}
	}()
	a.ops.CompareShadowSeats(route, identity, answer)
}

// stickyLane tracks one sticky slot's hold and statement timing.
type stickyLane struct {
	lease      *assignment.AssignmentAdmissionLease
	statements *database.StickySlotStatements
	startedAt  time.Time
	queueWait  float64
	released   bool
	app        *App
}

func (a *App) timeStickySlot(lease *assignment.AssignmentAdmissionLease, queueWaitMs float64) *stickyLane {
	return &stickyLane{lease: lease, statements: database.NewStickySlotStatements(), startedAt: time.Now(), queueWait: queueWaitMs, app: a}
}

func (lane *stickyLane) measureResolve(work func(ctx context.Context) (assignment.ResolvedRelayAssignment, error)) (assignment.ResolvedRelayAssignment, error) {
	var value assignment.ResolvedRelayAssignment
	err := database.RunInStickySlot(context.Background(), lane.statements, func(ctx context.Context) error {
		result, err := work(ctx)
		value = result
		return err
	})
	return value, err
}

func (lane *stickyLane) release() {
	if lane.released {
		return
	}
	lane.released = true
	elapsed := float64(time.Since(lane.startedAt).Microseconds()) / 1000
	if lane.app.ops.RecordAdmissionServiceMs != nil {
		lane.app.ops.RecordAdmissionServiceMs("sticky", elapsed)
	}
	if lane.app.ops.RecordStickySlot != nil {
		totals := lane.statements.Close()
		lane.app.ops.RecordStickySlot(database.StickySlotSample{
			QueueWaitMs:             lane.queueWait,
			PoolWaitMs:              totals.PoolWaitMs,
			SQLMs:                   totals.SQLMs,
			Statements:              totals.Statements,
			StatementMsByConnection: totals.StatementMsByConnection,
		})
	}
	lane.lease.Release()
}
