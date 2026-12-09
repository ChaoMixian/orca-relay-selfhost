package processlifecycle

// Port of cloud/apps/relay/src/process-lifecycle/relay-readiness.ts.

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
)

// RelayReadinessFailure is a safe failure reason emitted to logs.
type RelayReadinessFailure string

const (
	RelayReadinessFailureJwksFetchFailed RelayReadinessFailure = "jwks_fetch_failed"
	RelayReadinessFailureJwksHTTPFailed  RelayReadinessFailure = "jwks_http_failed"
	RelayReadinessFailureJwksTimedOut    RelayReadinessFailure = "jwks_timed_out"
	RelayReadinessFailureSQLFailed       RelayReadinessFailure = "sql_failed"
)

// RelayReadinessDependency names a readiness dependency.
type RelayReadinessDependency string

const (
	RelayReadinessDependencyJwks RelayReadinessDependency = "jwks"
	RelayReadinessDependencySQL  RelayReadinessDependency = "sql"
)

// RelayReadinessObservation is one poll's readiness result.
type RelayReadinessObservation struct {
	Ready   bool                   `json:"ready"`
	Failure *RelayReadinessFailure `json:"failure,omitempty"`
	// Both dependencies are probed every poll, so both can fail in the same one.
	Failures             []RelayReadinessFailure    `json:"failures,omitempty"`
	Degraded             bool                       `json:"degraded,omitempty"`
	DegradedDependencies []RelayReadinessDependency `json:"degradedDependencies,omitempty"`
	JwksLatencyMs        int64                      `json:"jwksLatencyMs"`
	SqlLatencyMs         int64                      `json:"sqlLatencyMs"`
	TotalLatencyMs       int64                      `json:"totalLatencyMs"`
}

// RelayReadinessGraceEvent is emitted when a dependency enters, recovers from,
// or expires out of last-known-good grace.
type RelayReadinessGraceEvent struct {
	Dependency       RelayReadinessDependency `json:"dependency"`
	Grace            string                   `json:"grace"`
	Failure          *RelayReadinessFailure   `json:"failure,omitempty"`
	LastSuccessAgeMs *int64                   `json:"lastSuccessAgeMs,omitempty"`
	GraceMs          int64                    `json:"graceMs"`
}

// RelayReadinessProbe is the readiness surface the HTTP server uses.
type RelayReadinessProbe interface {
	Check(ctx context.Context) bool
	DegradedDependencies() []RelayReadinessDependency
	// FailingDependencies are failing on the last probe, in grace or past it.
	FailingDependencies() []RelayReadinessDependency
}

// Cached verifier keys survive JWKS outages; failed fetches prevent key
// rotation, not verification.
const RelayReadinessJwksGraceMs int64 = 900_000

// Failing a cell's readiness loses its hostname rather than rerouting hosts;
// 3min rides failover without masking longer cell faults. SQL-dead hellos can
// get WRONG_CELL and director replacement; generic DB errors preserve existing
// controls.
const RelayReadinessSqlGraceMs int64 = 180_000

const RelayMaxReadinessGraceMs int64 = 3_600_000

// FetchFunc matches the injectable fetch surface.
type FetchFunc func(ctx context.Context, request *http.Request) (*http.Response, error)

// RelayReadinessOptions overrides readiness polling behavior. Pointer fields
// distinguish "unset" from an explicit zero, like `??` in the TypeScript.
type RelayReadinessOptions struct {
	Fetch        FetchFunc
	TimeoutMs    *int64
	CacheMs      *int64
	JwksGraceMs  *int64
	SqlGraceMs   *int64
	Now          func() time.Time
	Observe      func(observation RelayReadinessObservation)
	ObserveGrace func(event RelayReadinessGraceEvent)
}

// ReadinessDatabase is the database surface readiness needs.
type ReadinessDatabase interface {
	Query(ctx context.Context, sql string, params []any) ([]database.SqlRow, error)
}

type relayReadiness struct {
	database     ReadinessDatabase
	jwksURL      string
	fetch        FetchFunc
	timeout      time.Duration
	cacheMs      int64
	now          func() time.Time
	observe      func(RelayReadinessObservation)
	observeGrace func(RelayReadinessGraceEvent)
	settleJwks   *dependencyGrace
	settleSQL    *dependencyGrace

	mu                sync.Mutex
	hasProbe          bool
	cached            bool
	cachedAt          int64
	pending           chan struct{}
	lastObservedReady bool
	lastObservedSet   bool
	degraded          []RelayReadinessDependency
	failing           []RelayReadinessDependency
}

type dependencySettlement struct {
	satisfied bool
	degraded  bool
	event     *RelayReadinessGraceEvent
}

type dependencyGrace struct {
	dependency    RelayReadinessDependency
	graceMs       int64
	lastSuccessAt *int64
	inGrace       bool
}

func createDependencyGrace(
	dependency RelayReadinessDependency,
	graceMs int64,
) *dependencyGrace {
	return &dependencyGrace{dependency: dependency, graceMs: graceMs}
}

// settle applies a dependency's own clock; a healthy JWKS poll cannot keep
// dead PostgreSQL in grace forever.
func (g *dependencyGrace) settle(at int64, failure *RelayReadinessFailure) dependencySettlement {
	if failure == nil {
		atCopy := at
		g.lastSuccessAt = &atCopy
	}
	var lastSuccessAgeMs *int64
	if g.lastSuccessAt != nil {
		age := at - *g.lastSuccessAt
		if age < 0 {
			age = 0
		}
		lastSuccessAgeMs = &age
	}
	degraded := failure != nil && lastSuccessAgeMs != nil && *lastSuccessAgeMs < g.graceMs
	crossed := degraded != g.inGrace
	g.inGrace = degraded
	settlement := dependencySettlement{
		satisfied: failure == nil || degraded,
		degraded:  degraded,
	}
	if crossed {
		grace := "expired"
		if degraded {
			grace = "entered"
		} else if failure == nil {
			grace = "recovered"
		}
		settlement.event = &RelayReadinessGraceEvent{
			Dependency:       g.dependency,
			Grace:            grace,
			Failure:          failure,
			LastSuccessAgeMs: lastSuccessAgeMs,
			GraceMs:          g.graceMs,
		}
	}
	return settlement
}

// CreateRelayReadiness builds the readiness probe.
func CreateRelayReadiness(
	database ReadinessDatabase,
	jwksURL string,
	options RelayReadinessOptions,
) RelayReadinessProbe {
	timeoutMs := int64(2_000)
	if options.TimeoutMs != nil {
		timeoutMs = *options.TimeoutMs
	}
	cacheMs := int64(10_000)
	if options.CacheMs != nil {
		cacheMs = *options.CacheMs
	}
	jwksGraceMs := RelayReadinessJwksGraceMs
	if options.JwksGraceMs != nil {
		jwksGraceMs = *options.JwksGraceMs
	}
	sqlGraceMs := RelayReadinessSqlGraceMs
	if options.SqlGraceMs != nil {
		sqlGraceMs = *options.SqlGraceMs
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	fetch := options.Fetch
	if fetch == nil {
		fetch = func(ctx context.Context, request *http.Request) (*http.Response, error) {
			return http.DefaultClient.Do(request)
		}
	}
	return &relayReadiness{
		database:     database,
		jwksURL:      jwksURL,
		fetch:        fetch,
		timeout:      time.Duration(timeoutMs) * time.Millisecond,
		cacheMs:      cacheMs,
		now:          now,
		observe:      options.Observe,
		observeGrace: options.ObserveGrace,
		settleJwks:   createDependencyGrace(RelayReadinessDependencyJwks, jwksGraceMs),
		settleSQL:    createDependencyGrace(RelayReadinessDependencySQL, sqlGraceMs),
	}
}

func (r *relayReadiness) Check(ctx context.Context) bool {
	r.mu.Lock()
	if r.hasProbe && r.now().UnixMilli()-r.cachedAt < r.cacheMs {
		cached := r.cached
		r.mu.Unlock()
		return cached
	}
	if r.pending == nil {
		done := make(chan struct{})
		r.pending = done
		go r.probe(ctx, done)
	}
	done := r.pending
	r.mu.Unlock()
	<-done
	r.mu.Lock()
	cached := r.cached
	r.mu.Unlock()
	return cached
}

func (r *relayReadiness) DegradedDependencies() []RelayReadinessDependency {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RelayReadinessDependency(nil), r.degraded...)
}

func (r *relayReadiness) FailingDependencies() []RelayReadinessDependency {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]RelayReadinessDependency(nil), r.failing...)
}

type timedFailure struct {
	failure   *RelayReadinessFailure
	latencyMs int64
}

func (r *relayReadiness) probe(ctx context.Context, done chan struct{}) {
	startedAt := r.now()
	jwksChannel := make(chan timedFailure, 1)
	sqlChannel := make(chan timedFailure, 1)
	go func() { jwksChannel <- r.timed(ctx, r.probeJwks) }()
	go func() { sqlChannel <- r.timed(ctx, r.probeSQL) }()
	jwks := <-jwksChannel
	sql := <-sqlChannel
	completedAt := r.now()

	r.mu.Lock()
	jwksSettlement := r.settleJwks.settle(completedAt.UnixMilli(), jwks.failure)
	sqlSettlement := r.settleSQL.settle(completedAt.UnixMilli(), sql.failure)
	failures := make([]RelayReadinessFailure, 0, 2)
	if jwks.failure != nil {
		failures = append(failures, *jwks.failure)
	}
	if sql.failure != nil {
		failures = append(failures, *sql.failure)
	}
	var failure *RelayReadinessFailure
	if len(failures) > 0 {
		first := failures[0]
		failure = &first
	}
	r.degraded = r.degraded[:0]
	r.failing = r.failing[:0]
	if jwks.failure != nil {
		r.failing = append(r.failing, RelayReadinessDependencyJwks)
	}
	if sql.failure != nil {
		r.failing = append(r.failing, RelayReadinessDependencySQL)
	}
	if jwksSettlement.degraded {
		r.degraded = append(r.degraded, RelayReadinessDependencyJwks)
	}
	if sqlSettlement.degraded {
		r.degraded = append(r.degraded, RelayReadinessDependencySQL)
	}
	cached := jwksSettlement.satisfied && sqlSettlement.satisfied
	r.cached = cached
	r.cachedAt = completedAt.UnixMilli()
	r.hasProbe = true
	emitObservation := failure != nil || !r.lastObservedSet || cached != r.lastObservedReady
	var observation RelayReadinessObservation
	if emitObservation {
		observation = RelayReadinessObservation{
			Ready:          cached,
			Failure:        failure,
			JwksLatencyMs:  jwks.latencyMs,
			SqlLatencyMs:   sql.latencyMs,
			TotalLatencyMs: completedAt.UnixMilli() - startedAt.UnixMilli(),
		}
		if observation.TotalLatencyMs < 0 {
			observation.TotalLatencyMs = 0
		}
		if len(failures) > 1 {
			observation.Failures = append([]RelayReadinessFailure(nil), failures...)
		}
		if len(r.degraded) > 0 {
			observation.Degraded = true
			observation.DegradedDependencies = append(
				[]RelayReadinessDependency(nil),
				r.degraded...,
			)
		}
		r.lastObservedReady = cached
		r.lastObservedSet = true
	}
	events := make([]RelayReadinessGraceEvent, 0, 2)
	if jwksSettlement.event != nil {
		events = append(events, *jwksSettlement.event)
	}
	if sqlSettlement.event != nil {
		events = append(events, *sqlSettlement.event)
	}
	r.mu.Unlock()

	if emitObservation && r.observe != nil {
		r.observe(observation)
	}
	if r.observeGrace != nil {
		for _, event := range events {
			r.observeGrace(event)
		}
	}

	// Resolve waiters only after the observers saw the probe result, as the
	// TypeScript promise does.
	r.mu.Lock()
	r.pending = nil
	close(done)
	r.mu.Unlock()
}

func (r *relayReadiness) timed(
	ctx context.Context,
	run func(ctx context.Context) *RelayReadinessFailure,
) timedFailure {
	startedAt := r.now()
	failure := run(ctx)
	latencyMs := r.now().UnixMilli() - startedAt.UnixMilli()
	if latencyMs < 0 {
		latencyMs = 0
	}
	return timedFailure{failure: failure, latencyMs: latencyMs}
}

func (r *relayReadiness) probeJwks(ctx context.Context) *RelayReadinessFailure {
	timeoutCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(timeoutCtx, http.MethodGet, r.jwksURL, nil)
	if err != nil {
		failure := RelayReadinessFailureJwksFetchFailed
		return &failure
	}
	response, err := r.fetch(timeoutCtx, request)
	if err != nil {
		failure := fetchFailure(err)
		return &failure
	}
	if response == nil {
		failure := RelayReadinessFailureJwksFetchFailed
		return &failure
	}
	if response.Body != nil {
		defer response.Body.Close()
	}
	if !responseIsOK(response) {
		failure := RelayReadinessFailureJwksHTTPFailed
		return &failure
	}
	return nil
}

func (r *relayReadiness) probeSQL(ctx context.Context) *RelayReadinessFailure {
	if _, err := r.database.Query(ctx, "SELECT 1 AS ready", nil); err != nil {
		// The load balancer only needs the boolean; the safe reason is all that
		// is emitted.
		failure := RelayReadinessFailureSQLFailed
		return &failure
	}
	return nil
}

func fetchFailure(err error) RelayReadinessFailure {
	var networkError net.Error
	if errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &networkError) && networkError.Timeout()) {
		return RelayReadinessFailureJwksTimedOut
	}
	return RelayReadinessFailureJwksFetchFailed
}

func responseIsOK(response *http.Response) bool {
	return response.StatusCode >= 200 && response.StatusCode < 300
}
