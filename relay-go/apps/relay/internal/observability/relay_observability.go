package observability

// Port of cloud/apps/relay/src/observability/relay-observability.ts.

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/processlifecycle"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// RelayFixLevel is bumped for cell crash/safety fixes; runtime metrics carry
// the level and page after 6h below relay_cell_min_fix_level.
const RelayFixLevel = 2

const (
	StickyConnectionLimit         = 64
	StickyStatementReservoirLimit = 1024
	ControlRttReservoirLimit      = 1024
	PreAuthReservoirLimit         = 1024
)

var preAuthBucketBoundsMs = []float64{50, 100, 200, 300, 450, 700, 1_000, 2_000, 5_000}

var drain503Causes = map[AssignmentUnavailableCause]struct{}{
	AssignmentUnavailableDrainReturnDeferred: {},
	AssignmentUnavailableReservePacedDrained: {},
}

// RelayRuntimeObserver is the metric surface the server packages share.
type RelayRuntimeObserver interface {
	RecordAuth(success bool)
	RecordForwardedBytes(bytes float64)
	RecordHTTP(durationMs float64)
	RecordReconnect()
	RecordSQL(durationMs float64, success bool)
	RecordControlRenewal(durationMs float64, outcome ControlRenewalOutcome)
	RecordControlRenewalFlush(flush ControlRenewalFlush)
	RecordControlActivityRecovery(success bool)
	RecordAssignmentAdmission(outcome AssignmentAdmissionOutcome)
	RecordAssignmentRejectionReason(lane AssignmentAdmissionLane, reason string)
	RecordDrainReturnRetryAfter(seconds float64)
	RecordAdmissionServiceMs(lane string, durationMs float64)
	RecordStickySlot(sample database.StickySlotSample)
	RecordAssignmentUnavailable(cause AssignmentUnavailableCause)
	RecordDatabaseLockWaitSample(sample DatabaseLockWaitSample)
	RecordRegionRequest(region *relaycontract.RelayRegion)
	RecordRegionSelection(input RegionSelectionInput)
	RecordControlClose(code int)
	RecordPostProofClose(reason string)
	RecordSpliceClose(trigger string)
	RecordClientAcceptAbandoned(stage RelayClientAcceptStage, elapsedMs float64)
	RecordClientAcceptCompleted(sample RelayClientAcceptSample)
	RecordPhoneRejection(code int)
	RecordPhoneAttachDeadline()
	RecordPhoneAcceptDatabaseError()
	RecordResumeConfirmFailure(code string)
	RecordResumeRenewalFailure()
	RecordControlRTT(rttMs float64)
	RecordHostPreAuth(path HostPreAuthPath, outcome HostPreAuthOutcome, durationMs float64)
	RecordHostHelloShed()
}

// RelayIdentity labels every metric line.
type RelayIdentity struct {
	Role   string
	CellID string
	Region relaycontract.RelayRegion
}

// MetricWriter receives one log entry.
type MetricWriter func(entry map[string]any)

// DefaultMetricWriter mirrors console.log(JSON.stringify(entry)).
func DefaultMetricWriter(entry map[string]any) {
	encoded, err := json.Marshal(entry)
	if err != nil {
		return
	}
	fmt.Fprintln(os.Stdout, string(encoded))
}

type stickyConnectionStatements struct {
	requests   int
	statements int
	maxMs      float64
	samplesMs  []float64
}

type preAuthLatencyGroup struct {
	samplesMs    []float64
	observed     int
	maxMs        float64
	bucketCounts []int
}

type preAuthLatency struct {
	beforeCheck map[HostPreAuthOutcome]*preAuthLatencyGroup
	database    map[HostPreAuthOutcome]*preAuthLatencyGroup
	reserve     map[HostPreAuthOutcome]*preAuthLatencyGroup
}

type relayMetricDeltas struct {
	forwardedBytes   float64
	authSuccesses    int
	authFailures     int
	reconnects       int
	sqlQueries       int
	sqlFailures      int
	sqlLatencyMsMax  float64
	httpLatencyMsMax float64

	stickyAssignments             int
	stickyAssignmentRejections    int
	placementAssignments          int
	placementAssignmentRejections int
	stickyRejectionsByReason      map[string]int
	placementRejectionsByReason   map[string]int

	drainReturnAssignments          int
	drainReturnDeferrals            int
	drainReturnRejectionsByReason   map[string]int
	drainReturnRetryAfterSecondsMax float64
	drainReturnRetryAfterSecondsSum float64
	drainReturnServiceMs            []float64
	stickyServiceMs                 []float64

	stickySlotQueueWaitMs              []float64
	stickySlotPoolWaitMs               []float64
	stickySlotSQLMs                    []float64
	stickySlotStatements               []float64
	stickySlotByConnection             map[int]*stickyConnectionStatements
	stickySlotConnectionSamplesDropped int
	stickyStatementMs                  []float64
	stickyStatementsObserved           int

	assign503sByCause               map[string]int
	dbLockWaitSamples               int
	dbLockWaitersByKey              map[string]int
	requestedRegions                map[string]int
	selectedRegions                 map[string]int
	regionFallbacks                 map[string]int
	unavailableRegions              map[string]int
	controlClosesByCode             map[string]int
	postProofClosesByReason         map[string]int
	spliceClosesByTrigger           map[string]int
	clientAcceptsAbandonedByStage   map[string]int
	clientAcceptAbandonedMsMax      float64
	clientAcceptTotalsMs            []float64
	clientAcceptStageSamplesMs      map[RelayClientAcceptTimedStage][]float64
	clientAcceptsByPhonePath        map[string]int
	phoneRejectionsByCode           map[string]int
	phoneAttachDeadlines            int
	phoneAcceptDatabaseErrors       int
	resumeConfirmFailuresByCode     map[string]int
	resumeRenewalFailures           int
	controlRttSamplesMs             []float64
	controlRttObserved              int
	controlRenewalLatenciesMs       []float64
	controlRenewalsByOutcome        map[string]int
	controlRenewalFlushLatenciesMs  []float64
	controlRenewalFlushRowsMax      int
	controlActivityRecoveries       int
	controlActivityRecoveryFailures int
	hostHellosShed                  int
	preAuthLatency                  preAuthLatency
}

func emptyPreAuthLatencyGroup() *preAuthLatencyGroup {
	return &preAuthLatencyGroup{
		bucketCounts: make([]int, len(preAuthBucketBoundsMs)+1),
	}
}

func newPreAuthOutcomeGroups() map[HostPreAuthOutcome]*preAuthLatencyGroup {
	return map[HostPreAuthOutcome]*preAuthLatencyGroup{
		HostPreAuthOutcomeAdmitted:  emptyPreAuthLatencyGroup(),
		HostPreAuthOutcomeRefused:   emptyPreAuthLatencyGroup(),
		HostPreAuthOutcomeAbandoned: emptyPreAuthLatencyGroup(),
	}
}

func emptyPreAuthLatency() preAuthLatency {
	return preAuthLatency{
		beforeCheck: newPreAuthOutcomeGroups(),
		database:    newPreAuthOutcomeGroups(),
		reserve:     newPreAuthOutcomeGroups(),
	}
}

func emptyDeltas() relayMetricDeltas {
	stageSamples := make(map[RelayClientAcceptTimedStage][]float64, len(RelayClientAcceptTimedStages))
	for _, stage := range RelayClientAcceptTimedStages {
		stageSamples[stage] = nil
	}
	return relayMetricDeltas{
		stickyRejectionsByReason:      map[string]int{},
		placementRejectionsByReason:   map[string]int{},
		drainReturnRejectionsByReason: map[string]int{},
		stickySlotByConnection:        map[int]*stickyConnectionStatements{},
		assign503sByCause:             map[string]int{},
		dbLockWaitersByKey:            map[string]int{},
		requestedRegions:              map[string]int{},
		selectedRegions:               map[string]int{},
		regionFallbacks:               map[string]int{},
		unavailableRegions:            map[string]int{},
		controlClosesByCode:           map[string]int{},
		postProofClosesByReason:       map[string]int{},
		spliceClosesByTrigger:         map[string]int{},
		clientAcceptsAbandonedByStage: map[string]int{},
		clientAcceptStageSamplesMs:    stageSamples,
		clientAcceptsByPhonePath:      map[string]int{},
		phoneRejectionsByCode:         map[string]int{},
		resumeConfirmFailuresByCode:   map[string]int{},
		controlRenewalsByOutcome:      map[string]int{},
		preAuthLatency:                emptyPreAuthLatency(),
	}
}

// RelayObservability collects one interval of metrics and writes the runtime
// metrics line on flush.
type RelayObservability struct {
	identity RelayIdentity
	write    MetricWriter
	writeMu  sync.Mutex

	mu                sync.Mutex
	deltas            relayMetricDeltas
	eventLoop         eventLoopDelayMonitor
	lastFlushAt       int64
	instanceZone      string
	hasInstanceZone   bool
	readTCPCounters   func() (SandboxTcpCounters, bool)
	lastTCPCounters   *SandboxTcpCounters
	lastFlushedSafety flushedSafety
	timerStop         chan struct{}
	timerDone         chan struct{}
	started           bool
}

type flushedSafety struct {
	sqlFailures                     int
	reconnects                      int
	controlActivityRecoveryFailures int
}

// NewRelayObservability builds the collector. A nil write logs JSON to stdout.
func NewRelayObservability(identity RelayIdentity, write MetricWriter) *RelayObservability {
	if write == nil {
		write = DefaultMetricWriter
	}
	return &RelayObservability{
		identity: identity,
		write:    write,
		deltas:   emptyDeltas(),
	}
}

// SetInstanceZone records the zone read at boot.
func (r *RelayObservability) SetInstanceZone(zone string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.instanceZone = zone
	r.hasInstanceZone = zone != ""
}

// SetTcpCounterReader records TCP retransmits per window, to tell a lossy
// network path from a slow server.
func (r *RelayObservability) SetTcpCounterReader(read func() (SandboxTcpCounters, bool)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.readTCPCounters = read
	r.lastTCPCounters = nil
	if read != nil {
		if counters, ok := read(); ok {
			copy := counters
			r.lastTCPCounters = &copy
		}
	}
}

func (r *RelayObservability) tcpCounterFields() map[string]any {
	if r.readTCPCounters == nil {
		return nil
	}
	counters, ok := r.readTCPCounters()
	previous := r.lastTCPCounters
	if !ok {
		r.lastTCPCounters = nil
		return nil
	}
	copy := counters
	r.lastTCPCounters = &copy
	if previous == nil {
		return nil
	}
	deltas, ok := SandboxTcpCounterDeltas(*previous, counters)
	if !ok {
		return nil
	}
	fields := make(map[string]any, len(deltas))
	for key, value := range deltas {
		fields[key] = value
	}
	return fields
}

func (r *RelayObservability) RecordAuth(success bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if success {
		r.deltas.authSuccesses++
	} else {
		r.deltas.authFailures++
	}
}

func (r *RelayObservability) RecordForwardedBytes(bytes float64) {
	r.mu.Lock()
	r.deltas.forwardedBytes += bytes
	r.mu.Unlock()
}

func (r *RelayObservability) RecordHTTP(durationMs float64) {
	r.mu.Lock()
	r.deltas.httpLatencyMsMax = math.Max(r.deltas.httpLatencyMsMax, durationMs)
	r.mu.Unlock()
}

func (r *RelayObservability) RecordReconnect() {
	r.mu.Lock()
	r.deltas.reconnects++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordHostHelloShed() {
	r.mu.Lock()
	r.deltas.hostHellosShed++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordAssignmentAdmission(outcome AssignmentAdmissionOutcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch outcome {
	case AssignmentAdmissionSticky:
		r.deltas.stickyAssignments++
	case AssignmentAdmissionStickyRejected:
		r.deltas.stickyAssignmentRejections++
	case AssignmentAdmissionPlacement:
		r.deltas.placementAssignments++
	case AssignmentAdmissionDrainReturn:
		r.deltas.drainReturnAssignments++
	case AssignmentAdmissionDrainReturnDeferred:
		r.deltas.drainReturnDeferrals++
	default:
		r.deltas.placementAssignmentRejections++
	}
}

func (r *RelayObservability) RecordAssignmentRejectionReason(
	lane AssignmentAdmissionLane,
	reason string,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var counts map[string]int
	switch lane {
	case AssignmentAdmissionLaneSticky:
		counts = r.deltas.stickyRejectionsByReason
	case AssignmentAdmissionLaneDrainReturn:
		counts = r.deltas.drainReturnRejectionsByReason
	default:
		counts = r.deltas.placementRejectionsByReason
	}
	counts[reason]++
}

func (r *RelayObservability) RecordDrainReturnRetryAfter(seconds float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deltas.drainReturnRetryAfterSecondsMax = math.Max(
		r.deltas.drainReturnRetryAfterSecondsMax,
		seconds,
	)
	r.deltas.drainReturnRetryAfterSecondsSum += seconds
}

func (r *RelayObservability) RecordAdmissionServiceMs(lane string, durationMs float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if lane == string(AssignmentAdmissionLaneSticky) {
		r.deltas.stickyServiceMs = append(r.deltas.stickyServiceMs, durationMs)
	} else {
		r.deltas.drainReturnServiceMs = append(r.deltas.drainReturnServiceMs, durationMs)
	}
}

func (r *RelayObservability) RecordStickySlot(sample database.StickySlotSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	deltas := &r.deltas
	deltas.stickySlotQueueWaitMs = append(deltas.stickySlotQueueWaitMs, sample.QueueWaitMs)
	deltas.stickySlotPoolWaitMs = append(deltas.stickySlotPoolWaitMs, sample.PoolWaitMs)
	deltas.stickySlotSQLMs = append(deltas.stickySlotSQLMs, sample.SQLMs)
	deltas.stickySlotStatements = append(deltas.stickySlotStatements, float64(sample.Statements))
	for connectionID, samplesMs := range sample.StatementMsByConnection {
		for _, durationMs := range samplesMs {
			observedBefore := deltas.stickyStatementsObserved
			deltas.stickyStatementsObserved++
			keepInReservoir(
				&deltas.stickyStatementMs,
				observedBefore,
				durationMs,
				StickyStatementReservoirLimit,
			)
		}
		connection := deltas.stickySlotByConnection[connectionID]
		if connection == nil {
			if len(deltas.stickySlotByConnection) >= StickyConnectionLimit {
				deltas.stickySlotConnectionSamplesDropped++
				continue
			}
			connection = &stickyConnectionStatements{}
			deltas.stickySlotByConnection[connectionID] = connection
		}
		connection.requests++
		for _, durationMs := range samplesMs {
			observedBefore := connection.statements
			connection.statements++
			connection.maxMs = math.Max(connection.maxMs, durationMs)
			keepInReservoir(
				&connection.samplesMs,
				observedBefore,
				durationMs,
				StickyStatementReservoirLimit,
			)
		}
	}
}

func (r *RelayObservability) RecordAssignmentUnavailable(cause AssignmentUnavailableCause) {
	r.mu.Lock()
	increment(r.deltas.assign503sByCause, string(cause))
	r.mu.Unlock()
}

func (r *RelayObservability) RecordDatabaseLockWaitSample(sample DatabaseLockWaitSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deltas.dbLockWaitSamples++
	for _, row := range sample {
		key := row.WaiterRole + ":" + row.Table + ":" + row.HolderRole
		r.deltas.dbLockWaitersByKey[key] += row.Waiters
	}
}

func (r *RelayObservability) RecordRegionRequest(region *relaycontract.RelayRegion) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := "unhinted"
	if region != nil {
		key = string(*region)
	}
	increment(r.deltas.requestedRegions, key)
}

func (r *RelayObservability) RecordRegionSelection(input RegionSelectionInput) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if input.SelectedRegion != nil {
		increment(r.deltas.selectedRegions, string(*input.SelectedRegion))
	} else {
		increment(r.deltas.unavailableRegions, string(input.TargetRegion))
	}
	if input.Fallback {
		increment(r.deltas.regionFallbacks, string(input.TargetRegion))
	}
}

func (r *RelayObservability) RecordSQL(durationMs float64, success bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deltas.sqlQueries++
	if !success {
		r.deltas.sqlFailures++
	}
	r.deltas.sqlLatencyMsMax = math.Max(r.deltas.sqlLatencyMsMax, durationMs)
}

func (r *RelayObservability) RecordControlRenewal(
	durationMs float64,
	outcome ControlRenewalOutcome,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deltas.controlRenewalLatenciesMs = append(r.deltas.controlRenewalLatenciesMs, durationMs)
	r.deltas.controlRenewalsByOutcome[string(outcome)]++
}

func (r *RelayObservability) RecordControlRenewalFlush(flush ControlRenewalFlush) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.deltas.controlRenewalFlushLatenciesMs = append(
		r.deltas.controlRenewalFlushLatenciesMs,
		flush.DurationMs,
	)
	if flush.Rows > r.deltas.controlRenewalFlushRowsMax {
		r.deltas.controlRenewalFlushRowsMax = flush.Rows
	}
}

func (r *RelayObservability) RecordControlActivityRecovery(success bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if success {
		r.deltas.controlActivityRecoveries++
	} else {
		r.deltas.controlActivityRecoveryFailures++
	}
}

func (r *RelayObservability) RecordReadiness(observation processlifecycle.RelayReadinessObservation) {
	severity := "WARNING"
	if observation.Ready && !observation.Degraded {
		severity = "INFO"
	}
	entry := map[string]any{
		"severity":       severity,
		"message":        "Orca Relay readiness check",
		"event":          "orca_relay_readiness_check",
		"metricVersion":  1,
		"role":           r.identity.Role,
		"cellId":         r.identity.CellID,
		"region":         r.identity.Region,
		"ready":          observation.Ready,
		"jwksLatencyMs":  observation.JwksLatencyMs,
		"sqlLatencyMs":   observation.SqlLatencyMs,
		"totalLatencyMs": observation.TotalLatencyMs,
	}
	if observation.Failure != nil {
		entry["failure"] = *observation.Failure
	}
	if len(observation.Failures) > 1 {
		entry["failures"] = observation.Failures
	}
	if observation.Degraded {
		entry["degraded"] = true
		if len(observation.DegradedDependencies) > 0 {
			entry["degradedDependencies"] = observation.DegradedDependencies
		}
	}
	r.emit(entry)
}

func (r *RelayObservability) emit(entry map[string]any) {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	r.write(entry)
}

func (r *RelayObservability) RecordReadinessGrace(event processlifecycle.RelayReadinessGraceEvent) {
	entered := event.Grace == "entered"
	severity := "WARNING"
	if event.Grace == "recovered" {
		severity = "INFO"
	}
	message := "Orca Relay readiness left last-known-good grace"
	eventName := "orca_relay_readiness_grace_left"
	if entered {
		message = "Orca Relay readiness entered last-known-good grace"
		eventName = "orca_relay_readiness_grace_entered"
	}
	entry := map[string]any{
		"severity":      severity,
		"message":       message,
		"event":         eventName,
		"metricVersion": 1,
		"role":          r.identity.Role,
		"cellId":        r.identity.CellID,
		"region":        r.identity.Region,
		"dependency":    event.Dependency,
		"grace":         event.Grace,
		"graceMs":       event.GraceMs,
	}
	if event.Failure != nil {
		entry["failure"] = *event.Failure
	}
	if event.LastSuccessAgeMs != nil {
		entry["lastSuccessAgeMs"] = *event.LastSuccessAgeMs
	}
	r.emit(entry)
}

func (r *RelayObservability) RecordControlClose(code int) {
	r.mu.Lock()
	r.deltas.controlClosesByCode[fmt.Sprintf("%d", code)]++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordPostProofClose(reason string) {
	r.mu.Lock()
	increment(r.deltas.postProofClosesByReason, reason)
	r.mu.Unlock()
}

func (r *RelayObservability) RecordSpliceClose(trigger string) {
	r.mu.Lock()
	r.deltas.spliceClosesByTrigger[trigger]++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordClientAcceptAbandoned(
	stage RelayClientAcceptStage,
	elapsedMs float64,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	increment(r.deltas.clientAcceptsAbandonedByStage, string(stage))
	r.deltas.clientAcceptAbandonedMsMax = math.Max(
		r.deltas.clientAcceptAbandonedMsMax,
		elapsedMs,
	)
}

func (r *RelayObservability) RecordClientAcceptCompleted(sample RelayClientAcceptSample) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if sample.PhonePath != "" {
		increment(r.deltas.clientAcceptsByPhonePath, sample.PhonePath)
	}
	r.deltas.clientAcceptTotalsMs = append(r.deltas.clientAcceptTotalsMs, sample.TotalMs)
	for _, stage := range RelayClientAcceptTimedStages {
		r.deltas.clientAcceptStageSamplesMs[stage] = append(
			r.deltas.clientAcceptStageSamplesMs[stage],
			sample.StageMs[stage],
		)
	}
}

func (r *RelayObservability) RecordPhoneRejection(code int) {
	r.mu.Lock()
	increment(r.deltas.phoneRejectionsByCode, fmt.Sprintf("%d", code))
	r.mu.Unlock()
}

func (r *RelayObservability) RecordPhoneAttachDeadline() {
	r.mu.Lock()
	r.deltas.phoneAttachDeadlines++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordPhoneAcceptDatabaseError() {
	r.mu.Lock()
	r.deltas.phoneAcceptDatabaseErrors++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordResumeConfirmFailure(code string) {
	r.mu.Lock()
	increment(r.deltas.resumeConfirmFailuresByCode, code)
	r.mu.Unlock()
}

func (r *RelayObservability) RecordResumeRenewalFailure() {
	r.mu.Lock()
	r.deltas.resumeRenewalFailures++
	r.mu.Unlock()
}

func (r *RelayObservability) RecordControlRTT(rttMs float64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	observedBefore := r.deltas.controlRttObserved
	r.deltas.controlRttObserved++
	keepInReservoir(
		&r.deltas.controlRttSamplesMs,
		observedBefore,
		rttMs,
		ControlRttReservoirLimit,
	)
}

func (r *RelayObservability) RecordHostPreAuth(
	path HostPreAuthPath,
	outcome HostPreAuthOutcome,
	durationMs float64,
) {
	r.mu.Lock()
	defer r.mu.Unlock()
	groups := r.deltas.preAuthLatency.database
	switch path {
	case HostPreAuthPathBeforeCheck:
		groups = r.deltas.preAuthLatency.beforeCheck
	case HostPreAuthPathReserve:
		groups = r.deltas.preAuthLatency.reserve
	}
	group := groups[outcome]
	if group == nil {
		group = emptyPreAuthLatencyGroup()
		groups[outcome] = group
	}
	observedBefore := group.observed
	group.observed++
	group.maxMs = math.Max(group.maxMs, durationMs)
	bucket := len(preAuthBucketBoundsMs)
	for index, bound := range preAuthBucketBoundsMs {
		if durationMs <= bound {
			bucket = index
			break
		}
	}
	group.bucketCounts[bucket]++
	keepInReservoir(&group.samplesMs, observedBefore, durationMs, PreAuthReservoirLimit)
}

// Start flushes every interval; the TypeScript default is 30s.
func (r *RelayObservability) Start(
	readCounts func() RelayProcessCounts,
	interval ...time.Duration,
) {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return
	}
	r.started = true
	r.eventLoop.enable()
	flushEvery := 30 * time.Second
	if len(interval) > 0 && interval[0] > 0 {
		flushEvery = interval[0]
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	r.timerStop = stop
	r.timerDone = done
	r.mu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(flushEvery)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				r.Flush(readCounts())
			}
		}
	}()
}

// Stop stops periodic flushing and the event-loop sampler.
func (r *RelayObservability) Stop() {
	r.mu.Lock()
	if !r.started {
		r.mu.Unlock()
		return
	}
	r.started = false
	stop := r.timerStop
	done := r.timerDone
	r.timerStop = nil
	r.timerDone = nil
	r.mu.Unlock()
	close(stop)
	<-done
	r.eventLoop.disable()
}

// RegionalRehomeRuntimeSafety returns cumulative safety counters.
func (r *RelayObservability) RegionalRehomeRuntimeSafety() RegionalRehomeRuntimeSafety {
	r.mu.Lock()
	defer r.mu.Unlock()
	return RegionalRehomeRuntimeSafety{
		ObservedAt:  r.lastFlushAt,
		SQLFailures: r.lastFlushedSafety.sqlFailures + r.deltas.sqlFailures,
		Reconnects:  r.lastFlushedSafety.reconnects + r.deltas.reconnects,
		ControlActivityRecoveryFailures: r.lastFlushedSafety.controlActivityRecoveryFailures +
			r.deltas.controlActivityRecoveryFailures,
	}
}

// Flush writes one runtime metrics line and starts a new interval.
func (r *RelayObservability) Flush(counts RelayProcessCounts) {
	r.mu.Lock()
	r.lastFlushAt = time.Now().UnixMilli()
	deltas := r.deltas
	r.lastFlushedSafety = flushedSafety{
		sqlFailures:                     deltas.sqlFailures,
		reconnects:                      deltas.reconnects,
		controlActivityRecoveryFailures: deltas.controlActivityRecoveryFailures,
	}
	r.deltas = emptyDeltas()
	tcpFields := r.tcpCounterFields()
	instanceZone := r.instanceZone
	hasInstanceZone := r.hasInstanceZone
	r.mu.Unlock()

	eventCount, eventP99, eventMax := r.eventLoop.snapshotAndReset()

	acceptTotals := latencySummary(deltas.clientAcceptTotalsMs)
	acceptStageP95 := func(stage RelayClientAcceptTimedStage) float64 {
		return roundMs(Percentile(deltas.clientAcceptStageSamplesMs[stage], 0.95))
	}
	controlRTT := latencySummary(deltas.controlRttSamplesMs)
	controlRenewal := latencySummary(deltas.controlRenewalLatenciesMs)
	controlRenewalFlush := latencySummary(deltas.controlRenewalFlushLatenciesMs)

	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)

	entry := map[string]any{
		"severity":      "INFO",
		"message":       "Orca Relay runtime metrics",
		"event":         "orca_relay_runtime_metrics",
		"metricVersion": 2,
		"fixLevel":      RelayFixLevel,
		"role":          r.identity.Role,
		"cellId":        r.identity.CellID,
		"region":        r.identity.Region,
	}
	if hasInstanceZone {
		entry["instanceZone"] = instanceZone
	}
	for key, value := range tcpFields {
		entry[key] = value
	}
	for key, value := range fieldsOf(counts) {
		entry[key] = value
	}

	entry["forwardedBytesDelta"] = deltas.forwardedBytes
	entry["authSuccessesDelta"] = deltas.authSuccesses
	entry["authFailuresDelta"] = deltas.authFailures
	entry["reconnectsDelta"] = deltas.reconnects
	entry["stickyAssignmentsDelta"] = deltas.stickyAssignments
	entry["stickyAssignmentRejectionsDelta"] = deltas.stickyAssignmentRejections
	entry["placementAssignmentsDelta"] = deltas.placementAssignments
	entry["placementAssignmentRejectionsDelta"] = deltas.placementAssignmentRejections
	entry["stickyRejectionsByReasonDelta"] = deltas.stickyRejectionsByReason
	entry["placementRejectionsByReasonDelta"] = deltas.placementRejectionsByReason
	entry["drainReturnAssignmentsDelta"] = deltas.drainReturnAssignments
	entry["drainReturnDeferralsDelta"] = deltas.drainReturnDeferrals
	entry["drainReturnRejectionsByReasonDelta"] = deltas.drainReturnRejectionsByReason
	entry["drainReturnRetryAfterSecondsMax"] = deltas.drainReturnRetryAfterSecondsMax
	entry["drainReturnRetryAfterSecondsSum"] = deltas.drainReturnRetryAfterSecondsSum
	if len(deltas.drainReturnServiceMs) > 0 {
		entry["drainReturnServiceMsP50"] = roundMs(Percentile(deltas.drainReturnServiceMs, 0.5))
		entry["drainReturnServiceMsP95"] = roundMs(Percentile(deltas.drainReturnServiceMs, 0.95))
	}
	if len(deltas.stickyServiceMs) > 0 {
		entry["stickyServiceMsP50"] = roundMs(Percentile(deltas.stickyServiceMs, 0.5))
		entry["stickyServiceMsP99"] = roundMs(Percentile(deltas.stickyServiceMs, 0.99))
	}
	for key, value := range stickySlotFields(&deltas) {
		entry[key] = value
	}
	entry["assign503sByCauseDelta"] = deltas.assign503sByCause
	nonDrain := 0
	for cause, count := range deltas.assign503sByCause {
		if _, isDrain := drain503Causes[AssignmentUnavailableCause(cause)]; !isDrain {
			nonDrain += count
		}
	}
	entry["assignNonDrain503sDelta"] = nonDrain
	entry["dbLockWaitSamplesDelta"] = deltas.dbLockWaitSamples
	entry["dbLockWaitersByKeyDelta"] = deltas.dbLockWaitersByKey
	entry["dbCellRowLockWaitersDirectorDelta"] = lockWaiters(deltas.dbLockWaitersByKey, "director")
	entry["dbCellRowLockWaitersCellDelta"] = lockWaiters(deltas.dbLockWaitersByKey, "cell")
	entry["requestedRegionsDelta"] = deltas.requestedRegions
	entry["selectedRegionsDelta"] = deltas.selectedRegions
	for key, value := range regionCounterFields("requestedRegion", deltas.requestedRegions) {
		entry[key] = value
	}
	for key, value := range regionCounterFields("selectedRegion", deltas.selectedRegions) {
		entry[key] = value
	}
	entry["regionFallbacksDelta"] = deltas.regionFallbacks
	entry["unavailableRegionsDelta"] = deltas.unavailableRegions
	entry["controlClosesByCodeDelta"] = deltas.controlClosesByCode
	entry["postProofClosesByReasonDelta"] = deltas.postProofClosesByReason
	entry["spliceClosesByTriggerDelta"] = deltas.spliceClosesByTrigger
	entry["clientAcceptsAbandonedByStageDelta"] = deltas.clientAcceptsAbandonedByStage
	entry["clientAcceptAbandonedMsMax"] = roundMs(deltas.clientAcceptAbandonedMsMax)
	entry["clientAcceptCompletedDelta"] = len(deltas.clientAcceptTotalsMs)
	entry["clientAcceptsByPhonePathDelta"] = deltas.clientAcceptsByPhonePath
	entry["phoneRejectionsByCodeDelta"] = deltas.phoneRejectionsByCode
	entry["phoneAttachDeadlinesDelta"] = deltas.phoneAttachDeadlines
	entry["phoneAcceptDatabaseErrorsDelta"] = deltas.phoneAcceptDatabaseErrors
	entry["resumeConfirmFailuresByCodeDelta"] = deltas.resumeConfirmFailuresByCode
	entry["resumeRenewalFailuresDelta"] = deltas.resumeRenewalFailures
	if len(deltas.clientAcceptTotalsMs) > 0 {
		entry["clientAcceptTotalMsP50"] = acceptTotals.p50
		entry["clientAcceptTotalMsP95"] = acceptTotals.p95
		entry["clientAcceptTotalMsMax"] = acceptTotals.max
		entry["clientAcceptAssignmentMsP95"] = acceptStageP95(RelayClientAcceptTimedAssignment)
		entry["clientAcceptCredentialMsP95"] = acceptStageP95(RelayClientAcceptTimedCredential)
		entry["clientAcceptActivityMsP95"] = acceptStageP95(RelayClientAcceptTimedActivity)
		entry["clientAcceptAttachMsP95"] = acceptStageP95(RelayClientAcceptTimedAttach)
		entry["clientAcceptBasisMsP95"] = acceptStageP95(RelayClientAcceptTimedBasis)
	}
	entry["controlRttSamplesDelta"] = deltas.controlRttObserved
	entry["controlRttSamplesDroppedDelta"] = deltas.controlRttObserved - len(deltas.controlRttSamplesMs)
	if len(deltas.controlRttSamplesMs) > 0 {
		entry["controlRttMsP50"] = controlRTT.p50
		entry["controlRttMsP95"] = controlRTT.p95
		entry["controlRttMsMax"] = controlRTT.max
	}
	entry["sqlQueriesDelta"] = deltas.sqlQueries
	entry["sqlFailuresDelta"] = deltas.sqlFailures
	entry["sqlLatencyMsMax"] = roundMs(deltas.sqlLatencyMsMax)
	entry["controlRenewalsByOutcomeDelta"] = deltas.controlRenewalsByOutcome
	entry["controlRenewalsDelta"] = len(deltas.controlRenewalLatenciesMs)
	entry["controlRenewalSuccessesDelta"] = deltas.controlRenewalsByOutcome["renewed"]
	entry["controlRenewalLeaseMissesDelta"] = deltas.controlRenewalsByOutcome["control_activity_not_found"]
	entry["controlActivityRecoveriesDelta"] = deltas.controlActivityRecoveries
	entry["controlActivityRecoveryFailuresDelta"] = deltas.controlActivityRecoveryFailures
	entry["hostHellosShedDelta"] = deltas.hostHellosShed
	entry["preAuthLatencyMs"] = preAuthLatencyFields(deltas.preAuthLatency)
	entry["controlRenewalLatencyMsP50"] = controlRenewal.p50
	entry["controlRenewalLatencyMsP95"] = controlRenewal.p95
	entry["controlRenewalLatencyMsMax"] = controlRenewal.max
	entry["controlRenewalFlushesDelta"] = len(deltas.controlRenewalFlushLatenciesMs)
	entry["controlRenewalFlushRowsMax"] = deltas.controlRenewalFlushRowsMax
	entry["controlRenewalFlushLatencyMsP95"] = controlRenewalFlush.p95
	entry["controlRenewalFlushLatencyMsMax"] = controlRenewalFlush.max
	entry["httpLatencyMsMax"] = roundMs(deltas.httpLatencyMsMax)
	entry["heapUsedBytes"] = memory.HeapAlloc
	entry["heapTotalBytes"] = memory.HeapSys
	p99 := 0.0
	maxDelay := 0.0
	if eventCount > 0 {
		p99 = eventP99
		maxDelay = eventMax
	}
	entry["eventLoopDelayMsP99"] = numberToFixed3(p99)
	entry["eventLoopDelayMsMax"] = numberToFixed3(maxDelay)
	r.emit(entry)
}

// Percentile mirrors percentile(): nearest rank over ascending samples.
func Percentile(values []float64, percentileRank float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	return nearestRank(sorted, percentileRank)
}

// nearestRank has no fallback for holes; an out-of-range index reads as zero.
func nearestRank(sorted []float64, percentileRank float64) float64 {
	index := int(math.Ceil(percentileRank*float64(len(sorted)))) - 1
	if index < 0 || index >= len(sorted) {
		return 0
	}
	return sorted[index]
}

func roundMs(value float64) float64 {
	if value == 0 {
		return 0
	}
	return math.Round(value*1000) / 1000
}

func numberToFixed3(value float64) float64 {
	return math.Round(value*1000) / 1000
}

type latencySummaryValues struct {
	p50 float64
	p95 float64
	p99 float64
	max float64
}

func latencySummary(samples []float64) latencySummaryValues {
	sorted := samples
	if len(samples) != 0 {
		sorted = append([]float64(nil), samples...)
		sort.Float64s(sorted)
	}
	highest := 0.0
	for _, sample := range samples {
		highest = math.Max(highest, sample)
	}
	return latencySummaryValues{
		p50: roundMs(nearestRank(sorted, 0.5)),
		p95: roundMs(nearestRank(sorted, 0.95)),
		p99: roundMs(nearestRank(sorted, 0.99)),
		max: roundMs(highest),
	}
}

// keepInReservoir is Algorithm R: every sample keeps an equal chance of being
// retained.
func keepInReservoir(
	samples *[]float64,
	observedBefore int,
	value float64,
	limit int,
) {
	if len(*samples) < limit {
		*samples = append(*samples, value)
		return
	}
	slot := rand.IntN(observedBefore + 1)
	if slot < limit {
		(*samples)[slot] = value
	}
}

func lockWaiters(byKey map[string]int, waiterRole string) int {
	prefix := waiterRole + ":relay_cells:"
	total := 0
	for key, waiters := range byKey {
		if len(key) >= len(prefix) && key[:len(prefix)] == prefix {
			total += waiters
		}
	}
	return total
}

func increment(counts map[string]int, key string) {
	counts[key]++
}

func regionCounterFields(prefix string, counts map[string]int) map[string]any {
	fields := make(map[string]any, len(relaycontract.RELAY_REGION_METRIC_SEGMENTS))
	for _, region := range relaycontract.RELAY_REGIONS {
		segment := relaycontract.RELAY_REGION_METRIC_SEGMENTS[region]
		fields[prefix+segment+"Delta"] = counts[string(region)]
	}
	return fields
}

func preAuthLatencyFields(latency preAuthLatency) map[string]any {
	summarize := func(group *preAuthLatencyGroup) map[string]any {
		if group == nil || group.observed == 0 {
			return map[string]any{"count": 0}
		}
		summary := latencySummary(group.samplesMs)
		buckets := make(map[string]int, len(preAuthBucketBoundsMs)+1)
		for index, bound := range preAuthBucketBoundsMs {
			buckets[fmt.Sprintf("%d", int64(bound))] = group.bucketCounts[index]
		}
		buckets["+Inf"] = group.bucketCounts[len(preAuthBucketBoundsMs)]
		return map[string]any{
			"count":       group.observed,
			"p50":         summary.p50,
			"p95":         summary.p95,
			"p99":         summary.p99,
			"max":         roundMs(group.maxMs),
			"bucketsLeMs": buckets,
		}
	}
	byOutcome := func(groups map[HostPreAuthOutcome]*preAuthLatencyGroup) map[string]any {
		return map[string]any{
			string(HostPreAuthOutcomeAdmitted):  summarize(groups[HostPreAuthOutcomeAdmitted]),
			string(HostPreAuthOutcomeRefused):   summarize(groups[HostPreAuthOutcomeRefused]),
			string(HostPreAuthOutcomeAbandoned): summarize(groups[HostPreAuthOutcomeAbandoned]),
		}
	}
	return map[string]any{
		string(HostPreAuthPathBeforeCheck): byOutcome(latency.beforeCheck),
		string(HostPreAuthPathDatabase):    byOutcome(latency.database),
		string(HostPreAuthPathReserve):     byOutcome(latency.reserve),
	}
}

func stickySlotFields(deltas *relayMetricDeltas) map[string]any {
	if len(deltas.stickySlotQueueWaitMs) == 0 {
		return nil
	}
	queueWait := latencySummary(deltas.stickySlotQueueWaitMs)
	poolWait := latencySummary(deltas.stickySlotPoolWaitMs)
	sql := latencySummary(deltas.stickySlotSQLMs)
	statements := latencySummary(deltas.stickySlotStatements)
	byConnection := make(map[string]any, len(deltas.stickySlotByConnection))
	for connectionID, connection := range deltas.stickySlotByConnection {
		summary := latencySummary(connection.samplesMs)
		byConnection[fmt.Sprintf("%d", connectionID)] = map[string]any{
			"requests":       connection.requests,
			"statements":     connection.statements,
			"statementMsP50": summary.p50,
			"statementMsP99": summary.p99,
			"statementMsMax": roundMs(connection.maxMs),
		}
	}
	return map[string]any{
		"stickySlotsDelta":                       len(deltas.stickySlotQueueWaitMs),
		"stickyQueueWaitMsP50":                   queueWait.p50,
		"stickyQueueWaitMsP99":                   queueWait.p99,
		"stickyQueueWaitMsMax":                   queueWait.max,
		"stickyPoolWaitMsP50":                    poolWait.p50,
		"stickyPoolWaitMsP99":                    poolWait.p99,
		"stickySqlMsP50":                         sql.p50,
		"stickySqlMsP99":                         sql.p99,
		"stickyStatementsP50":                    statements.p50,
		"stickyStatementsMax":                    statements.max,
		"stickyStatementMsP50":                   latencySummary(deltas.stickyStatementMs).p50,
		"stickySqlByConnection":                  byConnection,
		"stickySqlConnectionSamplesDroppedDelta": deltas.stickySlotConnectionSamplesDropped,
	}
}

// fieldsOf flattens a JSON-tagged counts struct into the runtime metrics line.
func fieldsOf(counts RelayProcessCounts) map[string]any {
	flattened := struct {
		RelayRuntimeCounts
		database.PostgresPoolPressureCounts
		*database.CellInventoryHoldCounts
	}{
		RelayRuntimeCounts:         counts.RelayRuntimeCounts,
		PostgresPoolPressureCounts: counts.PostgresPoolPressureCounts,
		CellInventoryHoldCounts:    counts.CellInventoryHoldCounts,
	}
	encoded, err := json.Marshal(flattened)
	if err != nil {
		return nil
	}
	fields := map[string]any{}
	if err := json.Unmarshal(encoded, &fields); err != nil {
		return nil
	}
	return fields
}

// TimedRelayOperation times one asynchronous database/RPC operation. An
// expected error still reports `false` to the observer.
func TimedRelayOperation[T any](
	operation func() (T, error),
	observe func(durationMs float64, success bool),
	isExpectedError func(error) bool,
) (T, error) {
	startedAt := time.Now()
	result, err := operation()
	elapsedMs := float64(time.Since(startedAt).Microseconds()) / 1000
	if err == nil {
		if observe != nil {
			observe(elapsedMs, true)
		}
		return result, nil
	}
	expected := false
	if isExpectedError != nil {
		expected = isExpectedError(err)
	}
	if observe != nil {
		observe(elapsedMs, expected)
	}
	return result, err
}
