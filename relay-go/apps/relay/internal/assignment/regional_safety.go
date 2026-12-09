package assignment

// Port of cloud/apps/relay/src/assignment/regional-rehome/regional-rehome-safety.ts,
// regional-rehome-abort-reason.ts, and regional-rehome-poll-telemetry.ts.

import (
	"encoding/json"
	"math"
	"sort"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	RegionalRehomeReconnectsPerCellLimit      int64 = 250
	RegionalRehomePoolWaitersMaxLimit         int64 = 16
	RegionalRehomePoolWaitMsMaxLimit          int64 = 250
	RegionalRehomeSQLFailuresLimit            int64 = 250
	RegionalRehomeSQLFailuresPerCellLimit     int64 = 40
	RegionalRehomeSQLFailuresSustainMS        int64 = 150_000
	RegionalRehomeSQLFailuresObservationGapMS int64 = 45_000
	RegionalRehomeAbortReportWindowMS         int64 = 24 * 60 * 60_000
	RegionalRehomePollSummaryIntervalMS       int64 = 60_000
)

var RegionalRehomeArrivalWindowMS int64 = relaycontract.ASSIGNMENT_LIMITS.MigrationLeaseMs

const regionalRehomeAbortReportWindowMS = RegionalRehomeAbortReportWindowMS

// RegionalRehomeAbortReasons is the abort-reason tuple.
var RegionalRehomeAbortReasons = []string{"host_not_arrived", "max_refresh_expired"}

// RegionalRehomeAbortReason is one abort reason.
type RegionalRehomeAbortReason string

const (
	RegionalRehomeAbortHostNotArrived    RegionalRehomeAbortReason = "host_not_arrived"
	RegionalRehomeAbortMaxRefreshExpired RegionalRehomeAbortReason = "max_refresh_expired"
)

// RegionalRehomePoolPressure mirrors regionalRehomePoolPressure.
func RegionalRehomePoolPressure(databasePoolWaitersMax, databasePoolWaitMsMax int64) bool {
	return databasePoolWaitersMax > RegionalRehomePoolWaitersMaxLimit ||
		databasePoolWaitMsMax > RegionalRehomePoolWaitMsMaxLimit
}

// RegionalRehomeSafetyFailure mirrors regionalRehomeSafetyFailure.
func RegionalRehomeSafetyFailure(safety RegionalRehomeSafetySnapshot, now int64, requiredCells int64) *string {
	fail := func(reason string) *string { return &reason }
	if safety.ObservedAt == 0 || now-safety.ObservedAt > 60_000 {
		return fail("monitoring_stale")
	}
	if safety.ControlActivityRecoveryFailures > 0 {
		return fail("control_recovery_failures")
	}
	reconnectLimit := maxInt64(1, requiredCells) * RegionalRehomeReconnectsPerCellLimit
	if safety.Reconnects > reconnectLimit {
		return fail("elevated_reconnects")
	}
	if safety.SQLFailures > RegionalRehomeSQLFailuresLimit {
		return fail("sql_failures")
	}
	return nil
}

// RegionalRehomeSQLFailuresBreach is one sustained-breach sample.
type RegionalRehomeSQLFailuresBreach struct {
	Since      int64
	LastSeenAt int64
}

// NextRegionalRehomeSQLFailuresBreach mirrors the breach tracker.
func NextRegionalRehomeSQLFailuresBreach(breach *RegionalRehomeSQLFailuresBreach, sqlFailures, now int64) *RegionalRehomeSQLFailuresBreach {
	if sqlFailures <= RegionalRehomeSQLFailuresLimit {
		return nil
	}
	if breach == nil || now-breach.LastSeenAt > RegionalRehomeSQLFailuresObservationGapMS {
		return &RegionalRehomeSQLFailuresBreach{Since: now, LastSeenAt: now}
	}
	return &RegionalRehomeSQLFailuresBreach{Since: breach.Since, LastSeenAt: now}
}

// RegionalRehomeSQLFailuresSustained reports whether the breach lasted long enough.
func RegionalRehomeSQLFailuresSustained(breach *RegionalRehomeSQLFailuresBreach) bool {
	if breach == nil {
		return false
	}
	return breach.LastSeenAt-breach.Since >= RegionalRehomeSQLFailuresSustainMS
}

// CombineRegionalRehomeSafety sums process and fleet snapshots.
func CombineRegionalRehomeSafety(processSafety, fleetSafety RegionalRehomeSafetySnapshot) RegionalRehomeSafetySnapshot {
	return RegionalRehomeSafetySnapshot{
		ObservedAt:                      minInt64(processSafety.ObservedAt, fleetSafety.ObservedAt),
		SQLFailures:                     processSafety.SQLFailures + fleetSafety.SQLFailures,
		Reconnects:                      fleetSafety.Reconnects,
		ControlActivityRecoveryFailures: processSafety.ControlActivityRecoveryFailures + fleetSafety.ControlActivityRecoveryFailures,
		DatabasePoolWaiting:             maxInt64(processSafety.DatabasePoolWaiting, fleetSafety.DatabasePoolWaiting),
		DatabasePoolWaitersMax:          maxInt64(processSafety.DatabasePoolWaitersMax, fleetSafety.DatabasePoolWaitersMax),
		DatabasePoolWaitMsMax:           maxInt64(processSafety.DatabasePoolWaitMsMax, fleetSafety.DatabasePoolWaitMsMax),
	}
}

// RegionalRehomePollTelemetry aggregates one line per minute.
type RegionalRehomePollTelemetry struct {
	write                          func(line string)
	windowStartedAt                *int64
	gates                          map[RegionalRehomePollGate]int64
	candidates                     int64
	selectionSamplesMs             []float64
	skippedOffRegionSourceCellsMax int64
}

// NewRegionalRehomePollTelemetry constructs telemetry.
func NewRegionalRehomePollTelemetry(write func(line string)) *RegionalRehomePollTelemetry {
	if write == nil {
		write = func(line string) { warnLine(line) }
	}
	return &RegionalRehomePollTelemetry{write: write, gates: emptyRegionalRehomeGates()}
}

func emptyRegionalRehomeGates() map[RegionalRehomePollGate]int64 {
	return map[RegionalRehomePollGate]int64{
		RegionalRehomePollOpen:                     0,
		RegionalRehomePollCohortZero:               0,
		RegionalRehomePollProcessSafetyUnavailable: 0,
		RegionalRehomePollControlClosed:            0,
		RegionalRehomePollBudgetClosed:             0,
		RegionalRehomePollFleetSafety:              0,
	}
}

// Record records one poll.
func (t *RegionalRehomePollTelemetry) Record(input RegionalRehomePollRecord) {
	if t.windowStartedAt == nil {
		t.windowStartedAt = &input.Now
	}
	t.gates[input.Gate]++
	t.candidates += input.Candidates
	if input.SelectionMs != nil {
		t.selectionSamplesMs = append(t.selectionSamplesMs, *input.SelectionMs)
	}
	if input.SkippedOffRegionSourceCells > t.skippedOffRegionSourceCellsMax {
		t.skippedOffRegionSourceCellsMax = input.SkippedOffRegionSourceCells
	}
	if input.Now-*t.windowStartedAt < RegionalRehomePollSummaryIntervalMS {
		return
	}
	var polls int64
	for _, count := range t.gates {
		polls += count
	}
	payload := map[string]any{
		"event":                       "orca_relay_regional_rehome_poll_summary",
		"windowMs":                    input.Now - *t.windowStartedAt,
		"polls":                       polls,
		"candidates":                  t.candidates,
		"selectionMsMax":              roundTelemetry(maxFloat(0, maxFloatSlice(t.selectionSamplesMs))),
		"selectionMsP95":              roundTelemetry(percentileValue(t.selectionSamplesMs, 0.95)),
		"skippedOffRegionSourceCells": t.skippedOffRegionSourceCellsMax,
	}
	for gate, count := range t.gates {
		payload[string(gate)] = count
	}
	line, _ := json.Marshal(payload)
	t.write(string(line))
	t.windowStartedAt = &input.Now
	t.gates = emptyRegionalRehomeGates()
	t.candidates = 0
	t.selectionSamplesMs = nil
	t.skippedOffRegionSourceCellsMax = 0
}

// RegionalRehomePollRecord is one poll record.
type RegionalRehomePollRecord struct {
	Now                         int64
	Gate                        RegionalRehomePollGate
	Candidates                  int64
	SelectionMs                 *float64
	SkippedOffRegionSourceCells int64
}

func roundTelemetry(value float64) float64 {
	return math.Round(value*100) / 100
}

func maxFloat(left, right float64) float64 {
	if left > right {
		return left
	}
	return right
}

func maxFloatSlice(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	maximum := values[0]
	for _, value := range values[1:] {
		if value > maximum {
			maximum = value
		}
	}
	return maximum
}

func minInt64(left, right int64) int64 {
	if left < right {
		return left
	}
	return right
}

func maxInt64(left, right int64) int64 {
	if left > right {
		return left
	}
	return right
}

var _ = sort.Float64s
