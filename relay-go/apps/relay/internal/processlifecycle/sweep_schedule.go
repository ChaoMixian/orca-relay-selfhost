package processlifecycle

// Port of cloud/apps/relay/src/process-lifecycle/relay-sweep-schedule.ts.

import (
	"math"
	"math/rand/v2"
)

// Same-rollout directors otherwise contend on inventory locks together;
// longer idempotent sweep periods spread arrivals without increasing load.
const SweepJitterFraction = 0.2

// JitteredSweepIntervalMs only ever lengthens the period: a shorter one would
// raise the very load being spread.
func JitteredSweepIntervalMs(baseMs int64, random func() float64) int64 {
	if random == nil {
		random = rand.Float64
	}
	return baseMs + int64(math.Floor(random()*float64(baseMs)*SweepJitterFraction))
}
