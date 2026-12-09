package controlleases

// Port of cloud/apps/relay/src/control-leases/control-renewal-batch.ts.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sync"
	"time"
)

const (
	// CONTROL_RENEWAL_BATCH_INTERVAL_MS: one flush per cell/sec replaces ~10
	// per-host transactions; missed windows remain within the 105s lease runway.
	CONTROL_RENEWAL_BATCH_INTERVAL_MS int64 = 1_000
	// CONTROL_RENEWAL_BATCH_MAX_ROWS: bound row locks/parameters: 200 rows
	// measured ~11.5ms on 20k rows and ~9.4ms with one host wedged.
	CONTROL_RENEWAL_BATCH_MAX_ROWS = 200
	// A flush slower than this is the only latency worth a line; the metrics
	// event carries the distribution.
	controlRenewalSlowFlushMs = 250.0
)

// ControlRenewalFlush is one flush's observations.
type ControlRenewalFlush struct {
	Rows       int
	DurationMs float64
	Outcomes   map[string]int64
}

type renewalWaiter struct {
	done chan error
}

type pendingRenewal struct {
	request ControlRenewalRequest
	waiters []*renewalWaiter
}

type queuedRenewal struct {
	request ControlRenewalRequest
	waiter  *renewalWaiter
}

// ControlRenewalBatch coalesces per-host control lease renewals.
type ControlRenewalBatch struct {
	renew     func(rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error)
	logFields func() map[string]any
	observe   func(ControlRenewalFlush)

	mu       sync.Mutex
	pending  map[string]*pendingRenewal
	deferred []queuedRenewal
	timer    *time.Timer
}

// NewControlRenewalBatch constructs a batch.
func NewControlRenewalBatch(
	renew func(rows []ControlRenewalRequest) ([]ControlRenewalOutcome, error),
	logFields func() map[string]any,
	observe func(ControlRenewalFlush),
) *ControlRenewalBatch {
	if logFields == nil {
		logFields = func() map[string]any { return nil }
	}
	return &ControlRenewalBatch{
		renew:     renew,
		logFields: logFields,
		observe:   observe,
		pending:   make(map[string]*pendingRenewal),
	}
}

// Enqueue admits a renewal and waits for its outcome. A renewed lease resolves;
// every other outcome rejects with its name for unchanged session error
// routing.
func (b *ControlRenewalBatch) Enqueue(ctx context.Context, request ControlRenewalRequest) error {
	waiter := &renewalWaiter{done: make(chan error, 1)}
	b.mu.Lock()
	b.admitLocked(queuedRenewal{request: request, waiter: waiter})
	b.mu.Unlock()
	select {
	case err := <-waiter.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pendingKey is per host, not per activity: one statement updates a host's
// assignment row once, so two activities for the same host must not share a
// flush.
func pendingKey(request ControlRenewalRequest) string {
	return request.Identity.UserID + "\x00" + request.Identity.RelayHostID
}

func (b *ControlRenewalBatch) admitLocked(queued queuedRenewal) {
	key := pendingKey(queued.request)
	existing := b.pending[key]
	if existing != nil && existing.request.ActivityID != queued.request.ActivityID {
		b.deferred = append(b.deferred, queued)
		b.scheduleFlushLocked()
		return
	}
	if existing != nil {
		// A second attempt at the same lease inside one window supersedes the
		// first expiry; both callers still hear the outcome they waited for.
		merged := queued.request
		if existing.request.ExpiresAt > merged.ExpiresAt {
			merged.ExpiresAt = existing.request.ExpiresAt
		}
		existing.request = merged
		existing.waiters = append(existing.waiters, queued.waiter)
		return
	}
	b.pending[key] = &pendingRenewal{request: queued.request, waiters: []*renewalWaiter{queued.waiter}}
	if len(b.pending) >= CONTROL_RENEWAL_BATCH_MAX_ROWS {
		go b.Flush()
		return
	}
	b.scheduleFlushLocked()
}

func (b *ControlRenewalBatch) scheduleFlushLocked() {
	if b.timer != nil {
		return
	}
	b.timer = time.AfterFunc(time.Duration(CONTROL_RENEWAL_BATCH_INTERVAL_MS)*time.Millisecond, func() {
		b.mu.Lock()
		b.timer = nil
		b.mu.Unlock()
		b.Flush()
	})
}

// Flush sends the pending rows. Flushes run concurrently on purpose: a
// statement stalled in PostgreSQL must not hold back the renewals that came due
// while it was waiting.
func (b *ControlRenewalBatch) Flush() {
	b.mu.Lock()
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	batch := make([]*pendingRenewal, 0, len(b.pending))
	for _, entry := range b.pending {
		batch = append(batch, entry)
	}
	b.pending = make(map[string]*pendingRenewal)
	// Re-admitted against the empty map, so a host deferred out of this flush
	// leads the next one.
	deferred := b.deferred
	b.deferred = nil
	for _, queued := range deferred {
		b.admitLocked(queued)
	}
	b.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	startedAt := time.Now()
	requests := make([]ControlRenewalRequest, len(batch))
	for index, entry := range batch {
		requests[index] = entry.request
	}
	outcomes, err := b.renew(requests)
	if err != nil {
		for _, entry := range batch {
			for _, waiter := range entry.waiters {
				waiter.done <- err
			}
		}
		b.report(len(batch), time.Since(startedAt).Seconds()*1_000, map[string]int64{"flush_failed": int64(len(batch))})
		return
	}
	counts := make(map[string]int64)
	for index, entry := range batch {
		outcome := ControlRenewalDatabaseError
		if index < len(outcomes) {
			outcome = outcomes[index]
		}
		counts[string(outcome)]++
		for _, waiter := range entry.waiters {
			if outcome == ControlRenewalRenewed {
				waiter.done <- nil
			} else {
				waiter.done <- errors.New(string(outcome))
			}
		}
	}
	b.report(len(batch), time.Since(startedAt).Seconds()*1_000, counts)
}

func (b *ControlRenewalBatch) report(rows int, durationMs float64, outcomes map[string]int64) {
	if b.observe != nil {
		b.observe(ControlRenewalFlush{Rows: rows, DurationMs: durationMs, Outcomes: outcomes})
	}
	renewed := outcomes[string(ControlRenewalRenewed)]
	if durationMs <= controlRenewalSlowFlushMs && renewed == int64(rows) {
		return
	}
	fields := map[string]any{}
	for key, value := range b.logFields() {
		fields[key] = value
	}
	fields["event"] = "orca_relay_control_renewal_flush"
	fields["rows"] = rows
	fields["durationMs"] = int64(math.Round(durationMs))
	fields["outcomes"] = outcomes
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	println(string(encoded))
}
