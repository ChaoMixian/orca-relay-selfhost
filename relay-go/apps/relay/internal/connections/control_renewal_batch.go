package connections

// Port of cloud/apps/relay/src/control-leases/control-renewal-batch.ts.

import (
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
)

// ControlRenewalBatchIntervalMs is one flush per cell per second.
const ControlRenewalBatchIntervalMs = 1_000

// ControlRenewalBatchMaxRows bounds row locks/parameters.
const ControlRenewalBatchMaxRows = 200

const controlRenewalSlowFlushMs = 250

type renewalWaiter struct {
	resolve chan struct{}
	reject  chan error
}

type pendingRenewal struct {
	request assignment.ControlRenewalRequest
	waiters []renewalWaiter
}

type queuedRenewal struct {
	request assignment.ControlRenewalRequest
	waiter  renewalWaiter
}

// ControlRenewalBatch batches per-host control renewals, preserving each
// caller's outcome contract.
type ControlRenewalBatch struct {
	renew     func(rows []assignment.ControlRenewalRequest) ([]assignment.ControlRenewalOutcome, error)
	logFields func() map[string]any
	observe   func(observability.ControlRenewalFlush)

	mu       sync.Mutex
	pending  map[string]*pendingRenewal
	deferred []queuedRenewal
	timer    *time.Timer
}

// NewControlRenewalBatch builds the batch.
func NewControlRenewalBatch(
	renew func(rows []assignment.ControlRenewalRequest) ([]assignment.ControlRenewalOutcome, error),
	logFields func() map[string]any,
	observe func(observability.ControlRenewalFlush),
) *ControlRenewalBatch {
	return &ControlRenewalBatch{
		renew:     renew,
		logFields: logFields,
		observe:   observe,
		pending:   make(map[string]*pendingRenewal),
	}
}

// Enqueue asks for one renewal; the returned channel receives nil on renewed
// and the outcome (or flush error) otherwise.
func (b *ControlRenewalBatch) Enqueue(request assignment.ControlRenewalRequest) <-chan error {
	result := make(chan error, 1)
	waiter := renewalWaiter{resolve: make(chan struct{}), reject: make(chan error, 1)}
	b.admit(queuedRenewal{request: request, waiter: waiter})
	go func() {
		select {
		case <-waiter.resolve:
			result <- nil
		case err := <-waiter.reject:
			result <- err
		}
	}()
	return result
}

func pendingKey(request assignment.ControlRenewalRequest) string {
	return request.Identity.UserID + "\x00" + request.Identity.RelayHostID
}

func (b *ControlRenewalBatch) admit(queued queuedRenewal) {
	key := pendingKey(queued.request)
	b.mu.Lock()
	existing, present := b.pending[key]
	if present && existing.request.ActivityID != queued.request.ActivityID {
		b.deferred = append(b.deferred, queued)
		b.mu.Unlock()
		b.scheduleFlush()
		return
	}
	if present {
		// A second attempt at the same lease inside one window supersedes the
		// first expiry; both callers still hear the outcome they waited for.
		if queued.request.ExpiresAt > existing.request.ExpiresAt {
			existing.request.ExpiresAt = queued.request.ExpiresAt
		}
		existing.waiters = append(existing.waiters, queued.waiter)
		b.mu.Unlock()
		return
	}
	b.pending[key] = &pendingRenewal{request: queued.request, waiters: []renewalWaiter{queued.waiter}}
	if len(b.pending) >= ControlRenewalBatchMaxRows {
		b.mu.Unlock()
		go b.Flush()
		return
	}
	b.mu.Unlock()
	b.scheduleFlush()
}

func (b *ControlRenewalBatch) scheduleFlush() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.timer != nil {
		return
	}
	b.timer = time.AfterFunc(ControlRenewalBatchIntervalMs*time.Millisecond, func() {
		b.mu.Lock()
		b.timer = nil
		b.mu.Unlock()
		b.Flush()
	})
}

// Flush renews the batch in one call.
func (b *ControlRenewalBatch) Flush() {
	b.mu.Lock()
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	batch := b.pending
	b.pending = make(map[string]*pendingRenewal)
	deferred := b.deferred
	b.deferred = nil
	b.mu.Unlock()
	// Re-admitted against the empty map, so a host deferred out of this flush
	// leads the next one.
	for _, queued := range deferred {
		b.admit(queued)
	}
	if len(batch) == 0 {
		return
	}
	startedAt := time.Now()
	requests := make([]assignment.ControlRenewalRequest, 0, len(batch))
	for _, entry := range batch {
		requests = append(requests, entry.request)
	}
	outcomes, err := b.renew(requests)
	if err != nil {
		for _, entry := range batch {
			for _, waiter := range entry.waiters {
				waiter.reject <- err
			}
		}
		b.report(len(batch), elapsedMs(startedAt), map[string]int{"flush_failed": len(batch)})
		return
	}
	counts := make(map[string]int)
	for index, request := range requests {
		entry := batch[pendingKey(request)]
		outcome := assignment.ControlRenewalDatabaseError
		if index < len(outcomes) {
			outcome = outcomes[index]
		}
		counts[string(outcome)]++
		for _, waiter := range entry.waiters {
			if outcome == assignment.ControlRenewalRenewed {
				close(waiter.resolve)
			} else {
				waiter.reject <- errors.New(string(outcome))
			}
		}
	}
	b.report(len(batch), elapsedMs(startedAt), counts)
}

func (b *ControlRenewalBatch) report(rows int, durationMs float64, outcomes map[string]int) {
	if b.observe != nil {
		b.observe(observability.ControlRenewalFlush{Rows: rows, DurationMs: durationMs, Outcomes: outcomes})
	}
	if durationMs <= controlRenewalSlowFlushMs && outcomes[string(assignment.ControlRenewalRenewed)] == rows {
		return
	}
	fields := map[string]any{
		"event":      "orca_relay_control_renewal_flush",
		"rows":       rows,
		"durationMs": int64(durationMs + 0.5),
		"outcomes":   outcomes,
	}
	if b.logFields != nil {
		for key, value := range b.logFields() {
			fields[key] = value
		}
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	log.Print(string(encoded))
}
