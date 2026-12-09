package main

// Port of cloud/apps/push/src/delivery/durable-push-worker.ts.

import (
	"context"
	"sync"
	"time"
)

// WorkerDrains bounds concurrent deliveries.
const WorkerDrains = 12

// DurablePushWorker drains the durable queue.
type DurablePushWorker struct {
	store      *DurablePushStore
	dispatcher *PushDispatcher
	now        func() int64
	onRetry    func()

	mu          sync.Mutex
	started     bool
	stopped     bool
	wakePending bool
	stop        chan struct{}
	drains      map[int]chan error
	nextDrain   int
}

// NewDurablePushWorker builds a worker.
func NewDurablePushWorker(store *DurablePushStore, dispatcher *PushDispatcher, now func() int64, onRetry func()) *DurablePushWorker {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &DurablePushWorker{
		store:      store,
		dispatcher: dispatcher,
		now:        now,
		onRetry:    onRetry,
		drains:     map[int]chan error{},
	}
}

// Start begins the one-second poll.
func (w *DurablePushWorker) Start() {
	w.mu.Lock()
	if w.started && !w.stopped {
		w.mu.Unlock()
		return
	}
	w.started = true
	w.stopped = false
	stop := make(chan struct{})
	w.stop = stop
	w.mu.Unlock()
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				if err := w.RunDue(ctx); err != nil {
					warnEvent(map[string]any{"event": "orca_push_worker_failed"})
				}
				cancel()
			}
		}
	}()
}

// Wake starts one drain per wake, keeping claims O(sends + drains).
func (w *DurablePushWorker) Wake() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.started || w.stopped {
		return
	}
	if len(w.drains) >= WorkerDrains {
		w.wakePending = true
		return
	}
	w.startDrainLocked()
}

func (w *DurablePushWorker) startDrainLocked() {
	id := w.nextDrain
	w.nextDrain++
	done := make(chan error, 1)
	w.drains[id] = done
	go func() {
		err := w.drain(context.Background())
		w.mu.Lock()
		delete(w.drains, id)
		if w.wakePending {
			w.wakePending = false
			w.startDrainLocked()
		}
		w.mu.Unlock()
		done <- err
		close(done)
	}()
}

// RunDue starts drains up to the concurrency bound and waits for them.
func (w *DurablePushWorker) RunDue(ctx context.Context) error {
	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return nil
	}
	for range WorkerDrains - len(w.drains) {
		w.startDrainLocked()
	}
	pending := make([]chan error, 0, len(w.drains))
	for _, done := range w.drains {
		pending = append(pending, done)
	}
	w.mu.Unlock()
	var firstErr error
	for _, done := range pending {
		select {
		case err := <-done:
			if err != nil && firstErr == nil {
				firstErr = err
			}
		case <-ctx.Done():
			if firstErr == nil {
				firstErr = ctx.Err()
			}
		}
	}
	return firstErr
}

func (w *DurablePushWorker) drain(ctx context.Context) error {
	for range 25 {
		w.mu.Lock()
		stopped := w.stopped
		w.mu.Unlock()
		if stopped {
			return nil
		}
		queued, err := w.store.Claim(ctx, func() bool {
			w.mu.Lock()
			defer w.mu.Unlock()
			return !w.stopped
		})
		if err != nil {
			return err
		}
		if queued == nil {
			return nil
		}
		delivery := BuildPushDelivery(BuildPushDeliveryInput{
			ExpiresAt:       queued.ExpiresAt,
			RegistrationID:  queued.RegistrationID,
			HostFingerprint: queued.HostFingerprint,
			Notification:    queued.Notification,
		})
		if w.now() >= queued.ExpiresAt {
			if err := w.store.Finish(ctx, queued, nil); err != nil {
				return err
			}
			continue
		}
		heartbeatStop := make(chan struct{})
		go func(delivery *QueuedPushDelivery) {
			ticker := time.NewTicker(10 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-heartbeatStop:
					return
				case <-ticker.C:
					_ = w.store.Renew(context.Background(), delivery)
				}
			}
		}(queued)
		err = w.sendQueued(ctx, queued, delivery)
		close(heartbeatStop)
		if err != nil {
			retry := int64(5000)
			_ = w.store.Finish(ctx, queued, &retry)
		}
	}
	return nil
}

func (w *DurablePushWorker) sendQueued(ctx context.Context, queued *QueuedPushDelivery, delivery PushDelivery) error {
	if queued.Attempts > 1 && w.onRetry != nil {
		w.onRetry()
	}
	outcome := w.dispatcher.SendOnce(ctx, delivery)
	var retryAfterMs *int64
	if outcome.Status == "error" && outcome.Retryable {
		backoff := int64(1000)
		exponent := queued.Attempts
		if exponent > 5 {
			exponent = 5
		}
		for range exponent {
			backoff *= 2
		}
		if backoff > 30_000 {
			backoff = 30_000
		}
		if outcome.RetryAfterMs != nil && *outcome.RetryAfterMs > backoff {
			backoff = *outcome.RetryAfterMs
		}
		retryAfterMs = &backoff
	}
	return w.store.Finish(ctx, queued, retryAfterMs)
}

// Stop halts polling and waits for in-flight drains.
func (w *DurablePushWorker) Stop() {
	w.mu.Lock()
	w.stopped = true
	w.wakePending = false
	if w.stop != nil {
		close(w.stop)
		w.stop = nil
	}
	pending := make([]chan error, 0, len(w.drains))
	for _, done := range w.drains {
		pending = append(pending, done)
	}
	w.mu.Unlock()
	for _, done := range pending {
		<-done
	}
}
