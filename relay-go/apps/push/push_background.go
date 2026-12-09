package main

// Port of cloud/apps/push/src/push-background.ts.

import (
	"context"
	"fmt"
	"time"
)

const (
	challengePruneIntervalMs = int64(60_000)
	sessionPruneIntervalMs   = int64(10 * 60_000)
	deliveryPruneIntervalMs  = int64(60_000)
)

// prune chains sweeps to prevent overlap; budget exhaustion resumes
// immediately instead of waiting another interval.
func prune(label string, run func(ctx context.Context) (PushPruneSweep, error), intervalMs int64, stop <-chan struct{}) {
	go func() {
		delay := intervalMs
		timer := time.NewTimer(time.Duration(delay) * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			overdue := time.AfterFunc(time.Duration(intervalMs)*time.Millisecond, func() {
				warnEvent(map[string]any{"event": "orca_push_prune_overdue", "target": label})
			})
			sweep, err := run(ctx)
			overdue.Stop()
			cancel()
			next := intervalMs
			if err != nil {
				warnEvent(map[string]any{
					"event":  "orca_push_prune_failed",
					"target": label,
					"error":  fmt.Sprintf("%T", err),
				})
			} else if sweep.Saturated {
				next = 0
			}
			timer.Reset(time.Duration(next) * time.Millisecond)
		}
	}()
}

func unbatchedSweep(run func(ctx context.Context) (int64, error)) func(ctx context.Context) (PushPruneSweep, error) {
	return func(ctx context.Context) (PushPruneSweep, error) {
		deleted, err := run(ctx)
		return PushPruneSweep{Deleted: deleted, Saturated: false}, err
	}
}

// StartPushBackground starts the prune sweeps and worker; the returned stop
// waits for the worker.
func StartPushBackground(config PushConfig, runtime struct {
	Challenges    *PushHostChallengeStore
	Sessions      *PushHostSessionStore
	DeliveryStore *DurablePushStore
	Worker        *DurablePushWorker
}) func() {
	if config.Mode == "validation" {
		return func() {}
	}
	stop := make(chan struct{})
	prune("challenges", unbatchedSweep(runtime.Challenges.PruneExpired), challengePruneIntervalMs, stop)
	prune("sessions", unbatchedSweep(runtime.Sessions.PruneExpired), sessionPruneIntervalMs, stop)
	prune("deliveries", func(ctx context.Context) (PushPruneSweep, error) {
		return runtime.DeliveryStore.Prune(ctx)
	}, deliveryPruneIntervalMs, stop)
	runtime.Worker.Start()
	return func() {
		close(stop)
		runtime.Worker.Stop()
	}
}
