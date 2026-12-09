package database

import (
	"context"
	"math"
	"math/rand"
	"time"
)

// DatabaseStartupRetryPolicy bounds startup retries by wall-clock window, not
// attempt count.
type DatabaseStartupRetryPolicy struct {
	Attempts    int
	WindowMs    int64
	BaseDelayMs int64
	MaxDelayMs  int64
	JitterMs    int64
	// IsRetryable lets the call site own retry policy: repeated startup work
	// may be unsafe even for request-transient errors.
	IsRetryable func(error) bool
}

// DatabaseStartupRetryObserver receives retry events.
type DatabaseStartupRetryObserver struct {
	OnRetry     func(attempt int, delayMs int64, err error)
	OnRecovered func(attempts int)
	OnGaveUp    func(attempts int, err error, retryable bool)
}

func retryStartupDelayMs(policy DatabaseStartupRetryPolicy, attempt int) int64 {
	backoff := math.Min(float64(policy.BaseDelayMs)*math.Pow(2, float64(attempt-1)), float64(policy.MaxDelayMs))
	jitter := int64(0)
	if policy.JitterMs > 0 {
		jitter = rand.Int63n(policy.JitterMs + 1)
	}
	return int64(backoff) + jitter
}

// RetryTransientDatabaseStartup retries operation until the policy's wall-clock
// window or attempt count is exhausted.
func RetryTransientDatabaseStartup[T any](
	ctx context.Context,
	operation func() (T, error),
	policy DatabaseStartupRetryPolicy,
	observer DatabaseStartupRetryObserver,
) (T, error) {
	var zero T
	retryDeadline := time.Now().UnixMilli() + policy.WindowMs
	for attempt := 1; ; attempt++ {
		result, err := operation()
		if err == nil {
			if attempt > 1 && observer.OnRecovered != nil {
				observer.OnRecovered(attempt)
			}
			return result, nil
		}
		remainingMs := retryDeadline - time.Now().UnixMilli()
		retryable := IsRelayDatabaseTransientError(err)
		if policy.IsRetryable != nil {
			retryable = policy.IsRetryable(err)
		}
		if attempt == policy.Attempts || remainingMs <= 0 || !retryable {
			if observer.OnGaveUp != nil {
				observer.OnGaveUp(attempt, err, retryable)
			}
			return zero, err
		}
		delayMs := min(retryStartupDelayMs(policy, attempt), remainingMs)
		if observer.OnRetry != nil {
			observer.OnRetry(attempt, delayMs, err)
		}
		timer := time.NewTimer(time.Duration(delayMs) * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			if observer.OnGaveUp != nil {
				observer.OnGaveUp(attempt, ctx.Err(), retryable)
			}
			return zero, ctx.Err()
		case <-timer.C:
		}
	}
}
