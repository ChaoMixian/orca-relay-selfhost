package observability

// Port of the AssignmentRejectionLogWindow behavior the observability directory
// consumes. The assignment package will own the canonical port; this local
// copy keeps the phone/post-proof logs self-contained until then.

import (
	"sync"
	"time"
)

const maxTrackedLogWindowKeys = 64

// ScheduleFunc schedules a one-shot callback and returns a cancel function.
type ScheduleFunc func(callback func(), delayMs int64) (cancel func())

type logWindow[T any] struct {
	mu       sync.Mutex
	windowMs int64
	onClose  func(key string, suppressed int, sample T)
	schedule ScheduleFunc
	windows  map[string]*logWindowEntry[T]
	order    []string
}

type logWindowEntry[T any] struct {
	suppressed int
	sample     T
	cancel     func()
}

func newLogWindow[T any](
	windowMs int64,
	onClose func(key string, suppressed int, sample T),
	schedule ScheduleFunc,
) *logWindow[T] {
	if schedule == nil {
		schedule = func(callback func(), delayMs int64) func() {
			timer := time.AfterFunc(time.Duration(delayMs)*time.Millisecond, callback)
			return func() { timer.Stop() }
		}
	}
	return &logWindow[T]{
		windowMs: windowMs,
		onClose:  onClose,
		schedule: schedule,
		windows:  map[string]*logWindowEntry[T]{},
	}
}

// admit returns true when the caller should log this rejection immediately.
func (w *logWindow[T]) admit(key string, sample T) bool {
	w.mu.Lock()
	if open, exists := w.windows[key]; exists {
		open.suppressed++
		// Keep the most recent host/reason so the closing line names a real
		// rejection.
		open.sample = sample
		w.mu.Unlock()
		return false
	}
	var evictedKey string
	var evictedSuppressed int
	var evictedSample T
	var evicted bool
	if len(w.windows) >= maxTrackedLogWindowKeys {
		evictedKey = w.order[0]
		evictedSuppressed, evictedSample, evicted = w.closeLocked(evictedKey)
	}
	entry := &logWindowEntry[T]{sample: sample, cancel: func() {}}
	w.windows[key] = entry
	w.order = append(w.order, key)
	entry.cancel = w.schedule(func() { w.close(key) }, w.windowMs)
	w.mu.Unlock()

	if evicted && evictedSuppressed > 0 && w.onClose != nil {
		w.onClose(evictedKey, evictedSuppressed, evictedSample)
	}
	return true
}

func (w *logWindow[T]) close(key string) {
	w.mu.Lock()
	suppressed, sample, ok := w.closeLocked(key)
	w.mu.Unlock()
	if ok && suppressed > 0 && w.onClose != nil {
		w.onClose(key, suppressed, sample)
	}
}

func (w *logWindow[T]) closeLocked(key string) (int, T, bool) {
	entry, exists := w.windows[key]
	if !exists {
		var zero T
		return 0, zero, false
	}
	delete(w.windows, key)
	for position, candidate := range w.order {
		if candidate == key {
			w.order = append(w.order[:position], w.order[position+1:]...)
			break
		}
	}
	entry.cancel()
	return entry.suppressed, entry.sample, true
}
