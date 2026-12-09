package assignment

// Port of cloud/apps/relay/src/assignment/assignment-rejection-log-window.ts.

import (
	"sync"
	"time"
)

const maxRejectionTrackedKeys = 64

type rejectionWindowEntry[TSample any] struct {
	suppressed int64
	sample     TSample
	cancel     func()
}

// AssignmentRejectionLogWindow suppresses repeated rejection logs per key.
type AssignmentRejectionLogWindow[TSample any] struct {
	mutex   sync.Mutex
	windows map[string]*rejectionWindowEntry[TSample]
	options AssignmentRejectionLogWindowOptions[TSample]
}

// AssignmentRejectionLogWindowOptions configures the window.
type AssignmentRejectionLogWindowOptions[TSample any] struct {
	WindowMs       int64
	OnWindowClosed func(key string, suppressed int64, sample TSample)
	// Schedule defaults to time.AfterFunc.
	Schedule func(callback func(), delayMs int64) func()
}

// NewAssignmentRejectionLogWindow constructs a window.
func NewAssignmentRejectionLogWindow[TSample any](options AssignmentRejectionLogWindowOptions[TSample]) *AssignmentRejectionLogWindow[TSample] {
	return &AssignmentRejectionLogWindow[TSample]{
		windows: make(map[string]*rejectionWindowEntry[TSample]),
		options: options,
	}
}

// Admit returns true when the caller should log this rejection immediately.
func (w *AssignmentRejectionLogWindow[TSample]) Admit(key string, sample TSample) bool {
	w.mutex.Lock()
	if open, present := w.windows[key]; present {
		open.suppressed++
		open.sample = sample
		w.mutex.Unlock()
		return false
	}
	window := &rejectionWindowEntry[TSample]{sample: sample, cancel: func() {}}
	w.windows[key] = window
	if len(w.windows) > maxRejectionTrackedKeys {
		oldest := ""
		for key := range w.windows {
			oldest = key
			break
		}
		w.mutex.Unlock()
		w.close(oldest)
		w.mutex.Lock()
	}
	schedule := w.options.Schedule
	if schedule == nil {
		schedule = func(callback func(), delayMs int64) func() {
			timer := time.AfterFunc(time.Duration(delayMs)*time.Millisecond, callback)
			return func() { timer.Stop() }
		}
	}
	w.mutex.Unlock()
	cancel := schedule(func() { w.close(key) }, w.options.WindowMs)
	w.mutex.Lock()
	if current, present := w.windows[key]; present && current == window {
		window.cancel = cancel
	} else {
		cancel()
	}
	w.mutex.Unlock()
	return true
}

func (w *AssignmentRejectionLogWindow[TSample]) close(key string) {
	w.mutex.Lock()
	window, present := w.windows[key]
	if !present {
		w.mutex.Unlock()
		return
	}
	delete(w.windows, key)
	cancel := window.cancel
	w.mutex.Unlock()
	cancel()
	if window.suppressed == 0 {
		return
	}
	if w.options.OnWindowClosed != nil {
		w.options.OnWindowClosed(key, window.suppressed, window.sample)
	}
}
