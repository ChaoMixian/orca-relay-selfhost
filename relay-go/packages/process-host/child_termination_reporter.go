package processhost

import "sync"

// ChildTerminationReporter reports child termination at most once.
type ChildTerminationReporter struct {
	mu       sync.Mutex
	reported bool
	callback func()
}

// NewChildTerminationReporter builds a reporter for callback.
func NewChildTerminationReporter(callback func()) *ChildTerminationReporter {
	return &ChildTerminationReporter{callback: callback}
}

// Report invokes the callback once.
func (r *ChildTerminationReporter) Report() {
	r.mu.Lock()
	if r.reported {
		r.mu.Unlock()
		return
	}
	r.reported = true
	callback := r.callback
	r.mu.Unlock()
	if callback != nil {
		callback()
	}
}

// ReportIf reports only when confirmed.
func (r *ChildTerminationReporter) ReportIf(confirmed bool) {
	if confirmed {
		r.Report()
	}
}
