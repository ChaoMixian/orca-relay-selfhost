package main

// Port of cloud/apps/push/src/push-observability.ts.

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

var pushCounterNames = []string{
	"ip_rate_limited",
	"request_error",
	"challenge_issued",
	"challenge_rejected",
	"session_issued",
	"session_rejected",
	"device_registered",
	"device_rejected",
	"device_deleted",
	"send_queued",
	"send_dead",
	"send_rate_limited",
	"send_error",
	"delivery_sent",
	"delivery_dead",
	"delivery_error",
	"delivery_retry",
}

// PushObservability aggregates counters only. Nothing here may accept a token,
// a title, a body, or more than the first four characters of a host
// fingerprint.
type PushObservability struct {
	mu       sync.Mutex
	counters map[string]int64
	stop     chan struct{}
	started  bool
}

// NewPushObservability returns an empty counter set.
func NewPushObservability() *PushObservability {
	return &PushObservability{counters: map[string]int64{}}
}

// Record adds delta to one counter.
func (o *PushObservability) Record(name string, delta int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.counters[name] += delta
}

// Consume snapshots every counter and resets them.
func (o *PushObservability) Consume() map[string]int64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	snapshot := make(map[string]int64, len(pushCounterNames))
	for _, name := range pushCounterNames {
		snapshot[name] = o.counters[name]
	}
	o.counters = map[string]int64{}
	return snapshot
}

// Start logs a snapshot every interval.
func (o *PushObservability) Start(intervalMs int64) {
	o.mu.Lock()
	if o.started {
		o.mu.Unlock()
		return
	}
	o.started = true
	if intervalMs <= 0 {
		intervalMs = 60_000
	}
	stop := make(chan struct{})
	o.stop = stop
	o.mu.Unlock()
	go func() {
		ticker := time.NewTicker(time.Duration(intervalMs) * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				counters := o.Consume()
				empty := true
				for _, value := range counters {
					if value != 0 {
						empty = false
						break
					}
				}
				if empty {
					continue
				}
				fields := make([]byte, 0, 256)
				fields = append(fields, []byte(`{"event":"orca_push_counters"`)...)
				for _, name := range pushCounterNames {
					fields = append(fields, []byte(fmt.Sprintf(`,"%s":%d`, name, counters[name]))...)
				}
				fields = append(fields, '}')
				fmt.Fprintln(os.Stderr, string(fields))
			}
		}
	}()
}

// Stop terminates the periodic logger.
func (o *PushObservability) Stop() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.started {
		return
	}
	o.started = false
	close(o.stop)
	o.stop = nil
}

func warnEvent(fields map[string]any) {
	encoded, err := json.Marshal(fields)
	if err != nil {
		return
	}
	fmt.Fprintln(os.Stderr, string(encoded))
}
