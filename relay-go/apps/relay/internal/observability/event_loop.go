package observability

import (
	"sort"
	"sync"
	"time"
)

const eventLoopResolution = 20 * time.Millisecond

// eventLoopDelayMonitor stands in for Node's monitorEventLoopDelay: it records
// how late a 20ms timer fires, which is the same signal (a blocked runtime)
// rendered as the same p99/max fields.
type eventLoopDelayMonitor struct {
	mu      sync.Mutex
	samples []float64
	maximum float64

	enabled bool
	stop    chan struct{}
	done    chan struct{}
}

func (m *eventLoopDelayMonitor) enable() {
	m.mu.Lock()
	if m.enabled {
		m.mu.Unlock()
		return
	}
	m.enabled = true
	m.samples = m.samples[:0]
	m.maximum = 0
	stop := make(chan struct{})
	done := make(chan struct{})
	m.stop = stop
	m.done = done
	m.mu.Unlock()

	go func() {
		defer close(done)
		timer := time.NewTimer(eventLoopResolution)
		defer timer.Stop()
		expected := time.Now().Add(eventLoopResolution)
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				now := time.Now()
				delay := float64(now.Sub(expected).Microseconds()) / 1000
				if delay < 0 {
					delay = 0
				}
				m.mu.Lock()
				m.samples = append(m.samples, delay)
				if delay > m.maximum {
					m.maximum = delay
				}
				m.mu.Unlock()
				expected = expected.Add(eventLoopResolution)
				if expected.Before(now) {
					expected = now
				}
				timer.Reset(eventLoopResolution)
			}
		}
	}()
}

func (m *eventLoopDelayMonitor) disable() {
	m.mu.Lock()
	if !m.enabled {
		m.mu.Unlock()
		return
	}
	m.enabled = false
	stop := m.stop
	done := m.done
	m.stop = nil
	m.done = nil
	m.mu.Unlock()
	close(stop)
	<-done
	m.mu.Lock()
	m.samples = m.samples[:0]
	m.maximum = 0
	m.mu.Unlock()
}

func (m *eventLoopDelayMonitor) snapshotAndReset() (count int, p99 float64, maximum float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	count = len(m.samples)
	if count == 0 {
		m.maximum = 0
		return 0, 0, 0
	}
	sorted := append([]float64(nil), m.samples...)
	sort.Float64s(sorted)
	p99 = nearestRank(sorted, 0.99)
	maximum = m.maximum
	m.samples = m.samples[:0]
	m.maximum = 0
	return count, p99, maximum
}
