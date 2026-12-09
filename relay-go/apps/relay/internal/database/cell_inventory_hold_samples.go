package database

import (
	"math"
	"sort"
	"sync"
)

// CellLockHoldSite labels a measured COMMIT-held lock.
type CellLockHoldSite string

const (
	CellLockHoldInventory           CellLockHoldSite = "inventory"
	CellLockHoldRehomeTargetRow     CellLockHoldSite = "rehome-target-row"
	CellLockHoldIsolatedReplacement CellLockHoldSite = "isolated-replacement"
)

// CellInventoryHoldCounts is one flushed interval of hold measurements.
type CellInventoryHoldCounts struct {
	CellInventoryHoldMsMax       float64 `json:"cellInventoryHoldMsMax"`
	CellInventoryHoldMsP95       float64 `json:"cellInventoryHoldMsP95"`
	CellInventoryHolds           int     `json:"cellInventoryHolds"`
	CellInventoryHoldMaxSite     string  `json:"cellInventoryHoldMaxSite"`
	RehomeTargetRowHoldMsMax     float64 `json:"rehomeTargetRowHoldMsMax"`
	RehomeTargetRowHolds         int     `json:"rehomeTargetRowHolds"`
	InventoryHoldMsP99           float64 `json:"inventoryHoldMsP99"`
	RehomeTargetRowHoldMsP99     float64 `json:"rehomeTargetRowHoldMsP99"`
	IsolatedReplacementHoldMsP99 float64 `json:"isolatedReplacementHoldMsP99"`
	IsolatedReplacementHolds     int     `json:"isolatedReplacementHolds"`
	CellInventoryLockUnavailable int     `json:"cellInventoryLockUnavailable"`
	CellInventoryLockTimeouts    int     `json:"cellInventoryLockTimeouts"`
}

// EmptyCellInventoryHoldCounts is the zero interval.
func EmptyCellInventoryHoldCounts() CellInventoryHoldCounts {
	return CellInventoryHoldCounts{CellInventoryHoldMaxSite: "none"}
}

// Bounded so a flush interval with heavy assignment traffic cannot grow the
// array without limit; the reservoir keeps the most recent holds.
const maxCellInventoryHoldSamples = 2_048

type cellHoldSample struct {
	holdMs float64
	site   CellLockHoldSite
}

// CellInventoryHoldSamples measures COMMIT-held lock durations to tune request
// waits. All sites feed the shared max; labels identify holders.
type CellInventoryHoldSamples struct {
	mu          sync.Mutex
	samples     []cellHoldSample
	unavailable int
	timeouts    int
}

// Record adds one held-lock duration.
func (s *CellInventoryHoldSamples) Record(holdMs float64, site CellLockHoldSite) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if math.IsNaN(holdMs) || math.IsInf(holdMs, 0) || holdMs < 0 {
		return
	}
	if site == "" {
		site = CellLockHoldInventory
	}
	if len(s.samples) == maxCellInventoryHoldSamples {
		copy(s.samples, s.samples[1:])
		s.samples = s.samples[:len(s.samples)-1]
	}
	s.samples = append(s.samples, cellHoldSample{holdMs: holdMs, site: site})
}

// RecordUnavailable counts failed acquisitions, which have no duration.
func (s *CellInventoryHoldSamples) RecordUnavailable(count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if count <= 0 {
		return
	}
	s.unavailable += count
}

// RecordLockTimeout counts expired bounded waits.
func (s *CellInventoryHoldSamples) RecordLockTimeout(count int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if count <= 0 {
		return
	}
	s.timeouts += count
}

// ConsumeCounts reads and clears the interval.
func (s *CellInventoryHoldSamples) ConsumeCounts() CellInventoryHoldCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	counts := s.readCountsLocked()
	s.samples = nil
	s.unavailable = 0
	s.timeouts = 0
	return counts
}

// ReadCounts reads without clearing.
func (s *CellInventoryHoldSamples) ReadCounts() CellInventoryHoldCounts {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readCountsLocked()
}

func (s *CellInventoryHoldSamples) readCountsLocked() CellInventoryHoldCounts {
	failures := CellInventoryHoldCounts{
		CellInventoryLockUnavailable: s.unavailable,
		CellInventoryLockTimeouts:    s.timeouts,
	}
	if len(s.samples) == 0 {
		counts := EmptyCellInventoryHoldCounts()
		counts.CellInventoryLockUnavailable = failures.CellInventoryLockUnavailable
		counts.CellInventoryLockTimeouts = failures.CellInventoryLockTimeouts
		return counts
	}
	sorted := make([]cellHoldSample, len(s.samples))
	copy(sorted, s.samples)
	sortCellHoldSamples(sorted)
	maxSample := sorted[len(sorted)-1]
	site := func(name CellLockHoldSite) []cellHoldSample {
		filtered := make([]cellHoldSample, 0, len(sorted))
		for _, sample := range sorted {
			if sample.site == name {
				filtered = append(filtered, sample)
			}
		}
		return filtered
	}
	rehome := site(CellLockHoldRehomeTargetRow)
	isolated := site(CellLockHoldIsolatedReplacement)
	return CellInventoryHoldCounts{
		CellInventoryHoldMsMax:       roundCellHold(maxSample.holdMs),
		CellInventoryHoldMsP95:       nearestRankCellHold(sorted, 0.95),
		CellInventoryHolds:           len(sorted),
		CellInventoryHoldMaxSite:     string(maxSample.site),
		RehomeTargetRowHoldMsMax:     roundCellHold(lastCellHold(rehome)),
		RehomeTargetRowHolds:         len(rehome),
		InventoryHoldMsP99:           nearestRankCellHold(site(CellLockHoldInventory), 0.99),
		RehomeTargetRowHoldMsP99:     nearestRankCellHold(rehome, 0.99),
		IsolatedReplacementHoldMsP99: nearestRankCellHold(isolated, 0.99),
		IsolatedReplacementHolds:     len(isolated),
		CellInventoryLockUnavailable: failures.CellInventoryLockUnavailable,
		CellInventoryLockTimeouts:    failures.CellInventoryLockTimeouts,
	}
}

func lastCellHold(samples []cellHoldSample) float64 {
	if len(samples) == 0 {
		return 0
	}
	return samples[len(samples)-1].holdMs
}

func sortCellHoldSamples(samples []cellHoldSample) {
	sort.Slice(samples, func(left, right int) bool { return samples[left].holdMs < samples[right].holdMs })
}

func nearestRankCellHold(sorted []cellHoldSample, rank float64) float64 {
	index := int(math.Ceil(rank*float64(len(sorted)))) - 1
	if index < 0 || index >= len(sorted) {
		return 0
	}
	return roundCellHold(sorted[index].holdMs)
}

func roundCellHold(value float64) float64 {
	return math.Round(value*1000) / 1000
}
