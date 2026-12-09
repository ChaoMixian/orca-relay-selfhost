package assignment

// Port of cloud/apps/relay/src/assignment/assignment-lease-shadow.ts.

import (
	"math"
	"sort"
	"sync"
)

// AssignmentLeaseShadowClass is one shadow bucket.
type AssignmentLeaseShadowClass string

const AssignmentLeaseShadowEvent = "orca_relay_assignment_lease_shadow"

const assignmentLeaseShadowWindowMs = 60_000
const assignmentLeaseShadowMaxDBReadSamples = 2_000

var assignmentLeaseShadowClassFields = []struct {
	class AssignmentLeaseShadowClass
	field string
}{
	{"agree", "agree"},
	{"disagree", "disagree"},
	{"absent", "absent"},
	{"expired", "expired"},
	{"bad-signature", "badSignature"},
	{"wrong-host", "wrongHost"},
	{"wrong-cell", "wrongCell"},
	{"epoch-behind", "epochBehind"},
	{"epoch-ahead", "epochAhead"},
}

// AssignmentLeaseShadowInput configures the shadow.
type AssignmentLeaseShadowInput struct {
	Enabled func() bool
	Key     []byte
	CellID  string
	Now     func() int64
	Log     func(line string)
}

// AssignmentLeaseShadow compares lease verdicts with the database.
type AssignmentLeaseShadow struct {
	mutex           sync.Mutex
	input           AssignmentLeaseShadowInput
	dbRefused       int64
	classes         map[AssignmentLeaseShadowClass]int64
	dbReadMs        []float64
	windowStartedAt int64
}

// NewAssignmentLeaseShadow constructs a shadow.
func NewAssignmentLeaseShadow(input AssignmentLeaseShadowInput) *AssignmentLeaseShadow {
	shadow := &AssignmentLeaseShadow{
		input:   input,
		classes: make(map[AssignmentLeaseShadowClass]int64),
	}
	shadow.windowStartedAt = shadow.now()
	return shadow
}

func (s *AssignmentLeaseShadow) now() int64 {
	if s.input.Now != nil {
		return s.input.Now()
	}
	return nowMillis()
}

// Check classifies when enabled; nil when the switch is off.
func (s *AssignmentLeaseShadow) Check(input AssignmentLeaseShadowCheckInput) *AssignmentLeaseClass {
	if s.input.Enabled == nil || !s.input.Enabled() {
		return nil
	}
	class := ClassifyAssignmentLease(AssignmentLeaseInput{
		Lease:       input.Lease,
		Key:         s.input.Key,
		CellID:      s.input.CellID,
		UserID:      input.UserID,
		RelayHostID: input.RelayHostID,
		HelloEpoch:  input.HelloEpoch,
	})
	return &class
}

// AssignmentLeaseShadowCheckInput is the per-hello input.
type AssignmentLeaseShadowCheckInput struct {
	Lease       *string
	UserID      string
	RelayHostID string
	HelloEpoch  int64
}

// Record records one verdict.
func (s *AssignmentLeaseShadow) Record(leaseClass AssignmentLeaseClass, dbValid bool, dbReadMs float64) {
	shadowClass := AssignmentLeaseShadowClass(leaseClass)
	if leaseClass == AssignmentLeaseValid {
		if dbValid {
			shadowClass = "agree"
		} else {
			shadowClass = "disagree"
		}
	}
	s.mutex.Lock()
	if !dbValid {
		s.dbRefused++
	}
	s.classes[shadowClass]++
	if len(s.dbReadMs) < assignmentLeaseShadowMaxDBReadSamples {
		s.dbReadMs = append(s.dbReadMs, dbReadMs)
	}
	s.mutex.Unlock()
	s.flushIfDue()
}

func (s *AssignmentLeaseShadow) flushIfDue() {
	now := s.now()
	s.mutex.Lock()
	if now-s.windowStartedAt < assignmentLeaseShadowWindowMs {
		s.mutex.Unlock()
		return
	}
	log := s.input.Log
	if log == nil {
		log = func(line string) { warnLine(line) }
	}
	classes := make(map[string]int64, len(assignmentLeaseShadowClassFields))
	for _, entry := range assignmentLeaseShadowClassFields {
		classes[entry.field] = s.classes[entry.class]
	}
	samples := append([]float64{}, s.dbReadMs...)
	windowMs := now - s.windowStartedAt
	dbRefused := s.dbRefused
	s.dbRefused = 0
	s.classes = make(map[AssignmentLeaseShadowClass]int64)
	s.dbReadMs = nil
	s.windowStartedAt = now
	s.mutex.Unlock()

	line, _ := marshalJSON(map[string]any{
		"event":     AssignmentLeaseShadowEvent,
		"cellId":    s.input.CellID,
		"windowMs":  windowMs,
		"classes":   classes,
		"dbRefused": dbRefused,
		"dbReadMs": map[string]any{
			"samples": len(samples),
			"p50":     percentileValue(samples, 0.5),
			"p99":     percentileValue(samples, 0.99),
			"max":     percentileValue(samples, 1),
		},
	})
	log(string(line))
}

// percentileValue mirrors observability/relay-observability.ts percentile.
func percentileValue(values []float64, rank float64) float64 {
	if len(values) == 0 {
		return 0
	}
	sorted := append([]float64{}, values...)
	sort.Float64s(sorted)
	index := int(math.Ceil(rank*float64(len(sorted)))) - 1
	if index < 0 {
		index = 0
	}
	if index >= len(sorted) {
		index = len(sorted) - 1
	}
	return sorted[index]
}
