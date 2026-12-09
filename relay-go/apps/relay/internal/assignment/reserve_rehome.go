package assignment

// Port of cloud/apps/relay/src/assignment/reserve-placement/reserve-rehome.ts.

import (
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

const (
	ReserveRehomeTargetFreeShare      = 0.1
	ReserveRehomePeerDroppedMS        = 10 * 60_000
	ReserveRehomeHostCooldownMS       = 24 * 60 * 60_000
	reserveRehomeMovedMax             = 100_000
	ReserveRehomeSourceSharePerMinute = 0.0005
	ReserveRehomeSwitchPollMS         = 30_000
	ReserveRehomeSwitchStaleMS        = 2 * 60_000
)

// RehomeSkip is a reason a reserve rehome was refused.
type RehomeSkip string

const (
	RehomeSkipSwitch             RehomeSkip = "switch"
	RehomeSkipCohort             RehomeSkip = "cohort"
	RehomeSkipPeerDropped        RehomeSkip = "peer-dropped"
	RehomeSkipMovedRecently      RehomeSkip = "moved-recently"
	RehomeSkipUnknownLeaveRegion RehomeSkip = "unknown-leave-region"
	RehomeSkipTargetRoom         RehomeSkip = "target-room"
	RehomeSkipSourceBudget       RehomeSkip = "source-budget"
	RehomeSkipNotPlaced          RehomeSkip = "not-placed"
)

// RehomeTargetRoom is target free seats and ceilings.
type RehomeTargetRoom struct {
	Free     int64
	Ceiling  int64
	Bookable bool
}

// ReserveLeave is one remembered leave.
type ReserveLeave struct {
	Region    *relaycontract.RelayRegion
	CloseCode *int
	At        int64
}

// ReserveRehomeAdmitInput is the admit input.
type ReserveRehomeAdmitInput struct {
	Identity       AssignmentIdentity
	SourceCellID   string
	SourceControls int64
	Leaves         []ReserveLeave
	Target         RehomeTargetRoom
	Now            int64
}

// ReserveRehome decides reserve rehomes on reconnect.
type ReserveRehome struct {
	mutex      sync.Mutex
	percent    int64
	switchOpen func(now int64) bool
	moved      map[string]int64
	budgets    map[string]*reserveRehomeBudget
}

type reserveRehomeBudget struct {
	tokens     float64
	refilledAt int64
}

// NewReserveRehome constructs a rehome policy.
func NewReserveRehome(percent int64, switchOpen func(now int64) bool) *ReserveRehome {
	return &ReserveRehome{
		percent:    percent,
		switchOpen: switchOpen,
		moved:      make(map[string]int64),
		budgets:    make(map[string]*reserveRehomeBudget),
	}
}

// Enabled reports whether the cohort is non-zero.
func (r *ReserveRehome) Enabled() bool { return r.percent > 0 }

// Admit returns the first failing rule, or performs the token draw.
func (r *ReserveRehome) Admit(input ReserveRehomeAdmitInput) *RehomeSkip {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if r.switchOpen == nil || !r.switchOpen(input.Now) {
		return skipPtr(RehomeSkipSwitch)
	}
	if HostCohortBucket(input.Identity) >= r.percent {
		return skipPtr(RehomeSkipCohort)
	}
	for _, leave := range input.Leaves {
		if leave.CloseCode != nil && *leave.CloseCode == int(relaycontract.RelayCloseCodePeerDropped) &&
			input.Now-leave.At <= ReserveRehomePeerDroppedMS {
			return skipPtr(RehomeSkipPeerDropped)
		}
	}
	leftRegions := make(map[string]bool)
	hasUnknownRegion := false
	for _, leave := range input.Leaves {
		if leave.Region == nil {
			hasUnknownRegion = true
			continue
		}
		leftRegions[string(*leave.Region)] = true
	}
	if hasUnknownRegion {
		return skipPtr(RehomeSkipUnknownLeaveRegion)
	}
	movedAt, moved := r.moved[hostKeyIdentity(input.Identity)]
	movedByThisDirector := moved && input.Now-movedAt < ReserveRehomeHostCooldownMS
	if len(leftRegions) > 1 || movedByThisDirector {
		return skipPtr(RehomeSkipMovedRecently)
	}
	if !input.Target.Bookable || input.Target.Ceiling <= 0 ||
		float64(input.Target.Free) < ReserveRehomeTargetFreeShare*float64(input.Target.Ceiling) {
		return skipPtr(RehomeSkipTargetRoom)
	}
	budget := r.refill(input.SourceCellID, input.SourceControls, input.Now)
	if budget.tokens < 1 {
		return skipPtr(RehomeSkipSourceBudget)
	}
	budget.tokens -= 1
	return nil
}

// Refund returns a source token when the booking was not made.
func (r *ReserveRehome) Refund(sourceCellID string) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if budget := r.budgets[sourceCellID]; budget != nil {
		budget.tokens = mathMinFloat(1, budget.tokens+1)
	}
}

// RecordMoved remembers a move.
func (r *ReserveRehome) RecordMoved(identity AssignmentIdentity, now int64) {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	key := hostKeyIdentity(identity)
	delete(r.moved, key)
	r.moved[key] = now
	if len(r.moved) > reserveRehomeMovedMax {
		for oldest := range r.moved {
			delete(r.moved, oldest)
			break
		}
	}
}

func (r *ReserveRehome) refill(cellID string, controls, now int64) *reserveRehomeBudget {
	budget := r.budgets[cellID]
	if budget == nil {
		budget = &reserveRehomeBudget{tokens: 0, refilledAt: now}
		r.budgets[cellID] = budget
	}
	minutes := mathMaxFloat(0, float64(now-budget.refilledAt)) / 60_000
	budget.tokens = mathMinFloat(1, budget.tokens+minutes*float64(controls)*ReserveRehomeSourceSharePerMinute)
	budget.refilledAt = now
	return budget
}

func skipPtr(skip RehomeSkip) *RehomeSkip { return &skip }

// ReserveRehomeSwitch caches the operator switch.
type ReserveRehomeSwitch struct {
	mutex   sync.Mutex
	read    func() (ReserveRehomeSwitchState, error)
	now     func() int64
	last    *reserveRehomeSwitchValue
	timer   *time.Ticker
	stopCh  chan struct{}
	reading bool
}

type ReserveRehomeSwitchState struct {
	Enabled   bool
	NotBefore int64
}

type reserveRehomeSwitchValue struct {
	Enabled   bool
	NotBefore int64
	ReadAt    int64
}

// NewReserveRehomeSwitch constructs the switch.
func NewReserveRehomeSwitch(read func() (ReserveRehomeSwitchState, error), now func() int64) *ReserveRehomeSwitch {
	if now == nil {
		now = nowMillis
	}
	return &ReserveRehomeSwitch{read: read, now: now}
}

// IsOpen reports the cached switch state.
func (s *ReserveRehomeSwitch) IsOpen(now int64) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	last := s.last
	return last != nil && last.Enabled && last.NotBefore <= now && now-last.ReadAt <= ReserveRehomeSwitchStaleMS
}

// Refresh reads the switch once.
func (s *ReserveRehomeSwitch) Refresh() {
	s.mutex.Lock()
	if s.reading {
		s.mutex.Unlock()
		return
	}
	s.reading = true
	readAt := s.now()
	read := s.read
	s.mutex.Unlock()
	state, err := read()
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if err != nil {
		s.last = nil
	} else {
		s.last = &reserveRehomeSwitchValue{Enabled: state.Enabled, NotBefore: state.NotBefore, ReadAt: readAt}
	}
	s.reading = false
}

// Start begins polling.
func (s *ReserveRehomeSwitch) Start() {
	s.mutex.Lock()
	if s.timer != nil {
		s.mutex.Unlock()
		return
	}
	s.timer = time.NewTicker(ReserveRehomeSwitchPollMS * time.Millisecond)
	s.stopCh = make(chan struct{})
	ticker := s.timer
	stop := s.stopCh
	s.mutex.Unlock()
	go func() {
		s.Refresh()
		for {
			select {
			case <-ticker.C:
				s.Refresh()
			case <-stop:
				return
			}
		}
	}()
}

// Stop ends polling.
func (s *ReserveRehomeSwitch) Stop() {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.timer != nil {
		s.timer.Stop()
		close(s.stopCh)
	}
	s.timer = nil
	s.stopCh = nil
}

func mathMinFloat(left, right float64) float64 {
	if left < right {
		return left
	}
	return right
}

func mathMaxFloat(left, right float64) float64 {
	if left > right {
		return left
	}
	return right
}
