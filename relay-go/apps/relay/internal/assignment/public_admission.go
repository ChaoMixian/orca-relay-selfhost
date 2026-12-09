package assignment

// Port of cloud/apps/relay/src/assignment/public-admission/public-assignment-admission.ts
// and drain-return-admission.ts.

import (
	"context"
	"sync"
	"time"
)

// AssignmentAdmissionRejection is the admission rejection reason.
type AssignmentAdmissionRejection string

const (
	AdmissionHostInFlight        AssignmentAdmissionRejection = "host-in-flight"
	AdmissionHostRateLimited     AssignmentAdmissionRejection = "host-rate-limited"
	AdmissionQueueFull           AssignmentAdmissionRejection = "queue-full"
	AdmissionWaitTimeout         AssignmentAdmissionRejection = "wait-timeout"
	AdmissionSuperseded          AssignmentAdmissionRejection = "superseded"
	AdmissionReservedUnavailable AssignmentAdmissionRejection = "reserved-unavailable"
)

const maxTrackedAdmissionHosts = 4_096

type admissionLeaseKind string

const (
	admissionLeasePlacement   admissionLeaseKind = "placement"
	admissionLeaseReserved    admissionLeaseKind = "reserved"
	admissionLeaseDrainReturn admissionLeaseKind = "drain-return"
)

// AssignmentAdmissionLease is one admission permit.
type AssignmentAdmissionLease struct {
	once    sync.Once
	release func()
}

// Release releases the permit.
func (l *AssignmentAdmissionLease) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		if l.release != nil {
			l.release()
		}
	})
}

type pendingAssignment struct {
	relayHostID    string
	resolve        chan *AssignmentAdmissionLease
	cancelWait     func()
	notifyRejected func(AssignmentAdmissionRejection)
	rejection      AssignmentAdmissionRejection
}

// RelayPublicAssignmentAdmission bounds public assignment concurrency.
type RelayPublicAssignmentAdmission struct {
	mutex   sync.Mutex
	options RelayPublicAssignmentAdmissionOptions

	active                       int64
	activeReserved               int64
	activeDrainReturn            int64
	activeDrainReturnHosts       map[string]bool
	queuedDrainReturnHosts       map[string]bool
	lastDrainReturnAttemptByHost map[string]int64
	pendingDrainReturns          []*pendingAssignment
	activeAssignmentHosts        map[string]bool
	activeReservedHosts          map[string]bool
	queuedAssignmentHosts        map[string]bool
	lastAttemptByHost            map[string]int64
	lastReservedAttemptByHost    map[string]int64
	pendingAssignments           []*pendingAssignment
	pendingReserved              *pendingAssignment
}

// RelayPublicAssignmentAdmissionOptions configures admission.
type RelayPublicAssignmentAdmissionOptions struct {
	MaxConcurrent            int64
	MaxQueued                *int64
	WaitMs                   *int64
	MaxReservedConcurrent    *int64
	ReservedWaitMs           *int64
	MaxDrainReturnConcurrent *int64
	MaxDrainReturnQueued     *int64
	DrainReturnWaitMs        *int64
	DrainReturnMinIntervalMs *int64
	MinIntervalMs            int64
	Now                      func() int64
	Schedule                 func(callback func(), delayMs int64) func()
	OnRejected               func(AssignmentAdmissionRejection)
}

// NewRelayPublicAssignmentAdmission constructs admission.
func NewRelayPublicAssignmentAdmission(options RelayPublicAssignmentAdmissionOptions) *RelayPublicAssignmentAdmission {
	return &RelayPublicAssignmentAdmission{
		options:                      options,
		activeDrainReturnHosts:       make(map[string]bool),
		queuedDrainReturnHosts:       make(map[string]bool),
		lastDrainReturnAttemptByHost: make(map[string]int64),
		activeAssignmentHosts:        make(map[string]bool),
		activeReservedHosts:          make(map[string]bool),
		queuedAssignmentHosts:        make(map[string]bool),
		lastAttemptByHost:            make(map[string]int64),
		lastReservedAttemptByHost:    make(map[string]int64),
	}
}

func (a *RelayPublicAssignmentAdmission) now() int64 {
	if a.options.Now != nil {
		return a.options.Now()
	}
	return nowMillis()
}

// QueuedDrainReturns is the drain-return queue length.
func (a *RelayPublicAssignmentAdmission) QueuedDrainReturns() int {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	return len(a.pendingDrainReturns)
}

// AcquireDrainReturn acquires a drain-return permit.
func (a *RelayPublicAssignmentAdmission) AcquireDrainReturn(ctx context.Context, relayHostID string, notifyRejected func(AssignmentAdmissionRejection)) (*AssignmentAdmissionLease, AssignmentAdmissionRejection) {
	a.mutex.Lock()
	now := a.now()
	if a.activeDrainReturnHosts[relayHostID] || a.queuedDrainReturnHosts[relayHostID] {
		a.mutex.Unlock()
		a.reject(admissionDisabledNotify, AdmissionHostInFlight, notifyRejected)
		return nil, AdmissionHostInFlight
	}
	lastAttempt, hasLast := a.lastDrainReturnAttemptByHost[relayHostID]
	minInterval := int64(0)
	if a.options.DrainReturnMinIntervalMs != nil {
		minInterval = *a.options.DrainReturnMinIntervalMs
	}
	if hasLast && now-lastAttempt < minInterval {
		a.mutex.Unlock()
		a.reject(admissionDisabledNotify, AdmissionHostRateLimited, notifyRejected)
		return nil, AdmissionHostRateLimited
	}
	if len(a.pendingDrainReturns) == 0 && a.canGrantDrainReturnLocked() {
		a.recordAttempt(a.lastDrainReturnAttemptByHost, relayHostID, now)
		lease := a.createLeaseLocked(relayHostID, admissionLeaseDrainReturn)
		a.mutex.Unlock()
		return lease, ""
	}
	maxQueued := int64(0)
	if a.options.MaxDrainReturnQueued != nil {
		maxQueued = *a.options.MaxDrainReturnQueued
	}
	if int64(len(a.pendingDrainReturns)) >= maxQueued {
		a.mutex.Unlock()
		a.reject(admissionDisabledNotify, AdmissionQueueFull, notifyRejected)
		return nil, AdmissionQueueFull
	}
	pending := &pendingAssignment{
		relayHostID: relayHostID, resolve: make(chan *AssignmentAdmissionLease, 1),
		notifyRejected: notifyRejected,
	}
	a.pendingDrainReturns = append(a.pendingDrainReturns, pending)
	a.queuedDrainReturnHosts[relayHostID] = true
	waitMs := int64(1_000)
	if a.options.DrainReturnWaitMs != nil {
		waitMs = *a.options.DrainReturnWaitMs
	}
	var cancel func()
	schedule := a.options.Schedule
	if schedule == nil {
		schedule = defaultAdmissionSchedule
	}
	cancel = schedule(func() {
		a.mutex.Lock()
		index := indexOfPending(a.pendingDrainReturns, pending)
		if index >= 0 {
			a.pendingDrainReturns = append(a.pendingDrainReturns[:index], a.pendingDrainReturns[index+1:]...)
			delete(a.queuedDrainReturnHosts, relayHostID)
			a.mutex.Unlock()
			a.reject(admissionDisabledNotify, AdmissionWaitTimeout, notifyRejected)
			pending.rejection = AdmissionWaitTimeout
			pending.resolve <- nil
			return
		}
		a.mutex.Unlock()
	}, waitMs)
	pending.cancelWait = cancel
	a.mutex.Unlock()
	select {
	case lease := <-pending.resolve:
		if lease == nil {
			return nil, pending.rejection
		}
		return lease, ""
	case <-ctx.Done():
		a.removePendingDrainReturn(pending)
		return nil, AdmissionWaitTimeout
	}
}

// Acquire acquires a placement permit.
func (a *RelayPublicAssignmentAdmission) Acquire(ctx context.Context, relayHostID string, notifyRejected func(AssignmentAdmissionRejection)) (*AssignmentAdmissionLease, AssignmentAdmissionRejection) {
	a.mutex.Lock()
	now := a.now()
	if a.activeAssignmentHosts[relayHostID] || a.activeReservedHosts[relayHostID] ||
		a.queuedAssignmentHosts[relayHostID] ||
		(a.pendingReserved != nil && a.pendingReserved.relayHostID == relayHostID) {
		a.mutex.Unlock()
		a.reject(true, AdmissionHostInFlight, notifyRejected)
		return nil, AdmissionHostInFlight
	}
	if lastAttempt, present := a.lastAttemptByHost[relayHostID]; present && now-lastAttempt < a.options.MinIntervalMs {
		a.mutex.Unlock()
		a.reject(true, AdmissionHostRateLimited, notifyRejected)
		return nil, AdmissionHostRateLimited
	}
	if a.active < a.options.MaxConcurrent && a.pendingReserved == nil && len(a.pendingAssignments) == 0 {
		a.recordAttempt(a.lastAttemptByHost, relayHostID, now)
		lease := a.createLeaseLocked(relayHostID, admissionLeasePlacement)
		a.mutex.Unlock()
		return lease, ""
	}
	maxQueued := int64(0)
	if a.options.MaxQueued != nil {
		maxQueued = *a.options.MaxQueued
	}
	if int64(len(a.pendingAssignments)) >= maxQueued {
		a.mutex.Unlock()
		a.reject(true, AdmissionQueueFull, notifyRejected)
		return nil, AdmissionQueueFull
	}
	pending := &pendingAssignment{relayHostID: relayHostID, resolve: make(chan *AssignmentAdmissionLease, 1), notifyRejected: notifyRejected}
	a.pendingAssignments = append(a.pendingAssignments, pending)
	a.queuedAssignmentHosts[relayHostID] = true
	waitMs := int64(1_000)
	if a.options.WaitMs != nil {
		waitMs = *a.options.WaitMs
	}
	schedule := a.options.Schedule
	if schedule == nil {
		schedule = defaultAdmissionSchedule
	}
	cancel := schedule(func() {
		a.mutex.Lock()
		index := indexOfPending(a.pendingAssignments, pending)
		if index < 0 {
			a.mutex.Unlock()
			return
		}
		a.pendingAssignments = append(a.pendingAssignments[:index], a.pendingAssignments[index+1:]...)
		delete(a.queuedAssignmentHosts, relayHostID)
		a.reject(true, AdmissionWaitTimeout, notifyRejected)
		a.mutex.Unlock()
		pending.rejection = AdmissionWaitTimeout
		pending.resolve <- nil
		a.mutex.Lock()
		a.grantPendingDrainReturnsLocked()
		a.mutex.Unlock()
	}, waitMs)
	pending.cancelWait = cancel
	a.mutex.Unlock()
	select {
	case lease := <-pending.resolve:
		if lease == nil {
			return nil, pending.rejection
		}
		return lease, ""
	case <-ctx.Done():
		a.removePendingAssignment(pending)
		return nil, AdmissionWaitTimeout
	}
}

// AcquireReserved acquires a reserved permit.
func (a *RelayPublicAssignmentAdmission) AcquireReserved(ctx context.Context, relayHostID string, notifyRejected func(AssignmentAdmissionRejection)) (*AssignmentAdmissionLease, AssignmentAdmissionRejection) {
	a.mutex.Lock()
	maxReservedConcurrent := int64(0)
	if a.options.MaxReservedConcurrent != nil {
		maxReservedConcurrent = *a.options.MaxReservedConcurrent
	}
	now := a.now()
	lastAttempt, hasLast := a.lastReservedAttemptByHost[relayHostID]
	if maxReservedConcurrent == 0 || a.activeReserved >= maxReservedConcurrent {
		a.mutex.Unlock()
		a.reject(true, AdmissionReservedUnavailable, notifyRejected)
		return nil, AdmissionReservedUnavailable
	}
	if a.activeReservedHosts[relayHostID] {
		a.mutex.Unlock()
		a.reject(true, AdmissionHostInFlight, notifyRejected)
		return nil, AdmissionHostInFlight
	}
	if a.pendingReserved != nil {
		a.mutex.Unlock()
		a.reject(true, AdmissionReservedUnavailable, notifyRejected)
		return nil, AdmissionReservedUnavailable
	}
	if hasLast && now-lastAttempt < a.options.MinIntervalMs {
		a.mutex.Unlock()
		a.reject(true, AdmissionHostRateLimited, notifyRejected)
		return nil, AdmissionHostRateLimited
	}
	a.cancelQueuedAssignmentLocked(relayHostID)
	if a.active < a.options.MaxConcurrent && !a.activeAssignmentHosts[relayHostID] {
		a.recordAttempt(a.lastReservedAttemptByHost, relayHostID, now)
		lease := a.createLeaseLocked(relayHostID, admissionLeaseReserved)
		a.mutex.Unlock()
		return lease, ""
	}
	pending := &pendingAssignment{relayHostID: relayHostID, resolve: make(chan *AssignmentAdmissionLease, 1), notifyRejected: notifyRejected}
	a.pendingReserved = pending
	waitMs := int64(1_000)
	if a.options.ReservedWaitMs != nil {
		waitMs = *a.options.ReservedWaitMs
	}
	schedule := a.options.Schedule
	if schedule == nil {
		schedule = defaultAdmissionSchedule
	}
	cancel := schedule(func() {
		a.mutex.Lock()
		if a.pendingReserved != pending {
			a.mutex.Unlock()
			return
		}
		a.pendingReserved = nil
		a.reject(true, AdmissionWaitTimeout, notifyRejected)
		a.mutex.Unlock()
		pending.rejection = AdmissionWaitTimeout
		pending.resolve <- nil
		a.mutex.Lock()
		a.grantPendingAssignmentsLocked()
		a.grantPendingDrainReturnsLocked()
		a.mutex.Unlock()
	}, waitMs)
	pending.cancelWait = cancel
	a.mutex.Unlock()
	select {
	case lease := <-pending.resolve:
		if lease == nil {
			return nil, AdmissionWaitTimeout
		}
		return lease, ""
	case <-ctx.Done():
		a.mutex.Lock()
		if a.pendingReserved == pending {
			a.pendingReserved = nil
		}
		a.mutex.Unlock()
		return nil, AdmissionWaitTimeout
	}
}

func (a *RelayPublicAssignmentAdmission) createLeaseLocked(relayHostID string, kind admissionLeaseKind) *AssignmentAdmissionLease {
	a.active++
	switch kind {
	case admissionLeaseReserved:
		a.activeReserved++
		a.activeReservedHosts[relayHostID] = true
	case admissionLeaseDrainReturn:
		a.activeDrainReturn++
		a.activeDrainReturnHosts[relayHostID] = true
	default:
		a.activeAssignmentHosts[relayHostID] = true
	}
	lease := &AssignmentAdmissionLease{}
	lease.release = func() {
		a.mutex.Lock()
		a.active--
		if a.active < 0 {
			a.active = 0
		}
		switch kind {
		case admissionLeaseReserved:
			a.activeReserved--
			if a.activeReserved < 0 {
				a.activeReserved = 0
			}
			delete(a.activeReservedHosts, relayHostID)
		case admissionLeaseDrainReturn:
			a.activeDrainReturn--
			if a.activeDrainReturn < 0 {
				a.activeDrainReturn = 0
			}
			delete(a.activeDrainReturnHosts, relayHostID)
		default:
			delete(a.activeAssignmentHosts, relayHostID)
		}
		a.grantPendingReservedLocked()
		a.grantPendingAssignmentsLocked()
		a.grantPendingDrainReturnsLocked()
		a.mutex.Unlock()
	}
	return lease
}

func (a *RelayPublicAssignmentAdmission) canGrantDrainReturnLocked() bool {
	maxDrainReturnConcurrent := int64(0)
	if a.options.MaxDrainReturnConcurrent != nil {
		maxDrainReturnConcurrent = *a.options.MaxDrainReturnConcurrent
	}
	return a.activeDrainReturn < maxDrainReturnConcurrent &&
		a.active < a.options.MaxConcurrent &&
		a.pendingReserved == nil &&
		len(a.pendingAssignments) == 0
}

func (a *RelayPublicAssignmentAdmission) grantPendingDrainReturnsLocked() {
	for len(a.pendingDrainReturns) > 0 && a.canGrantDrainReturnLocked() {
		pending := a.pendingDrainReturns[0]
		a.pendingDrainReturns = a.pendingDrainReturns[1:]
		delete(a.queuedDrainReturnHosts, pending.relayHostID)
		pending.cancelWait()
		a.recordAttempt(a.lastDrainReturnAttemptByHost, pending.relayHostID, a.now())
		pending.resolve <- a.createLeaseLocked(pending.relayHostID, admissionLeaseDrainReturn)
	}
}

func (a *RelayPublicAssignmentAdmission) grantPendingReservedLocked() {
	pending := a.pendingReserved
	if pending == nil || a.active >= a.options.MaxConcurrent || a.activeAssignmentHosts[pending.relayHostID] {
		return
	}
	a.pendingReserved = nil
	pending.cancelWait()
	a.recordAttempt(a.lastReservedAttemptByHost, pending.relayHostID, a.now())
	pending.resolve <- a.createLeaseLocked(pending.relayHostID, admissionLeaseReserved)
}

func (a *RelayPublicAssignmentAdmission) grantPendingAssignmentsLocked() {
	for a.pendingReserved == nil && a.active < a.options.MaxConcurrent && len(a.pendingAssignments) > 0 {
		pending := a.pendingAssignments[0]
		a.pendingAssignments = a.pendingAssignments[1:]
		delete(a.queuedAssignmentHosts, pending.relayHostID)
		pending.cancelWait()
		a.recordAttempt(a.lastAttemptByHost, pending.relayHostID, a.now())
		pending.resolve <- a.createLeaseLocked(pending.relayHostID, admissionLeasePlacement)
	}
}

func (a *RelayPublicAssignmentAdmission) cancelQueuedAssignmentLocked(relayHostID string) {
	for index, pending := range a.pendingAssignments {
		if pending.relayHostID != relayHostID {
			continue
		}
		a.pendingAssignments = append(a.pendingAssignments[:index], a.pendingAssignments[index+1:]...)
		delete(a.queuedAssignmentHosts, relayHostID)
		pending.cancelWait()
		a.reject(true, AdmissionSuperseded, pending.notifyRejected)
		pending.rejection = AdmissionSuperseded
		pending.resolve <- nil
		return
	}
}

const admissionDisabledNotify = false

func (a *RelayPublicAssignmentAdmission) reject(placement bool, reason AssignmentAdmissionRejection, notify func(AssignmentAdmissionRejection)) {
	if placement && a.options.OnRejected != nil {
		a.options.OnRejected(reason)
	}
	if notify != nil {
		notify(reason)
	}
}

func (a *RelayPublicAssignmentAdmission) recordAttempt(attempts map[string]int64, relayHostID string, now int64) {
	delete(attempts, relayHostID)
	attempts[relayHostID] = now
	if len(attempts) > maxTrackedAdmissionHosts {
		for oldest := range attempts {
			delete(attempts, oldest)
			break
		}
	}
}

func indexOfPending(pending []*pendingAssignment, target *pendingAssignment) int {
	for index, value := range pending {
		if value == target {
			return index
		}
	}
	return -1
}

func (a *RelayPublicAssignmentAdmission) removePendingDrainReturn(target *pendingAssignment) {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	index := indexOfPending(a.pendingDrainReturns, target)
	if index >= 0 {
		a.pendingDrainReturns = append(a.pendingDrainReturns[:index], a.pendingDrainReturns[index+1:]...)
		delete(a.queuedDrainReturnHosts, target.relayHostID)
	}
}

func (a *RelayPublicAssignmentAdmission) removePendingAssignment(target *pendingAssignment) {
	a.mutex.Lock()
	defer a.mutex.Unlock()
	index := indexOfPending(a.pendingAssignments, target)
	if index >= 0 {
		a.pendingAssignments = append(a.pendingAssignments[:index], a.pendingAssignments[index+1:]...)
		delete(a.queuedAssignmentHosts, target.relayHostID)
	}
}

func defaultAdmissionSchedule(callback func(), delayMs int64) func() {
	timer := time.AfterFunc(time.Duration(delayMs)*time.Millisecond, callback)
	return func() { timer.Stop() }
}

// DrainReturnGrant and deferral shapes.
type DrainReturnGrant struct {
	Kind              string // admitted | deferred
	Lease             *AssignmentAdmissionLease
	Reason            AssignmentAdmissionRejection
	RetryAfterSeconds int64
}

const (
	DrainReturnMinRetryAfterSeconds int64 = 2
	drainReturnInitialServiceMS           = 860
	drainReturnServiceMSFloor             = 20
	drainReturnServiceMSCeiling           = 15_000
	drainReturnServiceEWMAWeight          = 0.2
	drainReturnMaxReservations            = 4_096
)

// DrainReturnLane is the admission surface drain return reads.
type DrainReturnLane interface {
	AcquireDrainReturn(ctx context.Context, relayHostID string, notify func(AssignmentAdmissionRejection)) (*AssignmentAdmissionLease, AssignmentAdmissionRejection)
	QueuedDrainReturns() int
}

// RelayDrainReturnAdmission paces drain-return admissions.
type RelayDrainReturnAdmission struct {
	mutex        sync.Mutex
	lane         DrainReturnLane
	options      RelayDrainReturnAdmissionOptions
	serviceMs    float64
	nextReturnAt float64
	reservations map[string]float64
}

// RelayDrainReturnAdmissionOptions configures drain-return admission.
type RelayDrainReturnAdmissionOptions struct {
	MaxConcurrent        int64
	MaxRetryAfterSeconds int64
	Now                  func() int64
	OnServiceMs          func(durationMs float64)
}

// NewRelayDrainReturnAdmission constructs the pacer.
func NewRelayDrainReturnAdmission(lane DrainReturnLane, options RelayDrainReturnAdmissionOptions) *RelayDrainReturnAdmission {
	return &RelayDrainReturnAdmission{
		lane: lane, options: options, serviceMs: drainReturnInitialServiceMS,
		reservations: make(map[string]float64),
	}
}

func (d *RelayDrainReturnAdmission) now() int64 {
	if d.options.Now != nil {
		return d.options.Now()
	}
	return nowMillis()
}

// Acquire acquires a drain-return grant or deferral.
func (d *RelayDrainReturnAdmission) Acquire(ctx context.Context, relayHostID string) DrainReturnGrant {
	reason := AdmissionQueueFull
	lease, rejection := d.lane.AcquireDrainReturn(ctx, relayHostID, func(value AssignmentAdmissionRejection) {
		reason = value
	})
	if lease == nil {
		if rejection != "" {
			reason = rejection
		}
		return DrainReturnGrant{Kind: "deferred", Reason: reason, RetryAfterSeconds: d.retryAfter(relayHostID, reason)}
	}
	d.mutex.Lock()
	delete(d.reservations, relayHostID)
	d.mutex.Unlock()
	startedAt := d.now()
	released := false
	wrapped := &AssignmentAdmissionLease{}
	wrapped.release = func() {
		d.mutex.Lock()
		if released {
			d.mutex.Unlock()
			return
		}
		released = true
		d.mutex.Unlock()
		d.recordService(float64(d.now() - startedAt))
		lease.Release()
	}
	return DrainReturnGrant{Kind: "admitted", Lease: wrapped}
}

func (d *RelayDrainReturnAdmission) retryAfter(relayHostID string, reason AssignmentAdmissionRejection) int64 {
	if reason == AdmissionHostRateLimited || reason == AdmissionHostInFlight {
		return DrainReturnMinRetryAfterSeconds
	}
	now := d.now()
	d.mutex.Lock()
	reserved, present := d.reservations[relayHostID]
	var returnAt float64
	if present && reserved > float64(now) {
		returnAt = reserved
	} else {
		returnAt = d.reserveReturnLocked(relayHostID, now)
	}
	d.mutex.Unlock()
	seconds := int64(mathCeil((returnAt - float64(now)) / 1_000))
	seconds = maxInt64(DrainReturnMinRetryAfterSeconds, seconds)
	if seconds > d.options.MaxRetryAfterSeconds {
		seconds = d.options.MaxRetryAfterSeconds
	}
	return seconds
}

func (d *RelayDrainReturnAdmission) reserveReturnLocked(relayHostID string, now int64) float64 {
	slotMs := d.serviceMs / float64(d.options.MaxConcurrent)
	earliestNow := float64(now) + mathMaxFloat(
		float64(DrainReturnMinRetryAfterSeconds*1_000),
		float64(d.lane.QueuedDrainReturns()+1)*slotMs,
	)
	d.nextReturnAt = mathMinFloat(
		mathMaxFloat(d.nextReturnAt+slotMs, earliestNow),
		float64(now+d.options.MaxRetryAfterSeconds*1_000),
	)
	delete(d.reservations, relayHostID)
	d.reservations[relayHostID] = d.nextReturnAt
	if len(d.reservations) > drainReturnMaxReservations {
		for oldest := range d.reservations {
			delete(d.reservations, oldest)
			break
		}
	}
	return d.nextReturnAt
}

func (d *RelayDrainReturnAdmission) recordService(durationMs float64) {
	if d.options.OnServiceMs != nil {
		d.options.OnServiceMs(durationMs)
	}
	sample := mathMinFloat(drainReturnServiceMSCeiling, mathMaxFloat(drainReturnServiceMSFloor, durationMs))
	d.serviceMs += drainReturnServiceEWMAWeight * (sample - d.serviceMs)
}

func mathCeil(value float64) float64 {
	// Local ceiling to keep the import surface tiny.
	truncated := float64(int64(value))
	if value > truncated {
		return truncated + 1
	}
	return truncated
}
