package connections

// Port of cloud/apps/relay/src/connections/host-session-registry.ts: the
// registry's state, reserve-mode hooks, idle rehome and cell drain. Admission,
// activation and command handling live in host_admission.go and host_control.go.

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/assignment"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/authn"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/reservations"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/cell/seats"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/config"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/credentials"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/database"
	"github.com/Chaomixian/orca-relay-selfhost/relay-go/apps/relay/internal/observability"
	relaycontract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

// VerifyRelayToken verifies a host-control JWT.
type VerifyRelayToken func(token string) (authn.RelayTokenClaims, bool)

// HostState is a control session's lifecycle state.
type HostState string

const (
	HostStateProving   HostState = "proving"
	HostStateActive    HostState = "active"
	HostStateOrphaned  HostState = "orphaned"
	HostStateDrainOnly HostState = "drain-only"
	HostStateClosed    HostState = "closed"
)

// A host's distance to its cell moves on the scale of a rehome, not a
// heartbeat, so a short window is enough to ride out one stalled ping.
const controlRTTWindow = 8
const controlRTTLogSampleThreshold = 4
const controlRTTLogIntervalMs = 60 * 60 * 1000

// A pong claiming a multi-minute round trip is clock skew, not distance.
const controlRTTMaxPlausibleMs = 120_000

var controlActivityRenewalIntervalMs = relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs * 2

// Preserve the existing renewal runway after doubling the successful-call interval.
var controlActivityLeaseMs = relaycontract.ASSIGNMENT_LIMITS.ActivityLeaseMs +
	controlActivityRenewalIntervalMs -
	relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs

// IdleRehomeMinControlAgeMs is past the liveness close, so a host that wakes
// briefly then sleeps never gets a move.
const IdleRehomeMinControlAgeMs = 180_000

// ActivationQueueWaitMs bounds waiting behind a stalled predecessor; hosts
// abandon connects after 15s, so waiting longer only accumulates doomed
// sockets.
const ActivationQueueWaitMs = 30_000

// DrainReleaseBeforeCloseMs releases before telling the host to redial; 3s
// covers serial Asia control+phone releases (~1s each), then closes anyway.
const DrainReleaseBeforeCloseMs = 3_000

// ControlLeaseMs is the finite 6h grant.
const ControlLeaseMs = 6 * 60 * 60 * 1000

// ControlLeaseJitterMs is symmetric jitter that disperses cohorts.
const ControlLeaseJitterMs = 30 * 60 * 1000

// DemotionCloseMs keeps a demoted duplicate's splices this long, then closes
// so the desktop re-assigns.
const DemotionCloseMs = 60_000

// GenerationFloorMaxHosts bounds remembered host generations.
const GenerationFloorMaxHosts = 100_000

// ReregisterPoolShare caps flip-back registrations in flight.
const ReregisterPoolShare = 1.0 / 3.0

const reregisterTickMs = 100

// ReregisterMaxAttempts bounds refusals from a database that answered.
const ReregisterMaxAttempts = 20

// ReregisterStallLogEvery bounds an endless retry's visibility.
const ReregisterStallLogEvery = 20

// ErrRegionalRehomeAssignmentEpochMismatch is DrainHost's epoch error.
var ErrRegionalRehomeAssignmentEpochMismatch = errors.New("regional_rehome_assignment_epoch_mismatch")

// ErrRegionalRehomeAttemptConflict is DrainHost's attempt conflict.
var ErrRegionalRehomeAttemptConflict = errors.New("regional_rehome_attempt_conflict")

// HostSession is one host control session.
type HostSession struct {
	Identity            authn.RelayTokenClaims
	RelayHostID         string
	Generation          int64
	AssignmentEpoch     int64
	ControlActivityID   *string
	ControlResumeSecret string
	AppVersion          string
	State               HostState
	Socket              Socket
	ControlWiredAt      int64
	LeaseExpiresAt      int64
	OrphanTimer         *time.Timer
	heartbeatStop       chan struct{}
	LastPongAt          int64
	// PendingPingAt is the `t` of the ping still waiting for its echo.
	PendingPingAt                   *int64
	ControlRTTSamplesMs             []int64
	ControlRTTLoggedAt              *int64
	AuthorityRevision               int64
	ActivityRenewalDueAt            int64
	ActivityRenewalAttempt          int64
	ActivityRenewalCompletedAttempt int64
	ActiveConnIDs                   map[string]struct{}
	ActiveSplices                   map[string]SpliceCloseFunc
	PendingConns                    map[string]*PendingConnection
	// ClosingCounts is captured before teardown drains maps.
	ClosingCounts          *closingCounts
	RegionalDrainAttemptID *string
	RegionalDrainTimer     *time.Timer
	RegionalDrainExpiresAt *int64
}

type closingCounts struct {
	splices int64
	pending int64
}

// PendingConnection is a phone waiting for its host data leg.
type PendingConnection struct {
	ConnID               string
	ConnTicket           string
	Reservation          credentials.CredentialReservation
	Client               Socket
	AttachTimer          *time.Timer
	CredentialActivityID *string
	PhonePath            string
	CapacityReservation  PendingHostDataReservation
	Timing               ClientAcceptTiming
}

// ClientAcceptTiming carries the phone-side accept clock across to the
// desktop's data leg.
type ClientAcceptTiming struct {
	StartedAt  int64
	ConnOpenAt int64
	StageMs    map[string]int64
}

// SeatState implements SeatBackingSession.
func (s *HostSession) SeatState() string { return string(s.State) }

// HasSeatSocket implements SeatBackingSession.
func (s *HostSession) HasSeatSocket() bool { return s.Socket != nil }

// SeatAssignmentEpoch implements SeatBackingSession.
func (s *HostSession) SeatAssignmentEpoch() int64 { return s.AssignmentEpoch }

// SeatGeneration implements SeatBackingSession.
func (s *HostSession) SeatGeneration() int64 { return s.Generation }

type reregistrationEntry struct {
	key        string
	generation int64
	attempts   int64
	stalls     int64
	dueAt      int64
}

type reregistrationState struct {
	queue             []*reregistrationEntry
	seen              map[string]struct{}
	inFlight          int64
	cellDelta         int64
	cellWriteInFlight bool
	timer             *time.Ticker
	stop              chan struct{}
	stopOnce          sync.Once
}

func (s *reregistrationState) halt() {
	s.stopOnce.Do(func() { close(s.stop) })
}

type idleAttempt struct {
	attemptID    string
	authorityKey string
	done         chan struct{}
	result       relaycontract.IdleRegionalRehomeResult
	err          error
}

type activationQueueEntry struct {
	sem  chan struct{}
	refs int
}

// HostSessionRegistry owns live host sessions and pending phone attachments.
type HostSessionRegistry struct {
	mu                    sync.Mutex
	cfg                   config.RelayConfig
	verifyRelayToken      VerifyRelayToken
	store                 *credentials.RelayCredentialStore
	assignments           *assignment.RelayAssignmentStore
	queuedByteBudget      *ProcessQueuedByteBudget
	observer              observability.RelayRuntimeObserver
	now                   func() int64
	random                func() float64
	cellIncarnation       string
	assignmentLeaseShadow *assignment.AssignmentLeaseShadow
	reserveAdmission      CellReserveAdmission

	sessions             map[string]*HostSession
	pendingConnOwners    map[string]*HostSession
	activationQueues     map[string]*activationQueueEntry
	hostCloseReasons     *HostCloseReasonMemory
	hostCapabilities     map[Socket]map[string]struct{}
	draining             bool
	drainTimers          map[*time.Timer]struct{}
	drainSentHosts       map[string]struct{}
	seatLog              *seats.CellSeatLog
	postProofCloses      *observability.PostProofCloseLog
	phoneConnections     *observability.PhoneConnectionLog
	memoryConfirmations  *credentials.MemoryResumeConfirmations
	demotedSeats         map[string]Socket
	seatDrift            *seats.SeatDriftConfirmation
	generationFloors     map[string]int64
	generationFloorOrder []string
	reregistration       *reregistrationState
	idleWork             map[string]int64
	idleAttempts         map[string]*idleAttempt
	controlRenewals      *ControlRenewalBatch
}

// NewHostSessionRegistry builds the registry.
func NewHostSessionRegistry(
	cfg config.RelayConfig,
	verifyRelayToken VerifyRelayToken,
	store *credentials.RelayCredentialStore,
	assignments *assignment.RelayAssignmentStore,
	queuedByteBudget *ProcessQueuedByteBudget,
	observer observability.RelayRuntimeObserver,
	options *Options,
) *HostSessionRegistry {
	now := defaultNow
	random := func() float64 { return 0.5 }
	optionsValue := Options{}
	if options != nil {
		optionsValue = *options
	}
	if optionsValue.Now != nil {
		now = optionsValue.Now
	}
	if optionsValue.Random != nil {
		random = optionsValue.Random
	}
	registry := &HostSessionRegistry{
		cfg:                   cfg,
		verifyRelayToken:      verifyRelayToken,
		store:                 store,
		assignments:           assignments,
		queuedByteBudget:      queuedByteBudget,
		observer:              observer,
		now:                   now,
		random:                random,
		cellIncarnation:       optionsValue.CellIncarnation,
		assignmentLeaseShadow: optionsValue.AssignmentLeaseShadow,
		reserveAdmission:      optionsValue.ReserveAdmission,
		sessions:              make(map[string]*HostSession),
		pendingConnOwners:     make(map[string]*HostSession),
		activationQueues:      make(map[string]*activationQueueEntry),
		hostCapabilities:      make(map[Socket]map[string]struct{}),
		drainTimers:           make(map[*time.Timer]struct{}),
		drainSentHosts:        make(map[string]struct{}),
		seatLog:               seats.NewCellSeatLog(seats.CELL_SEAT_LOG_CAPACITY, now),
		phoneConnections:      observability.NewPhoneConnectionLog(cfg.CellID, nil, nil),
		demotedSeats:          make(map[string]Socket),
		seatDrift:             seats.NewSeatDriftConfirmation(),
		generationFloors:      make(map[string]int64),
		idleWork:              make(map[string]int64),
		idleAttempts:          make(map[string]*idleAttempt),
	}
	registry.hostCloseReasons = NewHostCloseReasonMemory(now)
	registry.postProofCloses = observability.NewPostProofCloseLog(observer, nil, nil)
	registry.memoryConfirmations = credentials.NewMemoryResumeConfirmations(store, now, registry.recordRenewalFailure)
	registry.controlRenewals = NewControlRenewalBatch(
		func(rows []assignment.ControlRenewalRequest) ([]assignment.ControlRenewalOutcome, error) {
			if registry.assignments == nil {
				return nil, errors.New("assignment_store_unavailable")
			}
			return registry.assignments.RenewControlActivities(context.Background(), rows)
		},
		func() map[string]any { return registry.logIdentity() },
		func(flush observability.ControlRenewalFlush) {
			if registry.observer != nil {
				registry.observer.RecordControlRenewalFlush(flush)
			}
		},
	)
	return registry
}

func (r *HostSessionRegistry) key(userID, hostID string) string {
	return userID + "\x00" + hostID
}

// InReserveMode reports whether a reserve cell is admitting from memory.
func (r *HostSessionRegistry) InReserveMode() bool { return r.reserveMode() }

func (r *HostSessionRegistry) reserveMode() bool {
	return r.cfg.Role == "cell" && r.reserveAdmission != nil && r.reserveAdmission.Mode() == reservations.CellAdmitModeReserve
}

// PhonePathEffective reports the step-6 phone path; reserve mode is the only
// way memory is used.
func (r *HostSessionRegistry) PhonePathEffective() string {
	if r.reserveMode() && r.reserveAdmission.PhonePath() != nil && *r.reserveAdmission.PhonePath() == "memory" {
		return "memory"
	}
	return "db"
}

// ReregisterMemoryControls leases every memory control without disconnecting
// it. It returns how many controls were queued.
func (r *HostSessionRegistry) ReregisterMemoryControls() int64 {
	if r.cfg.Role != "cell" {
		return 0
	}
	r.mu.Lock()
	if r.reregistration != nil {
		r.reregistration.halt()
	}
	state := &reregistrationState{
		seen:  make(map[string]struct{}),
		timer: time.NewTicker(reregisterTickMs * time.Millisecond),
		stop:  make(chan struct{}),
	}
	queued := r.rescanUnleasedControlsLocked(state)
	r.reregistration = state
	r.mu.Unlock()
	go r.reregisterLoop(state)
	fields := r.mergeFields(map[string]any{
		"event":    "orca_relay_cell_reregistration_started",
		"controls": queued,
	})
	warnJSON(fields)
	return queued
}

// ReregistrationPending reports outstanding flip-back work.
func (r *HostSessionRegistry) ReregistrationPending() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.reregistration
	if state == nil {
		return 0
	}
	pending := int64(len(state.queue)) + state.inFlight
	if state.cellDelta != 0 {
		pending++
	}
	return pending
}

func (r *HostSessionRegistry) rescanUnleasedControlsLocked(state *reregistrationState) int64 {
	now := r.now()
	var queued int64
	for key, session := range r.sessions {
		if session.ControlActivityID != nil || session.State == HostStateClosed || session.Socket == nil {
			continue
		}
		seenKey := key + "\x00" + itoa64(session.Generation)
		if _, ok := state.seen[seenKey]; ok {
			continue
		}
		state.seen[seenKey] = struct{}{}
		state.queue = append(state.queue, &reregistrationEntry{
			key: key, generation: session.Generation, dueAt: now,
		})
		queued++
	}
	return queued
}

func (r *HostSessionRegistry) reregisterLoop(state *reregistrationState) {
	for {
		select {
		case <-state.stop:
			return
		case <-state.timer.C:
			if !r.reregisterTick(state) {
				return
			}
		}
	}
}

func (r *HostSessionRegistry) reregisterTick(state *reregistrationState) bool {
	r.mu.Lock()
	if r.reserveMode() || r.reregistration != state {
		state.timer.Stop()
		if r.reregistration == state {
			r.reregistration = nil
		}
		r.mu.Unlock()
		return false
	}
	r.mu.Unlock()
	r.flushReregistrationCellDelta(state)
	now := r.now()
	var flag *int64
	if r.reserveAdmission != nil {
		flag = r.reserveAdmission.ReregisterInFlight()
	}
	maxInFlight := ReregisterInFlightLimit(flag, int64(r.cfg.DatabasePoolMax))
	for {
		r.mu.Lock()
		if state.inFlight >= maxInFlight {
			r.mu.Unlock()
			break
		}
		index := -1
		for i, entry := range state.queue {
			if entry.dueAt <= now {
				index = i
				break
			}
		}
		if index < 0 {
			r.mu.Unlock()
			break
		}
		entry := state.queue[index]
		state.queue = append(state.queue[:index], state.queue[index+1:]...)
		r.mu.Unlock()
		r.reregisterOne(state, entry)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(state.queue) > 0 || state.inFlight > 0 {
		return true
	}
	if r.rescanUnleasedControlsLocked(state) > 0 {
		return true
	}
	if state.cellDelta != 0 || state.cellWriteInFlight {
		return true
	}
	state.timer.Stop()
	r.reregistration = nil
	warnJSON(r.mergeFields(map[string]any{"event": "orca_relay_cell_reregistration_finished"}))
	return false
}

func (r *HostSessionRegistry) flushReregistrationCellDelta(state *reregistrationState) {
	r.mu.Lock()
	if state.cellDelta == 0 || state.cellWriteInFlight {
		r.mu.Unlock()
		return
	}
	delta := state.cellDelta
	state.cellDelta = 0
	state.cellWriteInFlight = true
	r.mu.Unlock()
	go func() {
		var err error
		if r.assignments != nil {
			err = r.assignments.CommitCellReservationDelta(context.Background(), r.cfg.CellID, delta)
		}
		r.mu.Lock()
		if err != nil {
			state.cellDelta += delta
		}
		state.cellWriteInFlight = false
		r.mu.Unlock()
	}()
}

func (r *HostSessionRegistry) reregisterOne(state *reregistrationState, entry *reregistrationEntry) {
	r.mu.Lock()
	session, ok := r.sessions[entry.key]
	if !ok || session.State == HostStateClosed || session.Generation != entry.generation || session.ControlActivityID != nil {
		r.mu.Unlock()
		return
	}
	identity := assignment.AssignmentIdentity{UserID: session.Identity.Sub, RelayHostID: session.RelayHostID}
	epoch := session.AssignmentEpoch
	socket := session.Socket
	idleRegionalRehome := socket != nil && hasCapability(r.hostCapabilities[socket], relaycontract.RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME)
	state.inFlight++
	r.mu.Unlock()

	result, err := r.assignments.ActivateControlDeferringCell(context.Background(), identity, assignment.ControlActivationInput{
		CellID:             r.cfg.CellID,
		AssignmentEpoch:    epoch,
		Generation:         session.Generation,
		IdleRegionalRehome: idleRegionalRehome,
		CellIncarnation:    optionalStringPtr(r.cellIncarnation),
	})
	if err == nil {
		if _, markErr := r.assignments.MarkMigrationTargetRegistered(context.Background(), identity,
			r.cfg.CellID, epoch); markErr != nil {
			r.releaseActivityBestEffort(identity, result.ActivityID)
			err = markErr
		}
	}

	r.mu.Lock()
	if err == nil {
		state.cellDelta += result.ReservationDelta
		current := r.sessions[entry.key]
		valid := current == session && session.State != HostStateClosed &&
			session.Generation == entry.generation && session.AssignmentEpoch == epoch && !r.reserveMode()
		if valid {
			session.ControlActivityID = &result.ActivityID
			session.ActivityRenewalDueAt = r.now() + relaycontract.RELAY_PROTOCOL_LIMITS.ControlPingIntervalMs
		}
		state.inFlight--
		r.mu.Unlock()
		if !valid {
			r.releaseActivityBestEffort(identity, result.ActivityID)
		}
		return
	}
	if r.reregistration != state {
		state.inFlight--
		r.mu.Unlock()
		return
	}
	unanswered := database.IsRelayDatabaseTransientError(err) ||
		err.Error() == "database_lock_unavailable" ||
		errorCodeString(err) == "23505"
	current := r.sessions[entry.key] == session && session.Generation == entry.generation &&
		session.Socket != nil && session.Socket.ReadyState() == StateOpen
	if unanswered {
		if !current {
			state.inFlight--
			r.mu.Unlock()
			return
		}
		entry.stalls++
		if entry.stalls%ReregisterStallLogEvery == 0 {
			warnJSON(r.mergeFields(map[string]any{
				"event":             "orca_relay_cell_reregistration_stalled",
				"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
				"stalls":            entry.stalls,
				"reason":            errorMessage(err),
			}))
		}
		entry.dueAt = r.now() + min(5_000, 250*int64(1<<min(entry.stalls, 5)))
		state.queue = append(state.queue, entry)
		state.inFlight--
		r.mu.Unlock()
		return
	}
	entry.stalls = 0
	entry.attempts++
	if entry.attempts < ReregisterMaxAttempts {
		entry.dueAt = r.now() + min(5_000, 250*int64(1<<entry.attempts))
		state.queue = append(state.queue, entry)
		state.inFlight--
		r.mu.Unlock()
		return
	}
	warnJSON(r.mergeFields(map[string]any{
		"event":             "orca_relay_cell_reregistration_gave_up",
		"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
		"assignmentEpoch":   epoch,
		"reason":            errorMessage(err),
	}))
	// Its row names another seat: re-assign instead of serving unleased.
	var closeSocket Socket
	if current {
		closeSocket = session.Socket
	}
	state.inFlight--
	r.mu.Unlock()
	if closeSocket != nil {
		closeSocket.Close(int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "control could not re-register")
	}
}

func errorMessage(err error) string {
	if err == nil {
		return "unknown"
	}
	return err.Error()
}

func errorCodeString(err error) string {
	var coder interface{ Code() string }
	if errors.As(err, &coder) {
		return coder.Code()
	}
	return ""
}

func hasCapability(set map[string]struct{}, capability string) bool {
	_, ok := set[capability]
	return ok
}

// ReserveCounts reports reserve-mode bookings and intake.
func (r *HostSessionRegistry) ReserveCounts() *seats.ReserveCounts {
	if r.reserveAdmission == nil || r.reserveAdmission.Book() == nil {
		return nil
	}
	book := r.reserveAdmission.Book()
	intake := book.IntakeSnapshot()
	return &seats.ReserveCounts{
		Bookings: int64(book.Count()),
		Intake: seats.ReserveIntake{
			PerSec: intake.PerSec,
			Burst:  intake.Burst,
			Tokens: intake.Tokens,
		},
	}
}

// Reserve applies one director booking request.
func (r *HostSessionRegistry) Reserve(request reservations.ReserveRequest) []reservations.ReserveOutcome {
	outcomes := make([]reservations.ReserveOutcome, len(request.Items))
	admission := r.reserveAdmission
	if r.cfg.Role != "cell" || admission == nil || admission.Book() == nil ||
		(request.DryRun && !admission.DryRunEnabled()) {
		for index := range outcomes {
			outcomes[index] = reservations.ReserveOutcome{Outcome: reservations.ReserveOutcomeOff}
		}
		return outcomes
	}
	if !request.DryRun {
		admission.DirectorContact()
	}
	r.mu.Lock()
	draining := r.draining
	r.mu.Unlock()
	bookingContext := reservations.ReserveContext{
		Mode:     admission.Mode(),
		Draining: draining,
		SeatedEpoch: func(userID, relayHostID string) *int64 {
			seat := r.seatLog.SeatOf(userID, relayHostID)
			r.mu.Lock()
			demoted := r.demotedSeats[r.key(userID, relayHostID)] != nil
			r.mu.Unlock()
			if seat != nil && !demoted {
				epoch := seat.Epoch
				return &epoch
			}
			return nil
		},
	}
	for index, item := range request.Items {
		outcome := admission.Book().Reserve(request.DirectorID, item, bookingContext, request.DryRun)
		outcomes[index] = outcome
		if outcome.Outcome == reservations.ReserveOutcomeOK && !request.DryRun {
			directorID := request.DirectorID
			r.seatLog.Append(seats.CellSeatChange{
				Kind:        "reserve",
				UserID:      item.UserID,
				RelayHostID: item.RelayHostID,
				Epoch:       item.Epoch,
				Generation:  0,
				ReservedBy:  &directorID,
				At:          r.now(),
			})
		}
	}
	return outcomes
}

// ReserveAdmissionFor reports whether the upgrade may skip the database.
func (r *HostSessionRegistry) ReserveAdmissionFor(identity RelayIdentityKey) *string {
	if !r.reserveMode() {
		return nil
	}
	book := r.reserveAdmission.Book()
	if book == nil {
		return nil
	}
	if book.Has(identity.UserID, identity.RelayHostID) {
		value := "booked"
		return &value
	}
	seat := r.seatLog.SeatOf(identity.UserID, identity.RelayHostID)
	left := r.seatLog.RecentlyLeftOf(identity.UserID, identity.RelayHostID)
	seated := seat != nil || (left != nil && !noRejoinCloseCode(left.CloseCode))
	if seated {
		value := "seated"
		return &value
	}
	return nil
}

var noRejoinCloseCodes = map[int]struct{}{
	int(relaycontract.RELAY_CLOSE_CODE.DRAINING):   {},
	int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL): {},
}

func noRejoinCloseCode(code *int64) bool {
	if code == nil {
		return false
	}
	_, ok := noRejoinCloseCodes[int(*code)]
	return ok
}

// seatedHereAt implements rule 2: seated here at this epoch, or left here at
// it within ten minutes for a reason that did not move the host away.
func (r *HostSessionRegistry) seatedHereAt(userID, relayHostID string, epoch int64) bool {
	r.mu.Lock()
	_, drainSent := r.drainSentHosts[relayHostID]
	_, demoted := r.demotedSeats[r.key(userID, relayHostID)]
	r.mu.Unlock()
	if drainSent {
		return false
	}
	if demoted {
		return false
	}
	if seat := r.seatLog.SeatOf(userID, relayHostID); seat != nil {
		return seat.Epoch == epoch
	}
	if left := r.seatLog.RecentlyLeftOf(userID, relayHostID); left != nil {
		return left.Epoch == epoch && !noRejoinCloseCode(left.CloseCode)
	}
	return false
}

// Demote tells a duplicate seat's control to leave after its splices finish.
func (r *HostSessionRegistry) Demote(request reservations.DemoteRequest) string {
	if !r.reserveMode() {
		return "off"
	}
	r.mu.Lock()
	session := r.sessions[r.key(request.UserID, request.RelayHostID)]
	seat := r.seatLog.SeatOf(request.UserID, request.RelayHostID)
	if session == nil || session.State == HostStateClosed || session.Socket == nil ||
		session.AssignmentEpoch != request.Epoch ||
		seat == nil || seat.JoinedAt != request.JoinedAt {
		var unbacked seats.UnbackedSeatReason
		if seat != nil && seat.Epoch == request.Epoch && seat.JoinedAt == request.JoinedAt {
			unbacked = seats.UnbackedSeatReasonFor(*seat, seatSession(session))
		}
		r.mu.Unlock()
		if seat != nil && unbacked != "" {
			r.repairSeatDrift(*seat, session, unbacked, "demote")
		}
		return "not-seated"
	}
	if _, sent := r.drainSentHosts[session.RelayHostID]; sent || session.RegionalDrainAttemptID != nil {
		r.mu.Unlock()
		return "draining"
	}
	key := r.key(request.UserID, request.RelayHostID)
	socket := session.Socket
	if r.demotedSeats[key] == socket {
		r.mu.Unlock()
		return "already-demoted"
	}
	r.demotedSeats[key] = socket
	r.mu.Unlock()
	r.markSeatDrainOnly(session)
	time.AfterFunc(DemotionCloseMs*time.Millisecond, func() {
		r.mu.Lock()
		still := r.demotedSeats[key] == socket
		r.mu.Unlock()
		if still {
			socket.Close(int(relaycontract.RELAY_CLOSE_CODE.WRONG_CELL), "seated on a newer cell")
		}
	})
	warnJSON(r.mergeFields(map[string]any{
		"event":             "orca_relay_cell_seat_demoted",
		"relayHostIdDigest": observability.RelayHostLogDigest(session.RelayHostID),
		"assignmentEpoch":   request.Epoch,
	}))
	return "demoted"
}

func seatSession(session *HostSession) *seats.SeatBackingSession {
	if session == nil {
		return nil
	}
	return &seats.SeatBackingSession{
		State:           string(session.State),
		HasSocket:       session.Socket != nil,
		AssignmentEpoch: session.AssignmentEpoch,
		Generation:      session.Generation,
	}
}

// ControlLeaseExpiresAt is uniform over [lease - jitter, lease + jitter).
func (r *HostSessionRegistry) ControlLeaseExpiresAt() int64 {
	offset := int64((r.random()*2 - 1) * float64(ControlLeaseJitterMs))
	return r.now() + ControlLeaseMs + offset
}

// IdleRehome performs the idle regional rehome state machine.
func (r *HostSessionRegistry) IdleRehome(
	input IdleRehomeInput,
	commit func() (relaycontract.IdleRegionalRehomeCommit, error),
	reconcile func() (string, error),
) (relaycontract.IdleRegionalRehomeResult, error) {
	authorityKey := strings.Join([]string{
		input.UserID,
		itoa64(input.SourceAssignmentEpoch),
		itoa64(input.SourceGeneration),
		input.SourceCellIncarnation,
		input.TargetCellID,
	}, "|")
	reconcileOutcome := func() (string, error) {
		if reconcile == nil {
			return "stale", nil
		}
		return reconcile()
	}
	r.mu.Lock()
	prior := r.idleAttempts[input.RelayHostID]
	if prior != nil {
		if prior.attemptID != input.AttemptID {
			r.mu.Unlock()
			return relaycontract.IdleRegionalRehomeResult{Outcome: relaycontract.IdleRegionalRehomeOutcomeBusy}, nil
		}
		if prior.authorityKey != authorityKey {
			r.mu.Unlock()
			return relaycontract.IdleRegionalRehomeResult{Outcome: relaycontract.IdleRegionalRehomeOutcomeStale}, nil
		}
		done := prior.done
		r.mu.Unlock()
		<-done
		r.mu.Lock()
		result := prior.result
		err := prior.err
		r.mu.Unlock()
		if err != nil {
			return relaycontract.IdleRegionalRehomeResult{}, err
		}
		return result, nil
	}
	session := r.sessions[r.key(input.UserID, input.RelayHostID)]
	staleOrDraining := r.draining || session == nil || session.State != HostStateActive ||
		session.Generation != input.SourceGeneration ||
		session.AssignmentEpoch != input.SourceAssignmentEpoch ||
		r.cellIncarnation != input.SourceCellIncarnation
	r.mu.Unlock()
	if staleOrDraining {
		durable, err := reconcileOutcome()
		if err != nil {
			return relaycontract.IdleRegionalRehomeResult{}, err
		}
		if durable == "committed" {
			return relaycontract.IdleRegionalRehomeResult{Outcome: relaycontract.IdleRegionalRehomeOutcomeCommitted}, nil
		}
		return relaycontract.IdleRegionalRehomeResult{Outcome: relaycontract.IdleRegionalRehomeOutcomeStale}, nil
	}
	r.mu.Lock()
	supported := session.Socket != nil &&
		hasCapability(r.hostCapabilities[session.Socket], relaycontract.RELAY_HOST_CAPABILITY_IDLE_REGIONAL_REHOME)
	busy := r.idleWork[input.RelayHostID] != 0 ||
		len(session.ActiveConnIDs) != 0 ||
		len(session.ActiveSplices) != 0 ||
		len(session.PendingConns) != 0 ||
		r.now()-session.ControlWiredAt < IdleRehomeMinControlAgeMs
	revision := session.AuthorityRevision
	r.mu.Unlock()
	if !supported {
		reason := relaycontract.IdleRegionalRehomeDeferHostUnsupported
		return relaycontract.IdleRegionalRehomeResult{
			Outcome: relaycontract.IdleRegionalRehomeOutcomeDeferred,
			Reason:  &reason,
		}, nil
	}
	if busy {
		return relaycontract.IdleRegionalRehomeResult{Outcome: relaycontract.IdleRegionalRehomeOutcomeBusy}, nil
	}
	attempt := &idleAttempt{attemptID: input.AttemptID, authorityKey: authorityKey, done: make(chan struct{})}
	r.mu.Lock()
	r.idleAttempts[input.RelayHostID] = attempt
	r.mu.Unlock()
	go func() {
		defer close(attempt.done)
		outcome := relaycontract.IdleRegionalRehomeOutcomeDeferred
		var reason *relaycontract.IdleRegionalRehomeDeferReason
		var attemptErr error
		commitResult, err := commit()
		if err != nil {
			delay := int64(100)
			for {
				durable, reconcileErr := reconcileOutcome()
				if reconcileErr == nil {
					outcome = idleOutcomeFromDurable(durable)
					reason = nil
					break
				}
				time.Sleep(time.Duration(delay) * time.Millisecond)
				delay = min(delay*2, 5000)
			}
		} else {
			outcome = commitResult.Outcome
			reason = commitResult.Reason
			if outcome == relaycontract.IdleRegionalRehomeOutcomeDeferred {
				durable, reconcileErr := reconcileOutcome()
				if reconcileErr != nil {
					attemptErr = reconcileErr
				} else {
					outcome = idleOutcomeFromDurable(durable)
					if outcome != relaycontract.IdleRegionalRehomeOutcomeDeferred {
						reason = nil
					}
				}
			}
		}
		r.mu.Lock()
		if attemptErr == nil && r.sessions[r.key(input.UserID, input.RelayHostID)] == session {
			if outcome != relaycontract.IdleRegionalRehomeOutcomeDeferred || r.draining ||
				session.AuthorityRevision != revision {
				r.mu.Unlock()
				r.closeDrainedSession(session, false)
				r.mu.Lock()
			}
		}
		if current := r.idleAttempts[input.RelayHostID]; current == attempt {
			delete(r.idleAttempts, input.RelayHostID)
		}
		if attemptErr == nil {
			attempt.result = relaycontract.IdleRegionalRehomeResult{Outcome: outcome, Reason: reason}
		}
		attempt.err = attemptErr
		r.mu.Unlock()
	}()
	<-attempt.done
	r.mu.Lock()
	result := attempt.result
	err := attempt.err
	r.mu.Unlock()
	if err != nil {
		return relaycontract.IdleRegionalRehomeResult{}, err
	}
	return result, nil
}

func idleOutcomeFromDurable(durable string) relaycontract.IdleRegionalRehomeOutcome {
	switch durable {
	case "committed":
		return relaycontract.IdleRegionalRehomeOutcomeCommitted
	case "not-committed":
		return relaycontract.IdleRegionalRehomeOutcomeDeferred
	default:
		return relaycontract.IdleRegionalRehomeOutcomeStale
	}
}

func (r *HostSessionRegistry) beginIdleWork(hostID string) func() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.idleAttempts[hostID]; ok {
		return nil
	}
	r.idleWork[hostID]++
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		remaining := r.idleWork[hostID] - 1
		if remaining == 0 {
			delete(r.idleWork, hostID)
		} else {
			r.idleWork[hostID] = remaining
		}
	}
}

func (r *HostSessionRegistry) logIdentity() map[string]any {
	region := r.cfg.Region
	if region == "" {
		region = relaycontract.RELAY_DEFAULT_REGION
	}
	return map[string]any{
		"role":   r.cfg.Role,
		"cellId": r.cfg.CellID,
		"region": region,
	}
}

func (r *HostSessionRegistry) mergeFields(fields map[string]any) map[string]any {
	merged := r.logIdentity()
	for key, value := range fields {
		merged[key] = value
	}
	return merged
}

// Get returns the session for an identity.
func (r *HostSessionRegistry) Get(identity RelayIdentityKey) *HostSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sessions[r.key(identity.UserID, identity.RelayHostID)]
}

// HasActiveControl reports a live seated control.
func (r *HostSessionRegistry) HasActiveControl(identity RelayIdentityKey) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	session := r.sessions[r.key(identity.UserID, identity.RelayHostID)]
	return session != nil && session.State == HostStateActive &&
		session.Socket != nil && session.Socket.ReadyState() == StateOpen
}

// RuntimeCounts reports live controls, splices and pending attachments.
func (r *HostSessionRegistry) RuntimeCounts() (controls, splices, pendingSplices int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, session := range r.sessions {
		socket := session.Socket
		if socket != nil && socket.ReadyState() == StateOpen &&
			(session.State == HostStateActive || session.State == HostStateDrainOnly) {
			controls++
		}
		splices += int64(len(session.ActiveSplices))
		pendingSplices += int64(len(session.PendingConns))
	}
	return controls, splices, pendingSplices
}

// Drain starts a paced cell drain.
func (r *HostSessionRegistry) Drain(graceMs int64, paceWindowMs int64) {
	r.mu.Lock()
	r.draining = true
	if r.reserveAdmission != nil && r.reserveAdmission.Book() != nil {
		r.reserveAdmission.Book().Clear()
	}
	for timer := range r.drainTimers {
		timer.Stop()
	}
	r.drainTimers = make(map[*time.Timer]struct{})
	targets := make([]*HostSession, 0, len(r.sessions))
	for _, session := range r.sessions {
		if session.State != HostStateClosed {
			targets = append(targets, session)
		}
	}
	r.mu.Unlock()
	for index, session := range targets {
		delay := int64(0)
		if paceWindowMs > 0 && len(targets) > 1 {
			delay = int64(math.Round(float64(paceWindowMs) * float64(index) / float64(len(targets)-1)))
		}
		if delay == 0 {
			r.sendDrain(session, graceMs)
			continue
		}
		r.scheduleDrainTimer(delay, func() { r.sendDrain(session, graceMs) })
	}
}

func (r *HostSessionRegistry) sendDrain(session *HostSession, graceMs int64) {
	r.mu.Lock()
	if session.State == HostStateClosed {
		r.mu.Unlock()
		return
	}
	session.AuthorityRevision++
	r.drainSentHosts[session.RelayHostID] = struct{}{}
	socket := session.Socket
	r.mu.Unlock()
	r.markSeatDrainOnly(session)
	if graceMs > 0 && socket != nil {
		sendJSON(socket, "drain", map[string]any{"graceMs": graceMs, "recovery": "resolve-director"})
	}
	r.scheduleDrainTimer(graceMs, func() { r.closeDrainedSession(session, graceMs == 0) })
}

func (r *HostSessionRegistry) scheduleDrainTimer(delayMs int64, run func()) {
	var timer *time.Timer
	timer = time.AfterFunc(time.Duration(delayMs)*time.Millisecond, func() {
		r.mu.Lock()
		delete(r.drainTimers, timer)
		r.mu.Unlock()
		run()
	})
	r.mu.Lock()
	r.drainTimers[timer] = struct{}{}
	r.mu.Unlock()
}

// DrainHostInput is the regional drain input.
type DrainHostInput struct {
	AttemptID             string
	UserID                string
	RelayHostID           string
	SourceAssignmentEpoch int64
	GraceMs               int64
	SourceCellIncarnation *string
}

// DrainHost accepts a regional drain for one host.
func (r *HostSessionRegistry) DrainHost(input DrainHostInput) (assignment.RegionalHostDrainOutcome, error) {
	r.mu.Lock()
	session := r.sessions[r.key(input.UserID, input.RelayHostID)]
	if session == nil || session.State == HostStateClosed {
		r.mu.Unlock()
		return assignment.RegionalHostDrainHostNotConnected, nil
	}
	if session.AssignmentEpoch != input.SourceAssignmentEpoch {
		r.mu.Unlock()
		return "", ErrRegionalRehomeAssignmentEpochMismatch
	}
	if session.RegionalDrainAttemptID != nil {
		if *session.RegionalDrainAttemptID != input.AttemptID {
			r.mu.Unlock()
			return "", ErrRegionalRehomeAttemptConflict
		}
		r.mu.Unlock()
		r.reassertRegionalDrain(session)
		return assignment.RegionalHostDrainAlreadyAccepted, nil
	}
	session.AuthorityRevision++
	attemptID := input.AttemptID
	session.RegionalDrainAttemptID = &attemptID
	expiresAt := r.now() + input.GraceMs
	session.RegionalDrainExpiresAt = &expiresAt
	session.RegionalDrainTimer = time.AfterFunc(time.Duration(input.GraceMs)*time.Millisecond, func() {
		r.closeDrainedSession(session, false)
	})
	r.mu.Unlock()
	r.reassertRegionalDrain(session)
	return assignment.RegionalHostDrainAccepted, nil
}

// IsDraining reports the cell drain flag.
func (r *HostSessionRegistry) IsDraining() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.draining
}

func sendJSON(socket Socket, messageType string, message map[string]any) {
	if socket == nil {
		return
	}
	payload := map[string]any{"type": messageType}
	for key, value := range message {
		payload[key] = value
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_ = socket.Send(encoded, false)
}

func (r *HostSessionRegistry) recordAuth(success bool) {
	if r.observer != nil {
		r.observer.RecordAuth(success)
	}
}

func (r *HostSessionRegistry) recordForwardedBytes(bytes int64) {
	if r.observer != nil {
		r.observer.RecordForwardedBytes(float64(bytes))
	}
}

func (r *HostSessionRegistry) recordReconnect() {
	if r.observer != nil {
		r.observer.RecordReconnect()
	}
}

func (r *HostSessionRegistry) recordRenewalFailure(err error) {
	if r.observer != nil {
		r.observer.RecordResumeRenewalFailure()
	}
	r.phoneConnections.RenewalFailed(databaseCause(err))
}

func (r *HostSessionRegistry) recordConfirmFailure(err error, phonePath string) {
	code := string(databaseCause(err))
	var storeError *credentials.RelayStoreError
	if errors.As(err, &storeError) {
		code = storeError.Code
	}
	if r.observer != nil {
		r.observer.RecordResumeConfirmFailure(code)
	}
	r.phoneConnections.ConfirmFailed(code, phonePath)
}
