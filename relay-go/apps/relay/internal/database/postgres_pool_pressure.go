package database

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"syscall"
	"time"
)

// PostgresPoolPressureCounts is one interval of pool pressure.
type PostgresPoolPressureCounts struct {
	DatabasePoolTotal        int   `json:"databasePoolTotal"`
	DatabasePoolIdle         int   `json:"databasePoolIdle"`
	DatabasePoolWaiting      int   `json:"databasePoolWaiting"`
	DatabasePoolWaitersMax   int   `json:"databasePoolWaitersMax"`
	DatabasePoolOldestWaitMs int64 `json:"databasePoolOldestWaitMs"`
	DatabasePoolWaitMsMax    int64 `json:"databasePoolWaitMsMax"`
}

// pg-pool connect timeouts have no SQLSTATE; these messages prove acquisition
// failed before a statement ran.
var poolConnectTimeoutMessages = []string{
	// No pooled client came free within connectionTimeoutMillis.
	"timeout exceeded when trying to connect",
	// A new client's own handshake outran connectionTimeoutMillis.
	"Connection terminated due to connection timeout",
}

// pg raises this whenever a socket ends early, during the handshake and mid
// statement alike, so only the acquire boundary can tell the two apart.
const connectionTerminatedMessage = "Connection terminated unexpectedly"

// The socket to Postgres (or its proxy) failed before a client existed, e.g. a
// Cloud SQL restart.
var acquireSocketErrnos = map[string]struct{}{
	"EPIPE":        {},
	"ECONNRESET":   {},
	"ECONNREFUSED": {},
	"ETIMEDOUT":    {},
	"EHOSTUNREACH": {},
}

// poolAcquireFailure marks an error raised while acquiring a client, so the
// retry and fencing classifiers can tell an unknown commit outcome apart.
type poolAcquireFailure struct {
	err error
}

func (e *poolAcquireFailure) Error() string { return e.err.Error() }
func (e *poolAcquireFailure) Unwrap() error { return e.err }
func (e *poolAcquireFailure) Code() string  { return errorCodeOf(e.err) }

// IsPostgresPoolAcquireFailure reports whether the error came from acquiring a
// client (as opposed to running a statement).
func IsPostgresPoolAcquireFailure(err error) bool {
	var failure *poolAcquireFailure
	return errors.As(err, &failure)
}

// IsPostgresPoolConnectTimeout reports connectionTimeoutMillis firing, either
// waiting in the queue or dialling.
func IsPostgresPoolConnectTimeout(err error) bool {
	message := errorMessageOf(err)
	for _, known := range poolConnectTimeoutMessages {
		if containsString(message, known) {
			return true
		}
	}
	if IsPostgresPoolAcquireFailure(err) {
		if errors.Is(err, context.DeadlineExceeded) {
			return true
		}
		var timeout interface{ Timeout() bool }
		if errors.As(err, &timeout) && timeout.Timeout() {
			return true
		}
	}
	return false
}

// IsPostgresPoolConnectFailure reports every way the pool can fail to hand out
// a usable client. An early-ended socket counts only at the acquire boundary:
// retrying a statement whose commit outcome is unknown is not safe.
func IsPostgresPoolConnectFailure(err error) bool {
	if IsPostgresPoolConnectTimeout(err) {
		return true
	}
	if !IsPostgresPoolAcquireFailure(err) {
		return false
	}
	if containsString(errorMessageOf(err), connectionTerminatedMessage) {
		return true
	}
	if code := errorCodeOf(err); strings.HasPrefix(code, "08") {
		return true
	} else if _, known := acquireSocketErrnos[code]; known {
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.EHOSTUNREACH)
}

func emptyPostgresPoolPressureCounts() PostgresPoolPressureCounts {
	return PostgresPoolPressureCounts{}
}

// PostgresPoolLane selects between the general FIFO and priority acquisition.
type PostgresPoolLane string

const (
	PostgresPoolLaneGeneral  PostgresPoolLane = "general"
	PostgresPoolLanePriority PostgresPoolLane = "priority"
)

type poolWaiter struct {
	startedAt int64
}

type generalWaiter struct {
	grant chan func()
	errCh chan error
	timer *time.Timer
	done  bool
}

// PostgresPoolPressure serializes general work ahead of pg-pool so priority
// work can take the next released connection, and tracks how long work waits.
type PostgresPoolPressure struct {
	pool pgPool
	now  func() int64

	waitMu       sync.Mutex
	waiters      map[*poolWaiter]int64
	waitersMax   int
	waitMsMax    int64
	lastConsumed PostgresPoolPressureCounts

	queueMu         sync.Mutex
	generalCapacity int
	generalInUse    int
	generalQueue    []*generalWaiter
}

// NewPostgresPoolPressure wraps the pool with a general-lane FIFO.
func NewPostgresPoolPressure(pool pgPool, now func() int64) *PostgresPoolPressure {
	if now == nil {
		now = unixMilli
	}
	capacity := math.MaxInt
	if max := pool.MaxConns(); max > 0 {
		capacity = int(max)
	}
	return &PostgresPoolPressure{
		pool:            pool,
		now:             now,
		waiters:         make(map[*poolWaiter]int64),
		lastConsumed:    emptyPostgresPoolPressureCounts(),
		generalCapacity: capacity,
	}
}

// Connect acquires a client on the requested lane.
func (p *PostgresPoolPressure) Connect(ctx context.Context, lane PostgresPoolLane) (pgQueryClient, error) {
	startedAt := p.now()
	var waiter *poolWaiter
	markWaiting := func() {
		if waiter != nil {
			return
		}
		waiter = &poolWaiter{startedAt: startedAt}
		p.waitMu.Lock()
		p.waiters[waiter] = startedAt
		if len(p.waiters) > p.waitersMax {
			p.waitersMax = len(p.waiters)
		}
		p.waitMu.Unlock()
	}
	defer func() {
		if waiter == nil {
			return
		}
		p.waitMu.Lock()
		if elapsed := p.now() - startedAt; elapsed > p.waitMsMax {
			p.waitMsMax = elapsed
		}
		delete(p.waiters, waiter)
		p.waitMu.Unlock()
	}()

	releaseSlot, err := p.takeGeneralSlot(ctx, lane, markWaiting)
	if err != nil {
		return nil, err
	}
	acquireCtx, cancel := context.WithTimeout(ctx, time.Duration(postgresConnectionTimeoutMS)*time.Millisecond)
	defer cancel()
	client, err := p.pool.Acquire(acquireCtx)
	if err != nil {
		releaseSlot()
		return nil, err
	}
	return &pressureClient{pgQueryClient: client, onRelease: releaseSlot}, nil
}

func (p *PostgresPoolPressure) takeGeneralSlot(
	ctx context.Context,
	lane PostgresPoolLane,
	markWaiting func(),
) (func(), error) {
	if lane == PostgresPoolLanePriority {
		return func() {}, nil
	}
	p.queueMu.Lock()
	if p.generalInUse < p.generalCapacity && len(p.generalQueue) == 0 {
		p.generalInUse++
		p.queueMu.Unlock()
		return p.generalSlotRelease(), nil
	}
	p.queueMu.Unlock()

	markWaiting()
	waiter := &generalWaiter{
		grant: make(chan func(), 1),
		errCh: make(chan error, 1),
	}

	p.queueMu.Lock()
	// A slot may have freed between the unlock and the queue append.
	if p.generalInUse < p.generalCapacity && len(p.generalQueue) == 0 {
		p.generalInUse++
		p.queueMu.Unlock()
		return p.generalSlotRelease(), nil
	}
	waiter.timer = time.AfterFunc(
		time.Duration(postgresConnectionTimeoutMS)*time.Millisecond,
		func() {
			p.queueMu.Lock()
			if waiter.done {
				p.queueMu.Unlock()
				return
			}
			waiter.done = true
			for index, queued := range p.generalQueue {
				if queued == waiter {
					p.generalQueue = append(p.generalQueue[:index], p.generalQueue[index+1:]...)
					break
				}
			}
			p.queueMu.Unlock()
			select {
			case waiter.errCh <- errors.New(poolConnectTimeoutMessages[0]):
			default:
			}
		},
	)
	p.generalQueue = append(p.generalQueue, waiter)
	p.queueMu.Unlock()

	select {
	case release := <-waiter.grant:
		return release, nil
	case err := <-waiter.errCh:
		return nil, err
	case <-ctx.Done():
		p.queueMu.Lock()
		if !waiter.done {
			waiter.done = true
			waiter.timer.Stop()
			for index, queued := range p.generalQueue {
				if queued == waiter {
					p.generalQueue = append(p.generalQueue[:index], p.generalQueue[index+1:]...)
					break
				}
			}
		}
		p.queueMu.Unlock()
		select {
		case release := <-waiter.grant:
			release()
		default:
		}
		return nil, ctx.Err()
	}
}

func (p *PostgresPoolPressure) generalSlotRelease() func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			p.queueMu.Lock()
			if len(p.generalQueue) == 0 {
				p.generalInUse--
				p.queueMu.Unlock()
				return
			}
			next := p.generalQueue[0]
			p.generalQueue = p.generalQueue[1:]
			next.done = true
			if next.timer != nil {
				next.timer.Stop()
			}
			release := p.generalSlotRelease()
			p.queueMu.Unlock()
			select {
			case next.grant <- release:
			default:
			}
		})
	}
}

// ConsumeCounts reads and resets the interval maxima.
func (p *PostgresPoolPressure) ConsumeCounts() PostgresPoolPressureCounts {
	counts := p.readCounts()
	p.waitMu.Lock()
	p.lastConsumed = counts
	p.waitersMax = len(p.waiters)
	p.waitMsMax = counts.DatabasePoolOldestWaitMs
	p.waitMu.Unlock()
	return counts
}

// PeekCounts reads without resetting, holding the previous interval's maxima.
func (p *PostgresPoolPressure) PeekCounts() PostgresPoolPressureCounts {
	current := p.readCounts()
	p.waitMu.Lock()
	lastConsumed := p.lastConsumed
	p.waitMu.Unlock()
	current.DatabasePoolWaitersMax = max(current.DatabasePoolWaitersMax, lastConsumed.DatabasePoolWaitersMax)
	current.DatabasePoolOldestWaitMs = max(current.DatabasePoolOldestWaitMs, lastConsumed.DatabasePoolOldestWaitMs)
	current.DatabasePoolWaitMsMax = max(current.DatabasePoolWaitMsMax, lastConsumed.DatabasePoolWaitMsMax)
	return current
}

// WaitingCount is the number of queued general-lane callers.
func (p *PostgresPoolPressure) WaitingCount() int {
	p.waitMu.Lock()
	defer p.waitMu.Unlock()
	return len(p.waiters)
}

// OldestWaitMs is how long the longest-waiting pooled query has queued so
// far; 0 when none waits. Instantaneous, unlike PeekCounts.
func (p *PostgresPoolPressure) OldestWaitMs() int64 {
	p.waitMu.Lock()
	defer p.waitMu.Unlock()
	if len(p.waiters) == 0 {
		return 0
	}
	oldest := int64(math.MaxInt64)
	for _, startedAt := range p.waiters {
		if startedAt < oldest {
			oldest = startedAt
		}
	}
	return max(int64(0), p.now()-oldest)
}

func (p *PostgresPoolPressure) readCounts() PostgresPoolPressureCounts {
	now := p.now()
	p.waitMu.Lock()
	waiting := len(p.waiters)
	oldestWaitMs := int64(0)
	if waiting > 0 {
		oldest := int64(math.MaxInt64)
		for _, startedAt := range p.waiters {
			if startedAt < oldest {
				oldest = startedAt
			}
		}
		oldestWaitMs = max(int64(0), now-oldest)
	}
	waitersMax := max(p.waitersMax, waiting)
	p.waitMu.Unlock()

	metrics := p.pool.Metrics()
	return PostgresPoolPressureCounts{
		DatabasePoolTotal:        metrics.TotalCount,
		DatabasePoolIdle:         metrics.IdleCount,
		DatabasePoolWaiting:      waiting,
		DatabasePoolWaitersMax:   waitersMax,
		DatabasePoolOldestWaitMs: oldestWaitMs,
		DatabasePoolWaitMsMax:    max(p.waitMsMax, oldestWaitMs),
	}
}

// pressureClient releases the general-lane slot exactly when the client is
// released, however the caller releases it.
type pressureClient struct {
	pgQueryClient
	onRelease func()
	once      sync.Once
}

func (c *pressureClient) Release(err error) {
	c.pgQueryClient.Release(err)
	c.once.Do(c.onRelease)
}

func (c *pressureClient) ConnectionKey() any {
	return c.pgQueryClient.ConnectionKey()
}

// PoolPressure is the concrete implementation behind the exported readers.
func EmptyPostgresPoolPressureCounts() PostgresPoolPressureCounts {
	return emptyPostgresPoolPressureCounts()
}
