package main

// Ports of cloud/apps/push/src/http/client-ip-rate-limit.ts,
// push-auth-admission.ts, push-readiness.ts and push-request-drain.ts.

import (
	"container/list"
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	clouddatabase "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/cloud-database"
	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

const (
	refillWindowMs  = int64(60_000)
	maxTrackedIPs   = 10_000
	unknownClientIP = "unknown"
)

// ReadClientIP reads from the right: Cloud Run appends the peer, while callers
// can forge earlier entries. Skip trusted proxy hops; short chains share the
// throttled fallback bucket.
func ReadClientIP(request *http.Request, trustedProxyHops int) string {
	header := request.Header.Get("x-forwarded-for")
	if header == "" {
		return unknownClientIP
	}
	hops := make([]string, 0, 4)
	for _, hop := range strings.Split(header, ",") {
		trimmed := strings.TrimSpace(hop)
		if trimmed != "" {
			hops = append(hops, trimmed)
		}
	}
	index := len(hops) - 1 - trustedProxyHops
	if index < 0 || index >= len(hops) {
		return unknownClientIP
	}
	return hops[index]
}

type clientIPBucket struct {
	tokens    float64
	updatedAt int64
}

// ClientIPRateLimiter is per-instance admission avoiding a database round trip.
type ClientIPRateLimiter struct {
	mu            sync.Mutex
	buckets       map[string]*clientIPBucket
	order         *list.List
	elements      map[string]*list.Element
	capacity      float64
	windowMs      float64
	maxTrackedIPs int
	now           func() int64
}

// ClientIPRateLimiterOptions mirrors the TS options.
type ClientIPRateLimiterOptions struct {
	Capacity      float64
	WindowMs      int64
	MaxTrackedIPs int
	Now           func() int64
}

// NewClientIPRateLimiter builds a token bucket.
func NewClientIPRateLimiter(options ClientIPRateLimiterOptions) *ClientIPRateLimiter {
	capacity := options.Capacity
	if capacity <= 0 {
		capacity = contract.PUSH_LIMITS.UnauthenticatedRequestsPerMinutePerIP
	}
	windowMs := options.WindowMs
	if windowMs <= 0 {
		windowMs = refillWindowMs
	}
	maxTracked := options.MaxTrackedIPs
	if maxTracked <= 0 {
		maxTracked = maxTrackedIPs
	}
	now := options.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &ClientIPRateLimiter{
		buckets:       map[string]*clientIPBucket{},
		order:         list.New(),
		elements:      map[string]*list.Element{},
		capacity:      capacity,
		windowMs:      float64(windowMs),
		maxTrackedIPs: maxTracked,
		now:           now,
	}
}

// Available reports whether a token is available without consuming it.
func (l *ClientIPRateLimiter) Available(clientIP string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.tokensAt(l.buckets[clientIP], l.now()) >= 1
}

// Allow consumes one token.
func (l *ClientIPRateLimiter) Allow(clientIP string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	tokens := l.tokensAt(l.buckets[clientIP], now)
	if element, ok := l.elements[clientIP]; ok {
		l.order.Remove(element)
		delete(l.elements, clientIP)
	}
	next := tokens
	if next >= 1 {
		next--
	}
	l.buckets[clientIP] = &clientIPBucket{tokens: next, updatedAt: now}
	l.elements[clientIP] = l.order.PushBack(clientIP)
	if len(l.buckets) > l.maxTrackedIPs {
		oldest := l.order.Front()
		if oldest != nil {
			l.order.Remove(oldest)
			delete(l.buckets, oldest.Value.(string))
			delete(l.elements, oldest.Value.(string))
		}
	}
	return tokens >= 1
}

// TrackedIPCount is the number of tracked buckets.
func (l *ClientIPRateLimiter) TrackedIPCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *ClientIPRateLimiter) tokensAt(bucket *clientIPBucket, now int64) float64 {
	if bucket == nil {
		return l.capacity
	}
	refilled := float64(now-bucket.updatedAt) * l.capacity / l.windowMs
	if refilled < 0 {
		refilled = 0
	}
	tokens := bucket.tokens + refilled
	if tokens > l.capacity {
		return l.capacity
	}
	return tokens
}

// ClientIPRateLimitOptions configures the middleware.
type ClientIPRateLimitOptions struct {
	TrustedProxyHops int
	OnLimited        func()
}

// ClientIPRateLimit wraps a handler with a limiter.
func ClientIPRateLimit(limiter *ClientIPRateLimiter, options ClientIPRateLimitOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if !limiter.Allow(ReadClientIP(request, options.TrustedProxyHops)) {
				if options.OnLimited != nil {
					options.OnLimited()
				}
				writeJSON(writer, http.StatusTooManyRequests, map[string]string{"error": "rate_limited"})
				return
			}
			next.ServeHTTP(writer, request)
		})
	}
}

// PushAuthAdmission bounds unauthenticated database lookups independently of
// HTTP concurrency.
type PushAuthAdmission struct {
	mu      sync.Mutex
	cond    *sync.Cond
	active  int
	waiting int
}

// NewPushAuthAdmission builds the admission gate.
func NewPushAuthAdmission() *PushAuthAdmission {
	admission := &PushAuthAdmission{}
	admission.cond = sync.NewCond(&admission.mu)
	return admission
}

// Run admits up to four concurrent operations and 32 waiters.
func (a *PushAuthAdmission) Run(operation func() (*PushSessionLookup, error)) (*PushSessionLookup, bool, error) {
	a.mu.Lock()
	if a.active >= 4 {
		if a.waiting >= 32 {
			a.mu.Unlock()
			return nil, false, nil
		}
		a.waiting++
		// A completing operation hands its slot straight to one waiter, so a
		// wake does not re-check the count.
		a.cond.Wait()
		a.waiting--
	} else {
		a.active++
	}
	a.mu.Unlock()
	result, err := operation()
	a.mu.Lock()
	if a.waiting > 0 {
		// The woken waiter takes the slot; keep active unchanged.
		a.cond.Signal()
	} else {
		a.active--
	}
	a.mu.Unlock()
	return result, true, err
}

// PushReadiness answers whether the database is reachable, cached for 10s.
type PushReadiness struct {
	database      clouddatabase.CloudDatabase
	cacheMs       int64
	now           func() int64
	mu            sync.Mutex
	cachedAt      int64
	cached        bool
	hasCache      bool
	pending       chan struct{}
	pendingResult bool
}

// NewPushReadiness builds the readiness probe.
func NewPushReadiness(database clouddatabase.CloudDatabase, now func() int64) *PushReadiness {
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	return &PushReadiness{database: database, cacheMs: 10_000, now: now}
}

// Ready reports database reachability through the cache.
func (r *PushReadiness) Ready(ctx context.Context) bool {
	r.mu.Lock()
	if r.hasCache && r.now()-r.cachedAt < r.cacheMs {
		value := r.cached
		r.mu.Unlock()
		return value
	}
	if r.pending != nil {
		pending := r.pending
		r.mu.Unlock()
		select {
		case <-pending:
		case <-ctx.Done():
			return false
		}
		r.mu.Lock()
		value := r.pendingResult
		r.mu.Unlock()
		return value
	}
	pending := make(chan struct{})
	r.pending = pending
	r.mu.Unlock()

	value := true
	if _, err := r.database.Query(ctx, "SELECT 1 AS ready"); err != nil {
		value = false
	}
	r.mu.Lock()
	r.cached = value
	r.cachedAt = r.now()
	r.hasCache = true
	r.pendingResult = value
	r.pending = nil
	close(pending)
	r.mu.Unlock()
	return value
}

// PushRequestDrain refuses new requests once shutdown begins and waits for
// active ones.
type PushRequestDrain struct {
	mu       sync.Mutex
	draining bool
	active   int
	waiters  []chan struct{}
}

// NewPushRequestDrain builds the drain gate.
func NewPushRequestDrain() *PushRequestDrain { return &PushRequestDrain{} }

// Middleware wraps a handler.
func (d *PushRequestDrain) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		d.mu.Lock()
		if d.draining {
			d.mu.Unlock()
			writeJSON(writer, http.StatusServiceUnavailable, map[string]string{"error": "shutting_down"})
			return
		}
		d.active++
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			d.active--
			if d.active == 0 {
				for _, resolve := range d.waiters {
					close(resolve)
				}
				d.waiters = nil
			}
			d.mu.Unlock()
		}()
		next.ServeHTTP(writer, request)
	})
}

// Begin marks draining and returns a done channel closed when active reaches 0.
func (d *PushRequestDrain) Begin() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.draining = true
	done := make(chan struct{})
	if d.active == 0 {
		close(done)
		return done
	}
	d.waiters = append(d.waiters, done)
	return done
}
