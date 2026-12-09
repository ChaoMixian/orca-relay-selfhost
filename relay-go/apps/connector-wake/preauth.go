package main

// Port of cloud/apps/connector-wake/src/preauth.ts.
//
// The Cloudflare Rate Limiting binding is replaced by RateLimiter, with an
// in-process fixed-window limiter as the default (100 requests/minute per
// source and kind, as wrangler's local limiter does). It fails open.

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// SourceKey is the caller's address as the ingress saw it. IPv6 callers are
// keyed by their /64, which one subscriber usually holds whole.
func SourceKey(request *http.Request) string {
	ip := strings.TrimSpace(request.Header.Get("CF-Connecting-IP"))
	if !strings.Contains(ip, ":") {
		if ip == "" {
			return "unknown"
		}
		return ip
	}
	var groups []string
	hasDoubleColon := strings.Contains(ip, "::")
	if hasDoubleColon {
		head, tail, _ := strings.Cut(ip, "::")
		var left, right []string
		if head != "" {
			left = strings.Split(head, ":")
		}
		if tail != "" {
			right = strings.Split(tail, ":")
		}
		padding := 8 - len(left) - len(right)
		if padding < 0 {
			padding = 0
		}
		groups = make([]string, 0, len(left)+padding+len(right))
		groups = append(groups, left...)
		for range padding {
			groups = append(groups, "0")
		}
		groups = append(groups, right...)
	} else {
		groups = strings.Split(ip, ":")
	}
	var out []string
	for _, group := range groups {
		if len(out) == 4 {
			break
		}
		lower := strings.ToLower(group)
		trimmed := strings.TrimLeft(lower, "0")
		if trimmed == "" && lower != "" {
			trimmed = "0"
		}
		out = append(out, trimmed)
	}
	return strings.Join(out, ":") + "::/64"
}

// RateLimiter is the per-source pre-auth limiter binding.
type RateLimiter interface {
	Limit(key string) (bool, error)
}

// MemoryRateLimiter is a fixed-window limiter: at most Limit requests per Key
// in each Window.
type MemoryRateLimiter struct {
	Max    int
	Window time.Duration
	Now    func() time.Time

	mu      sync.Mutex
	windows map[string]*limitWindow
}

type limitWindow struct {
	start time.Time
	count int
}

// NewMemoryRateLimiter builds the in-process limiter.
func NewMemoryRateLimiter(limit int, window time.Duration) *MemoryRateLimiter {
	return &MemoryRateLimiter{Max: limit, Window: window, windows: map[string]*limitWindow{}}
}

// Limit implements RateLimiter.
func (limiter *MemoryRateLimiter) Limit(key string) (bool, error) {
	now := time.Now()
	if limiter.Now != nil {
		now = limiter.Now()
	}
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.windows == nil {
		limiter.windows = map[string]*limitWindow{}
	}
	window := limiter.windows[key]
	if window == nil || now.Sub(window.start) >= limiter.Window {
		limiter.windows[key] = &limitWindow{start: now, count: 1}
		return true, nil
	}
	window.count++
	return window.count <= limiter.Max, nil
}

// AdmitPreAuth answers whether an unauthenticated request may proceed.
// Fails open: a limiter outage must not refuse live users.
func AdmitPreAuth(env *Env, request *http.Request, kind string) bool {
	success, err := env.limiter().Limit(kind + ":" + SourceKey(request))
	if err != nil {
		return true
	}
	if !success {
		Metric(env, PreAuthLimited, 1, kind, nil, "", RequestPlace(request), "")
	}
	return success
}
