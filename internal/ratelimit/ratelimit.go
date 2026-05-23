// Package ratelimit provides two keyed limiters for expose-server:
//
//   - Limiter is a token-bucket per key (typically per subdomain) for
//     gating public traffic rate.
//   - FailureLimiter is a failure-counter per key (typically per source IP)
//     with a sliding window — used to throttle brute-force authentication.
//
// Both are safe for concurrent use and evict idle keys so the maps do
// not grow unbounded over long uptimes.
package ratelimit

import (
	"context"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// nowFn is overridable for tests so windowing behavior can be exercised
// without sleeping.
var nowFn = time.Now

// Limiter rate-limits actions keyed by an arbitrary string. Each key
// gets its own token-bucket; the per-key buckets are GC'd after
// IdleEviction since their last Allow call.
type Limiter struct {
	rate         rate.Limit
	burst        int
	idleEviction time.Duration

	mu      sync.Mutex
	buckets map[string]*bucketEntry
}

type bucketEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// NewLimiter returns a Limiter that allows perSecond requests per key
// with a burst capacity of burst. idleEviction bounds memory usage for
// long-running processes — keys that haven't been touched within that
// window are dropped on the next GC pass. Pass 0 for idleEviction to
// disable eviction (useful for tests where the limiter is short-lived).
func NewLimiter(perSecond float64, burst int, idleEviction time.Duration) *Limiter {
	return &Limiter{
		rate:         rate.Limit(perSecond),
		burst:        burst,
		idleEviction: idleEviction,
		buckets:      make(map[string]*bucketEntry),
	}
}

// Allow reports whether a single token is currently available for key.
// Token-bucket semantics: if the key is new, it starts with burst tokens.
// A miss does not consume a token.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := nowFn()
	e, ok := l.buckets[key]
	if !ok {
		e = &bucketEntry{limiter: rate.NewLimiter(l.rate, l.burst), lastSeen: now}
		l.buckets[key] = e
	} else {
		e.lastSeen = now
	}
	return e.limiter.AllowN(now, 1)
}

// GC drops idle entries. Callers can wire it to a periodic ticker (via
// RunGC) or invoke it from their own scheduler.
func (l *Limiter) GC() {
	if l.idleEviction <= 0 {
		return
	}
	cutoff := nowFn().Add(-l.idleEviction)
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, e := range l.buckets {
		if e.lastSeen.Before(cutoff) {
			delete(l.buckets, k)
		}
	}
}

// RunGC calls GC at interval until ctx is done. Intended to be spawned in
// a goroutine. Cheap — the GC pass is O(keys) under the limiter's mutex,
// so an interval comfortably larger than the typical idle window is fine.
// Returns when ctx is canceled.
func (l *Limiter) RunGC(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.GC()
		}
	}
}

// Size returns the current number of tracked keys. Exposed for tests
// and operator metrics.
func (l *Limiter) Size() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// FailureLimiter counts failures per key inside a sliding window. The
// window restarts on the first failure after the previous window expires.
// Use Allowed to gate "is this key currently in cool-down?" before doing
// expensive work, and RecordFailure to register a fresh failure.
type FailureLimiter struct {
	maxFailures int
	window      time.Duration

	mu       sync.Mutex
	failures map[string]*failureEntry
}

type failureEntry struct {
	count       int
	windowStart time.Time
}

// NewFailureLimiter returns a FailureLimiter that allows up to
// maxFailures within window before Allowed returns false.
func NewFailureLimiter(maxFailures int, window time.Duration) *FailureLimiter {
	return &FailureLimiter{
		maxFailures: maxFailures,
		window:      window,
		failures:    make(map[string]*failureEntry),
	}
}

// Allowed reports whether key is currently within its failure budget.
// Returns true when the key is unknown, when the window has expired
// (the key is implicitly reset on the next failure), or when the count
// is below the cap.
func (f *FailureLimiter) Allowed(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.failures[key]
	if !ok {
		return true
	}
	if nowFn().Sub(e.windowStart) > f.window {
		// Window has rolled over; reset on next RecordFailure call. We
		// don't delete here because a concurrent RecordFailure may have
		// updated the entry by the time we'd come back through.
		return true
	}
	return e.count < f.maxFailures
}

// RecordFailure increments key's counter. Starts a fresh window if the
// previous one has expired or key has not been seen.
func (f *FailureLimiter) RecordFailure(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := nowFn()
	e, ok := f.failures[key]
	if !ok || now.Sub(e.windowStart) > f.window {
		f.failures[key] = &failureEntry{count: 1, windowStart: now}
		return
	}
	e.count++
}

// GC drops entries whose windows have expired. Like Limiter.GC, callers
// can wire it to a ticker (via RunGC) if they want a tight memory bound.
func (f *FailureLimiter) GC() {
	cutoff := nowFn().Add(-f.window)
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, e := range f.failures {
		if e.windowStart.Before(cutoff) {
			delete(f.failures, k)
		}
	}
}

// RunGC calls GC at interval until ctx is done. Intended to be spawned in
// a goroutine; returns when ctx is canceled.
func (f *FailureLimiter) RunGC(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			f.GC()
		}
	}
}

// Size returns the current number of tracked keys.
func (f *FailureLimiter) Size() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.failures)
}
