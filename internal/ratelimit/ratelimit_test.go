package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// withFakeClock replaces nowFn for the duration of the test so windowing
// behavior can be exercised without sleeping.
func withFakeClock(t *testing.T) *fakeClock {
	t.Helper()
	c := &fakeClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	orig := nowFn
	nowFn = c.Now
	t.Cleanup(func() { nowFn = orig })
	return c
}

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestLimiterEnforcesBurst(t *testing.T) {
	clock := withFakeClock(t)
	l := NewLimiter(1.0, 3, 0) // 1 token/sec, burst 3

	// Burst of 3 should pass.
	for i := 0; i < 3; i++ {
		if !l.Allow("k") {
			t.Fatalf("burst token %d denied", i)
		}
	}
	// 4th immediately should be denied.
	if l.Allow("k") {
		t.Fatal("4th immediate token should have been denied")
	}
	// Advance 1 second → one new token.
	clock.Advance(time.Second)
	if !l.Allow("k") {
		t.Fatal("after 1s wait, one token should be available")
	}
	if l.Allow("k") {
		t.Fatal("only one token should have been refilled")
	}
}

func TestLimiterIsKeyedSeparately(t *testing.T) {
	_ = withFakeClock(t)
	l := NewLimiter(1.0, 1, 0)
	if !l.Allow("a") {
		t.Fatal("a's first token denied")
	}
	if l.Allow("a") {
		t.Fatal("a's second token should be denied")
	}
	// Different key still has its full burst.
	if !l.Allow("b") {
		t.Fatal("b's first token denied")
	}
}

func TestLimiterGCDropsIdle(t *testing.T) {
	clock := withFakeClock(t)
	l := NewLimiter(1.0, 1, 10*time.Minute)
	l.Allow("hot")
	l.Allow("cold")
	if l.Size() != 2 {
		t.Fatalf("size = %d", l.Size())
	}
	clock.Advance(20 * time.Minute)
	// Touch "hot" so its lastSeen is recent.
	l.Allow("hot")
	l.GC()
	if l.Size() != 1 {
		t.Fatalf("GC should have left 1 hot key, got %d", l.Size())
	}
}

func TestLimiterConcurrent(t *testing.T) {
	_ = withFakeClock(t)
	l := NewLimiter(100, 100, 0)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if l.Allow("shared") {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != 100 {
		t.Fatalf("allowed = %d, want 100 (burst)", got)
	}
}

func TestFailureLimiterCounts(t *testing.T) {
	clock := withFakeClock(t)
	f := NewFailureLimiter(3, time.Minute)

	if !f.Allowed("ip") {
		t.Fatal("fresh key should be allowed")
	}
	f.RecordFailure("ip")
	f.RecordFailure("ip")
	if !f.Allowed("ip") {
		t.Fatal("2/3 failures should still be allowed")
	}
	f.RecordFailure("ip")
	if f.Allowed("ip") {
		t.Fatal("3/3 failures should be blocked")
	}

	// Advance past the window — entry resets on next RecordFailure.
	clock.Advance(2 * time.Minute)
	if !f.Allowed("ip") {
		t.Fatal("window expired, should be allowed again")
	}
}

func TestFailureLimiterIsolatesKeys(t *testing.T) {
	_ = withFakeClock(t)
	f := NewFailureLimiter(1, time.Minute)
	f.RecordFailure("a")
	if f.Allowed("a") {
		t.Fatal("a should be blocked")
	}
	if !f.Allowed("b") {
		t.Fatal("b should not be affected by a's failures")
	}
}

// TestRunGCEvictsAndStopsOnCtx covers both limiters' background GC loop.
// Uses real time at a short interval — the loop ticks at least once
// within the test's wall-clock budget, drops the stale key, and exits
// cleanly when the context is canceled.
func TestRunGCEvictsAndStopsOnCtx(t *testing.T) {
	t.Parallel()
	clock := withFakeClock(t)

	l := NewLimiter(1.0, 1, 50*time.Millisecond)
	l.Allow("stale")
	if l.Size() != 1 {
		t.Fatalf("setup: size = %d", l.Size())
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		l.RunGC(ctx, 10*time.Millisecond)
	}()

	clock.Advance(time.Second) // age out "stale" relative to the fake clock
	// Wait up to 500ms for a GC tick to fire.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if l.Size() == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if l.Size() != 0 {
		t.Fatalf("RunGC did not evict; size = %d", l.Size())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("RunGC did not exit on ctx cancel")
	}
}

func TestFailureLimiterGC(t *testing.T) {
	clock := withFakeClock(t)
	f := NewFailureLimiter(3, time.Minute)
	f.RecordFailure("stale")
	f.RecordFailure("fresh")
	clock.Advance(90 * time.Second)
	f.RecordFailure("fresh") // bump fresh's window to now
	f.GC()
	if f.Size() != 1 {
		t.Fatalf("GC should drop stale, got %d entries", f.Size())
	}
}
