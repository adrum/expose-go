package main

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/protocol"
)

// The manager's package vars are swapped ONCE here, in init, and never
// written again — the real 1s poll and 15s restart delay would make these
// tests unbearable. Restoring them per-test looks tidier but is a data race:
// a session goroutine outlives the manager that spawned it (it sleeps for
// viteRestartDelay before re-arming), so it can still be reading these after
// the manager has returned and a t.Cleanup has "safely" put them back. Only
// the per-test behaviour moves, and that goes through a mutex.
func init() {
	viteHotPollInterval = 5 * time.Millisecond
	viteRestartDelay = 20 * time.Millisecond
	runViteSessionFn = func(ctx context.Context, opts client.Options, _ func(protocol.Authenticated), _ *log.Logger) {
		viteFakeMu.Lock()
		h := viteFake
		viteFakeMu.Unlock()
		if h == nil {
			return
		}
		h.record(opts.Upstream)
		h.run(h, ctx, opts)
	}
}

var (
	viteFakeMu sync.Mutex
	viteFake   *viteHarness
)

// viteHarness is the currently-installed test double for a dev-tunnel
// session: it records every session the manager starts, and runs whatever
// behaviour the test wants (die immediately, block until cancelled, …).
type viteHarness struct {
	mu      sync.Mutex
	starts  []string // opts.Upstream, one entry per session started
	started chan string
	run     func(h *viteHarness, ctx context.Context, opts client.Options)
}

func newViteHarness(t *testing.T, run func(h *viteHarness, ctx context.Context, opts client.Options)) *viteHarness {
	t.Helper()
	h := &viteHarness{started: make(chan string, 16), run: run}
	viteFakeMu.Lock()
	viteFake = h
	viteFakeMu.Unlock()
	t.Cleanup(func() {
		viteFakeMu.Lock()
		viteFake = nil
		viteFakeMu.Unlock()
	})
	return h
}

func (h *viteHarness) record(upstream string) {
	h.mu.Lock()
	h.starts = append(h.starts, upstream)
	h.mu.Unlock()
	select {
	case h.started <- upstream:
	default:
	}
}

func (h *viteHarness) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.starts)
}

// awaitStart waits for the next session to begin, failing the test rather
// than hanging if the manager never starts one.
func (h *viteHarness) awaitStart(t *testing.T, why string) string {
	t.Helper()
	select {
	case up := <-h.started:
		return up
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s (sessions so far: %d)", why, h.count())
		return ""
	}
}

func writeHot(t *testing.T, path, url string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(url), 0o644); err != nil {
		t.Fatalf("write hot file: %v", err)
	}
}

// startManager runs the manager and registers a cleanup that stops it and
// waits for it to exit, so one test's manager can't still be starting
// sessions while the next test is counting them.
func startManager(t *testing.T, hot string, appSub string) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runViteManager(ctx, hot, client.Options{}, client.NewViteRewrite(), nil, func() string { return appSub }, func() string { return "" })
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("runViteManager did not exit after cancel")
		}
	})
	return cancel
}

// A dev-tunnel session that dies on its own must be restarted. Nothing else
// will: the manager only reacts to the hot file CHANGING, and a dead session
// leaves the main tunnel serving HTML that points at a public host the server
// no longer has a session for — which surfaces in a browser as a text/html
// MIME error and a null-status CORS failure, nowhere near the real cause.
func TestViteManagerRestartsSessionThatDiedOnItsOwn(t *testing.T) {
	hot := filepath.Join(t.TempDir(), "hot")
	writeHot(t, hot, "https://site.test:5173")

	// Returning immediately simulates RunWithRetry giving up.
	h := newViteHarness(t, func(_ *viteHarness, _ context.Context, _ client.Options) {})

	startManager(t, hot, "abc")

	h.awaitStart(t, "the first session")
	// The hot file has not changed — only the death-driven re-arm can
	// produce this one.
	h.awaitStart(t, "the session to be restarted after it died")
}

// The mirror case: a session the manager cancelled ITSELF (because the hot
// file changed) must not also be restarted. Without the vctx.Err() guard the
// cancelled session re-arms too, and the manager tears down the healthy
// replacement to start a third — churn that would reconnect the tunnel, and
// move nothing, for no reason.
//
// The hot file has to CHANGE rather than disappear: with no hot file there is
// nothing to restart, so a spurious re-arm would be invisible.
func TestViteManagerDoesNotRestartSessionItCancelled(t *testing.T) {
	hot := filepath.Join(t.TempDir(), "hot")
	writeHot(t, hot, "https://site.test:5173")

	// A healthy session runs until its context is cancelled.
	h := newViteHarness(t, func(_ *viteHarness, ctx context.Context, _ client.Options) {
		<-ctx.Done()
	})

	startManager(t, hot, "abc")

	if up := h.awaitStart(t, "the first session"); up != "site.test:5173" {
		t.Fatalf("first session upstream = %q, want site.test:5173", up)
	}
	writeHot(t, hot, "https://site.test:5174")
	if up := h.awaitStart(t, "the session for the changed hot file"); up != "site.test:5174" {
		t.Fatalf("second session upstream = %q, want site.test:5174", up)
	}

	// Well past viteRestartDelay: if the cancelled first session re-armed,
	// a third session has started by now.
	time.Sleep(20 * viteRestartDelay)
	if got := h.count(); got != 2 {
		h.mu.Lock()
		starts := h.starts
		h.mu.Unlock()
		t.Errorf("started %d sessions, want 2 — a cancelled session was restarted; starts=%v", got, starts)
	}
}

// Shutting the manager down must not leave a restart pending.
func TestViteManagerStopsOnContextCancel(t *testing.T) {
	hot := filepath.Join(t.TempDir(), "hot")
	writeHot(t, hot, "https://site.test:5173")

	h := newViteHarness(t, func(_ *viteHarness, _ context.Context, _ client.Options) {})

	cancel := startManager(t, hot, "abc")

	h.awaitStart(t, "the first session")
	cancel()

	time.Sleep(20 * viteRestartDelay)
	before := h.count()
	time.Sleep(20 * viteRestartDelay)
	if after := h.count(); after != before {
		t.Errorf("sessions kept starting after cancel: %d → %d", before, after)
	}
}
