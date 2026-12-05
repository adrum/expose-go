package server

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestRegistryAddSiteRejectsDuplicate(t *testing.T) {
	r := NewRegistry()
	s := &Site{Subdomain: "abc", ClientID: "c1"}
	if err := r.AddSite(s); err != nil {
		t.Fatal(err)
	}
	if err := r.AddSite(&Site{Subdomain: "abc", ClientID: "c2"}); !errors.Is(err, ErrSubdomainTaken) {
		t.Fatalf("expected ErrSubdomainTaken, got %v", err)
	}
}

func TestRegistrySitesReturnsSortedSnapshot(t *testing.T) {
	r := NewRegistry()
	_ = r.AddSite(&Site{Subdomain: "zeta", ClientID: "c1"})
	_ = r.AddSite(&Site{Subdomain: "alpha", ClientID: "c2"})
	_ = r.AddSite(&Site{Subdomain: "mu", ClientID: "c3"})
	got := r.Sites()
	if len(got) != 3 {
		t.Fatalf("Sites() returned %d entries", len(got))
	}
	if got[0].Subdomain != "alpha" || got[1].Subdomain != "mu" || got[2].Subdomain != "zeta" {
		t.Fatalf("Sites() not sorted by subdomain: %#v", got)
	}
}

func TestRegistryDisconnectSubdomain(t *testing.T) {
	r := NewRegistry()
	if r.DisconnectSubdomain("missing") {
		t.Fatal("expected false for unknown subdomain")
	}
}

func TestRegistryRemoveSiteOnlyMatchingClient(t *testing.T) {
	r := NewRegistry()
	s := &Site{Subdomain: "abc", ClientID: "c1"}
	_ = r.AddSite(s)

	// Wrong client_id: no-op.
	r.RemoveSite("abc", "other")
	if got := r.LookupSite("abc"); got == nil {
		t.Fatal("site removed by wrong client_id")
	}
	// Correct client_id: removed.
	r.RemoveSite("abc", "c1")
	if got := r.LookupSite("abc"); got != nil {
		t.Fatal("site should have been removed")
	}
}

func TestRegistryTakePendingIsOneShot(t *testing.T) {
	r := NewRegistry()
	p := newPending("req-1", "abc", "c1", []byte("hello"), strings.NewReader(""), io.Discard, nopCloser{})
	if err := r.AddPending(p); err != nil {
		t.Fatal(err)
	}
	got := r.TakePending("req-1")
	if got != p {
		t.Fatalf("first take returned wrong pending: %v", got)
	}
	if again := r.TakePending("req-1"); again != nil {
		t.Fatalf("second take should be nil, got %v", again)
	}
}

// TestPendingMarkDoneClosesConn proves the public-side teardown contract:
// after MarkDone, the io.Closer passed at construction is closed and any
// pending pipe reader unblocks. This is what lets the tunnel handler safely
// return once the proxy goroutine is done.
func TestPendingMarkDoneClosesConn(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	p := newPending("r", "s", "c", nil, a, a, a)

	doneRead := make(chan error, 1)
	go func() {
		buf := make([]byte, 4)
		_, err := b.Read(buf)
		doneRead <- err
	}()
	p.MarkDone()
	select {
	case err := <-doneRead:
		if err == nil {
			t.Fatal("expected read error after MarkDone closed the conn")
		}
	case <-time.After(time.Second):
		t.Fatal("read did not unblock after MarkDone")
	}
	// Done channel is closed.
	select {
	case <-p.Done():
	case <-time.After(time.Second):
		t.Fatal("Done() did not close")
	}
}

func TestPendingMarkDoneIsIdempotent(t *testing.T) {
	closer := &countingCloser{}
	p := newPending("r", "s", "c", nil, strings.NewReader(""), io.Discard, closer)
	p.MarkDone()
	p.MarkDone()
	if closer.calls != 1 {
		t.Fatalf("expected publicCloser.Close called once, got %d", closer.calls)
	}
}

func TestPendingWaitReady(t *testing.T) {
	p := newPending("r", "s", "c", nil, strings.NewReader(""), io.Discard, nopCloser{})
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done <- p.WaitReady(ctx)
	}()
	p.MarkReady()
	if err := <-done; err != nil {
		t.Fatalf("WaitReady: %v", err)
	}
}

func TestPendingWaitReadyRespectsContext(t *testing.T) {
	p := newPending("r", "s", "c", nil, strings.NewReader(""), io.Discard, nopCloser{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := p.WaitReady(ctx); err == nil {
		t.Fatal("expected context error")
	}
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

type countingCloser struct{ calls int }

func (c *countingCloser) Close() error { c.calls++; return nil }

func TestReplaceSiteOnlySwapsTheCurrentHolder(t *testing.T) {
	r := NewRegistry()
	old := &Site{Subdomain: "apps", ClientID: "c1", UserID: 7}
	if err := r.AddSite(old); err != nil {
		t.Fatal(err)
	}
	next := &Site{Subdomain: "apps", ClientID: "c2", UserID: 7}
	if !r.ReplaceSite(old, next) {
		t.Fatal("ReplaceSite refused the current holder")
	}
	if got := r.LookupSite("apps"); got != next {
		t.Fatalf("LookupSite = %+v, want the replacement", got)
	}
	if r.ReplaceSite(old, &Site{Subdomain: "apps", ClientID: "c3", UserID: 7}) {
		t.Fatal("ReplaceSite swapped a site that was no longer the holder")
	}
	// The replaced session's deferred cleanup must not evict the new one.
	r.RemoveSite("apps", "c1")
	if r.LookupSite("apps") != next {
		t.Fatal("the old session's RemoveSite evicted its replacement")
	}
	if n := r.CountForUser(7); n != 1 {
		t.Fatalf("CountForUser = %d, want 1 (one session replaced another)", n)
	}
}
