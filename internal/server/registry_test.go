package server

import (
	"context"
	"errors"
	"io"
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
	// Real Control conns close on Close(); the fake transport in registry
	// tests doesn't have one, so test only the lookup path here.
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
	p := newPending("req-1", "abc", "c1", []byte("hello"), nil)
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

func TestPendingResponsePipe(t *testing.T) {
	p := newPending("r", "s", "c", nil, nil)
	go func() {
		_ = p.WriteResponseChunk([]byte("hello "))
		_ = p.WriteResponseChunk([]byte("world"))
		p.CloseResponse()
	}()
	got, err := io.ReadAll(p.ResponseReader())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello world" {
		t.Fatalf("got %q", got)
	}
}

func TestPendingWaitReady(t *testing.T) {
	p := newPending("r", "s", "c", nil, nil)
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
	p := newPending("r", "s", "c", nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := p.WaitReady(ctx); err == nil {
		t.Fatal("expected context error")
	}
}
