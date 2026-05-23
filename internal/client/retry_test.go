package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/server"
)

// TestRetryRecoversFromTransientFailure simulates a server that rejects
// websocket upgrades until a flag is flipped; the client should retry past
// the failing window and succeed.
func TestRetryRecoversFromTransientFailure(t *testing.T) {
	var ready atomic.Bool
	reg := server.NewRegistry()
	real := server.ControlHandler(server.ControlOptions{Hostname: "example.com", Registry: reg})

	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ready.Load() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		real.ServeHTTP(w, r)
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Flip ready after ~75 ms — that's after at least one failed dial plus
	// one backoff at 30 ms.
	go func() {
		time.Sleep(75 * time.Millisecond)
		ready.Store(true)
	}()

	connectedCount := atomic.Int32{}
	done := make(chan error, 1)
	go func() {
		done <- client.RunWithRetry(ctx,
			client.Options{ServerURL: srv.URL, Upstream: "127.0.0.1:80", Subdomain: "retry-me"},
			client.RetryOptions{MaxRetries: 10, Backoff: 30 * time.Millisecond},
			func(_ protocol.Authenticated) {
				connectedCount.Add(1)
				cancel() // success: exit the run loop
			},
		)
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected ctx.Canceled, got %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("client never reconnected")
	}
	if got := connectedCount.Load(); got != 1 {
		t.Fatalf("expected 1 successful connect, got %d", got)
	}
}

// TestRetryGivesUpAfterMaxRetries points the client at a TCP port that
// nothing is listening on; after MaxRetries+1 failures the function returns
// a wrapping error.
func TestRetryGivesUpAfterMaxRetries(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := client.RunWithRetry(ctx,
		client.Options{ServerURL: "ws://127.0.0.1:1", Upstream: "127.0.0.1:80"},
		client.RetryOptions{MaxRetries: 2, Backoff: 20 * time.Millisecond},
		nil,
	)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "gave up after 2 retries") {
		t.Fatalf("error should mention give-up: %v", err)
	}
}

// TestRetryFatalErrorStopsImmediately verifies that subdomainTaken is
// surfaced after one attempt with no retries — the server's explicit
// "do not reconnect" trumps the retry policy.
func TestRetryFatalErrorStopsImmediately(t *testing.T) {
	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname: "example.com", Registry: reg,
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// First client claims "taken".
	first, err := client.Connect(ctx, client.Options{
		ServerURL: srv.URL, Upstream: "127.0.0.1:80", Subdomain: "taken",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	go first.Run(ctx)

	start := time.Now()
	err = client.RunWithRetry(ctx,
		client.Options{ServerURL: srv.URL, Upstream: "127.0.0.1:80", Subdomain: "taken"},
		client.RetryOptions{MaxRetries: 5, Backoff: 1 * time.Second},
		nil,
	)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Errorf("fatal error took %s — retries probably ran instead of failing fast", elapsed)
	}
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Event != protocol.EventSubdomainTaken {
		t.Fatalf("expected subdomainTaken FatalError, got %v", err)
	}
}

// TestRetryReconnectsAfterPeerClose: connect, kill the server's listener
// out from under the client, ensure the client reconnects when the server
// comes back on the same address.
func TestRetryReconnectsAfterPeerClose(t *testing.T) {
	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname: "example.com", Registry: reg,
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	connectedCount := atomic.Int32{}
	connectedSig := make(chan struct{}, 4)
	done := make(chan error, 1)
	go func() {
		done <- client.RunWithRetry(ctx,
			client.Options{ServerURL: srv.URL, Upstream: "127.0.0.1:80", Subdomain: "flap"},
			client.RetryOptions{MaxRetries: 10, Backoff: 30 * time.Millisecond},
			func(_ protocol.Authenticated) {
				connectedCount.Add(1)
				connectedSig <- struct{}{}
			},
		)
	}()

	// Wait for first connect.
	select {
	case <-connectedSig:
	case <-time.After(2 * time.Second):
		t.Fatal("first connect timed out")
	}
	// Disconnect the live tunnel from the server side, mimicking a
	// transient peer close. The client should reconnect.
	if !reg.DisconnectSubdomain("flap") {
		t.Fatal("could not disconnect tunnel from registry")
	}
	select {
	case <-connectedSig:
	case <-time.After(2 * time.Second):
		t.Fatal("second connect (after peer close) timed out")
	}
	cancel()
	<-done

	if got := connectedCount.Load(); got < 2 {
		t.Fatalf("expected ≥2 connects, got %d", got)
	}
}

func TestRetryRespectsCtxCancelDuringBackoff(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	// Point at a dead port so the first connect fails, dropping us into
	// backoff. Cancel mid-sleep; RunWithRetry should return ctx.Canceled.
	done := make(chan error, 1)
	go func() {
		done <- client.RunWithRetry(ctx,
			client.Options{ServerURL: "ws://127.0.0.1:1", Upstream: "127.0.0.1:80"},
			client.RetryOptions{MaxRetries: 5, Backoff: 5 * time.Second},
			nil,
		)
	}()
	time.Sleep(200 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected ctx.Canceled, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not interrupt the backoff sleep")
	}
}
