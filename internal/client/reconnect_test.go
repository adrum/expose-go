package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/server"
)

// restartableServer is an expose control endpoint whose registry can be
// swapped for a fresh one, standing in for a server process being replaced.
type restartableServer struct {
	srv     *httptest.Server
	handler atomic.Pointer[http.Handler]
	users   server.UserStore
}

func newRestartableServer(t *testing.T, users server.UserStore) (*restartableServer, *server.Registry) {
	t.Helper()
	rs := &restartableServer{users: users}
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*rs.handler.Load()).ServeHTTP(w, r)
	}))
	rs.srv = httptest.NewServer(mux)
	t.Cleanup(rs.srv.Close)
	return rs, rs.restart()
}

// restart installs a fresh registry, as a newly started server process has.
func (rs *restartableServer) restart() *server.Registry {
	reg := server.NewRegistry()
	var h http.Handler = server.ControlHandler(server.ControlOptions{
		Hostname:           "example.com",
		Registry:           reg,
		ValidateAuthTokens: true,
		Users:              rs.users,
	})
	rs.handler.Store(&h)
	return reg
}

// limitedUser may not choose subdomains, so it is assigned random ones.
func limitedUser() server.UserStore {
	return server.NewMemoryUserStore(&server.User{ID: 7, Token: "limited"})
}

// TestReconnectKeepsAssignedSubdomainAcrossServerRestart covers a server
// being replaced: the client must come back on the random subdomain it was
// first given, even though its user may not choose subdomains, and report
// the drop and recovery as state changes.
func TestReconnectKeepsAssignedSubdomainAcrossServerRestart(t *testing.T) {
	rs, reg := newRestartableServer(t, limitedUser())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var (
		mu     sync.Mutex
		states []client.State
	)
	connected := make(chan protocol.Authenticated, 4)
	done := make(chan error, 1)
	go func() {
		done <- client.RunWithRetry(ctx,
			client.Options{ServerURL: rs.srv.URL, AuthToken: "limited", Upstream: "127.0.0.1:80"},
			client.RetryOptions{
				MaxRetries: client.RetryForever,
				Backoff:    20 * time.Millisecond,
				MaxBackoff: 40 * time.Millisecond,
				OnState: func(c client.StateChange) {
					mu.Lock()
					states = append(states, c.State)
					mu.Unlock()
				},
			},
			func(info protocol.Authenticated) { connected <- info },
		)
	}()

	var first protocol.Authenticated
	select {
	case first = <-connected:
	case <-time.After(2 * time.Second):
		t.Fatal("first connect timed out")
	}
	if first.Subdomain == "" {
		t.Fatal("server assigned no subdomain")
	}

	// Replace the server: new registry, old session dropped.
	rs.restart()
	if !reg.DisconnectSubdomain(first.Subdomain) {
		t.Fatal("could not drop the first session")
	}

	select {
	case again := <-connected:
		if again.Subdomain != first.Subdomain {
			t.Fatalf("reconnected on %q, want the original %q", again.Subdomain, first.Subdomain)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reconnect timed out")
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("RunWithRetry = %v, want context.Canceled", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []client.State{client.StateConnected, client.StateLost, client.StateReconnecting, client.StateRestored, client.StateStopped}
	if len(states) != len(want) {
		t.Fatalf("states = %v, want %v", states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Fatalf("states = %v, want %v", states, want)
		}
	}
}

// TestReconnectReclaimsSubdomainFromOwnLiveSession covers a client that
// reconnects while the server still holds its old session (a half-open
// connection the server hasn't noticed yet): presenting the old client_id
// takes the subdomain over at once, even though the old session still
// answers pings. Without it, the subdomain stays with its holder.
func TestReconnectReclaimsSubdomainFromOwnLiveSession(t *testing.T) {
	rs, _ := newRestartableServer(t, limitedUser())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	base := client.Options{ServerURL: rs.srv.URL, AuthToken: "limited", Upstream: "127.0.0.1:80"}
	old, err := client.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	oldRun := make(chan error, 1)
	go func() { oldRun <- old.Run(ctx) }() // keeps answering pings
	info := old.Info()

	// A stranger presenting the wrong client_id doesn't get the name.
	stranger := base
	stranger.Subdomain = info.Subdomain
	stranger.PreviousClientID = "0000000000000000"
	_, err = client.Connect(ctx, stranger)
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Event != protocol.EventSubdomainTaken {
		t.Fatalf("connect with wrong client_id = %v, want subdomainTaken", err)
	}

	// The same client, presenting its previous client_id, takes it over.
	again := base
	again.Subdomain = info.Subdomain
	again.PreviousClientID = info.ClientID
	sess, err := client.Connect(ctx, again)
	if err != nil {
		t.Fatalf("reclaim: %v", err)
	}
	defer sess.Close()
	if got := sess.Info().Subdomain; got != info.Subdomain {
		t.Fatalf("reclaimed %q, want %q", got, info.Subdomain)
	}

	// The superseded session is closed by the server.
	select {
	case <-oldRun:
	case <-time.After(2 * time.Second):
		t.Fatal("old session was not closed after the takeover")
	}
}

// TestConnectAcceptsRandomSubdomainAfterRefusedRequest: a user who may not
// choose subdomains asks for a custom one; the server sends a non-fatal
// error event, then authenticates on a random name. Connect must skip the
// error event rather than fail on it.
func TestConnectAcceptsRandomSubdomainAfterRefusedRequest(t *testing.T) {
	rs, _ := newRestartableServer(t, limitedUser())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, client.Options{
		ServerURL: rs.srv.URL, AuthToken: "limited", Upstream: "127.0.0.1:80", Subdomain: "vanity",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if got := sess.Info().Subdomain; got == "vanity" || got == "" {
		t.Fatalf("subdomain = %q, want a random one", got)
	}
}

// TestRetryBacksOffExponentially: with MaxBackoff set, the delay doubles
// after each failed attempt and is capped at MaxBackoff.
func TestRetryBacksOffExponentially(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	var delays []time.Duration
	err := client.RunWithRetry(context.Background(),
		client.Options{ServerURL: srv.URL, Upstream: "127.0.0.1:80"},
		client.RetryOptions{
			MaxRetries: 4,
			Backoff:    5 * time.Millisecond,
			MaxBackoff: 20 * time.Millisecond,
			OnState: func(c client.StateChange) {
				if c.State == client.StateReconnecting {
					delays = append(delays, c.Delay)
				}
			},
		}, nil)
	if err == nil {
		t.Fatal("expected RunWithRetry to give up")
	}
	want := []time.Duration{5 * time.Millisecond, 10 * time.Millisecond, 20 * time.Millisecond, 20 * time.Millisecond}
	if len(delays) != len(want) {
		t.Fatalf("delays = %v, want %v", delays, want)
	}
	for i := range want {
		if delays[i] != want[i] {
			t.Fatalf("delays = %v, want %v", delays, want)
		}
	}
}
