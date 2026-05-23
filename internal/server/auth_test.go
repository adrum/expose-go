package server_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/server"
)

// authFixture spins up a control endpoint with the supplied options and
// returns its URL plus a cleanup. Tunnel routing is not needed for the auth
// tests, so it is omitted.
func authFixture(t *testing.T, opts server.ControlOptions) string {
	t.Helper()
	if opts.Registry == nil {
		opts.Registry = server.NewRegistry()
	}
	if opts.Hostname == "" {
		opts.Hostname = "example.com"
	}
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(opts))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestAuthValidateTokensRejectsUnknown(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{ID: 1, Name: "alice", Token: "good"})
	url := authFixture(t, server.ControlOptions{
		ValidateAuthTokens: true,
		Users:              store,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := client.Connect(ctx, client.Options{
		ServerURL: url,
		AuthToken: "wrong",
		Upstream:  "127.0.0.1:80",
	})
	var fatal *client.FatalError
	if !errors.As(err, &fatal) {
		t.Fatalf("expected FatalError, got %T: %v", err, err)
	}
	if fatal.Event != protocol.EventAuthenticationFailed {
		t.Errorf("event = %q", fatal.Event)
	}
	if fatal.Message != "invalid_auth_token" {
		t.Errorf("message = %q", fatal.Message)
	}
}

func TestAuthValidateTokensAcceptsKnown(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{
		ID: 1, Name: "alice", Token: "good",
		CanSpecifySubdomains: true,
	})
	url := authFixture(t, server.ControlOptions{
		ValidateAuthTokens: true,
		Users:              store,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sess, err := client.Connect(ctx, client.Options{
		ServerURL: url, AuthToken: "good",
		Upstream: "127.0.0.1:80", Subdomain: "alice-app",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if sess.Info().User.ID != 1 {
		t.Errorf("authenticated user id = %d", sess.Info().User.ID)
	}
	if sess.Info().User.CanSpecifySubdomains != 1 {
		t.Errorf("expected can_specify_subdomains=1, got %d", sess.Info().User.CanSpecifySubdomains)
	}
}

func TestAuthCooldownDeniesConnection(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{
		ID: 1, Token: "tok",
		CooldownEndsAt: time.Now().Add(1 * time.Hour),
	})
	url := authFixture(t, server.ControlOptions{ValidateAuthTokens: true, Users: store})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := client.Connect(ctx, client.Options{ServerURL: url, AuthToken: "tok", Upstream: "127.0.0.1:80"})
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Message != "connection_cooldown_active" {
		t.Fatalf("expected connection_cooldown_active fatal, got %v", err)
	}
}

func TestAuthMaxConnectionsEnforced(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{
		ID: 1, Token: "tok",
		MaxConnections:       1,
		CanSpecifySubdomains: true,
	})
	reg := server.NewRegistry()
	url := authFixture(t, server.ControlOptions{
		ValidateAuthTokens: true, Users: store, Registry: reg,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	first, err := client.Connect(ctx, client.Options{ServerURL: url, AuthToken: "tok", Upstream: "127.0.0.1:80", Subdomain: "one"})
	if err != nil {
		t.Fatalf("first Connect: %v", err)
	}
	defer first.Close()
	go first.Run(ctx)

	_, err = client.Connect(ctx, client.Options{ServerURL: url, AuthToken: "tok", Upstream: "127.0.0.1:80", Subdomain: "two"})
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Message != "maximum_connection_count" {
		t.Fatalf("expected maximum_connection_count, got %v", err)
	}
}

func TestAuthCustomSubdomainDeniedNonFatally(t *testing.T) {
	// User without can_specify_subdomains requesting a specific subdomain
	// should get a non-fatal `error` event followed by an `authenticated`
	// with a server-generated random subdomain.
	store := server.NewMemoryUserStore(&server.User{ID: 1, Token: "tok"})
	url := authFixture(t, server.ControlOptions{ValidateAuthTokens: true, Users: store})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Drive the protocol directly so we can observe the error+authenticated sequence.
	c, _, err := websocket.Dial(ctx, toWS(url, "tok"), &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Expose-Control": []string{"enabled"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(websocket.StatusNormalClosure, "")

	payload, _ := protocol.Encode(protocol.EventAuthenticate, protocol.AuthenticateHTTP{
		Type: protocol.TunnelHTTP, Host: "127.0.0.1:3000", Subdomain: "wanted",
	})
	if err := c.Write(ctx, websocket.MessageText, payload); err != nil {
		t.Fatal(err)
	}

	// First reply: non-fatal error.
	env := mustReadEnv(t, ctx, c)
	if env.Event != protocol.EventError {
		t.Fatalf("first event = %q, want error", env.Event)
	}
	var msg protocol.Message
	_ = protocol.DecodeAs(env, &msg)
	if msg.Message != "custom_subdomain_unauthorized" {
		t.Errorf("error message = %q", msg.Message)
	}

	// Second reply: authenticated with a different (random) subdomain.
	env = mustReadEnv(t, ctx, c)
	if env.Event != protocol.EventAuthenticated {
		t.Fatalf("second event = %q, want authenticated", env.Event)
	}
	var auth protocol.Authenticated
	_ = protocol.DecodeAs(env, &auth)
	if auth.Subdomain == "" || auth.Subdomain == "wanted" {
		t.Errorf("expected random subdomain, got %q", auth.Subdomain)
	}
}

func TestAuthCustomDomainDeniedWhenUnauthorized(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{ID: 1, Token: "tok"})
	url := authFixture(t, server.ControlOptions{ValidateAuthTokens: true, Users: store, Hostname: "example.com"})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := client.Connect(ctx, client.Options{
		ServerURL:  url,
		AuthToken:  "tok",
		Upstream:   "127.0.0.1:80",
		ServerHost: "whitelabel.example.net",
	})
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Message != "custom_domain_unauthorized" {
		t.Fatalf("expected custom_domain_unauthorized fatal, got %v", err)
	}
}

func TestAuthReservedSubdomainRejected(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{ID: 1, Token: "tok", CanSpecifySubdomains: true})
	url := authFixture(t, server.ControlOptions{
		ValidateAuthTokens: true,
		Users:              store,
		ReservedSubdomains: []string{"admin", "Api"},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := client.Connect(ctx, client.Options{
		ServerURL: url, AuthToken: "tok", Upstream: "127.0.0.1:80", Subdomain: "API",
	})
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Event != protocol.EventSubdomainTaken {
		t.Fatalf("expected subdomainTaken fatal for reserved subdomain, got %v", err)
	}
}

func TestMaximumConnectionLengthSendsAnnounceAndFatal(t *testing.T) {
	url := authFixture(t, server.ControlOptions{
		MaximumConnectionLength: 50 * time.Millisecond,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	c, _, err := websocket.Dial(ctx, toWS(url, ""), &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Expose-Control": []string{"enabled"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(websocket.StatusNormalClosure, "")

	payload, _ := protocol.Encode(protocol.EventAuthenticate, protocol.AuthenticateHTTP{
		Type: protocol.TunnelHTTP, Host: "127.0.0.1:3000", Subdomain: "timed",
	})
	if err := c.Write(ctx, websocket.MessageText, payload); err != nil {
		t.Fatal(err)
	}

	// Expect authenticated, then setMaximumConnectionLength, then
	// closeWithoutReconnect once the timer fires.
	if got := mustReadEnv(t, ctx, c).Event; got != protocol.EventAuthenticated {
		t.Fatalf("event[0] = %q, want authenticated", got)
	}
	env := mustReadEnv(t, ctx, c)
	if env.Event != protocol.EventSetMaximumConnectionLength {
		t.Fatalf("event[1] = %q, want setMaximumConnectionLength", env.Event)
	}
	var lengthMsg protocol.SetMaximumConnectionLength
	_ = protocol.DecodeAs(env, &lengthMsg)
	if lengthMsg.Length != 1 {
		t.Errorf("Length = %d, want 1 (50ms rounded up)", lengthMsg.Length)
	}
	if got := mustReadEnv(t, ctx, c).Event; got != protocol.EventCloseWithoutReconnect {
		t.Fatalf("event[2] = %q, want closeWithoutReconnect", got)
	}
}

func TestAuthAnonymousWhenValidationDisabled(t *testing.T) {
	// With ValidateAuthTokens false, no Users store, and an empty token,
	// the connection should be accepted as the anonymous user.
	url := authFixture(t, server.ControlOptions{})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	sess, err := client.Connect(ctx, client.Options{
		ServerURL: url, Upstream: "127.0.0.1:80", Subdomain: "anon",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	if sess.Info().User.ID != 0 {
		t.Errorf("expected anonymous user (id=0), got %d", sess.Info().User.ID)
	}
}

func TestMemoryUserStoreRejectsEmptyToken(t *testing.T) {
	s := server.NewMemoryUserStore()
	s.Add(&server.User{ID: 1, Token: ""}) // ignored
	if _, err := s.FindByToken(""); !errors.Is(err, server.ErrUserNotFound) {
		t.Fatalf("expected server.ErrUserNotFound for empty token, got %v", err)
	}
}

// --- helpers ---------------------------------------------------------------

func toWS(httpURL, token string) string {
	u := httpURL
	if len(u) > 7 && u[:7] == "http://" {
		u = "ws://" + u[7:]
	}
	return u + "/expose/control?authToken=" + token
}

func mustReadEnv(t *testing.T, ctx context.Context, c *websocket.Conn) protocol.Envelope {
	t.Helper()
	_, data, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	env, err := protocol.Decode(data)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return env
}
