// Package client implements the expose tunnel client.
//
// A Session is built in two phases: Connect dials the control WS and
// completes the authenticate exchange, returning the server's reply so the
// caller can print the public URL or wire up tests. Session.Run then enters
// the steady-state event loop and blocks until the connection closes or a
// fatal event is received.
package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/wstransport"
)

// Options configures the client.
type Options struct {
	// ServerURL is the WebSocket URL of the expose-server's control endpoint,
	// e.g. ws://localhost:8080 or wss://expose.example.com:443. The
	// /expose/control path is appended automatically. Required.
	ServerURL string

	// AuthToken is sent as the authToken query parameter. May be empty.
	AuthToken string

	// Version is sent as the version query parameter; empty omits it.
	Version string

	// Upstream is the local host:port to forward to, e.g. 127.0.0.1:3000.
	// Required.
	Upstream string

	// UpstreamHTTPS forwards to the upstream over TLS (https:// + a TLS
	// dial for WebSocket upgrades) instead of plain HTTP. Certificate
	// verification is skipped — the upstream is a local dev server with a
	// self-signed cert (e.g. a Vite dev server on https://<site>:5173).
	UpstreamHTTPS bool

	// MainHost is the main app tunnel's public host, set only on a Vite
	// dev-server tunnel. Absolute URLs on the app origin (the upstream host
	// without the dev-server port, e.g. https://<site>.test/login baked in by
	// Laravel Wayfinder from APP_URL) are rewritten to this host so app
	// navigation goes to the app tunnel, while Vite dev-origin URLs
	// (https://<site>.test:5173/…) and the HMR host still go to this tunnel.
	MainHost string

	// ViteHostRewrite, when set, makes the body rewriter replace every
	// mention of the upstream's host (and host:port) with the tunnel's
	// public host — not just absolute URLs. A Vite dev server configured
	// with a fixed HMR host (laravel-vite-plugin's detectTls) bakes that
	// host and port into @vite/client as the HMR WebSocket target
	// (directSocketHost "host:5173/" and a bare __HMR_HOSTNAME__/__HMR_PORT__),
	// so the browser would otherwise connect HMR straight to <site>.test:5173
	// instead of through the tunnel. Used only on the dev-server tunnel.
	ViteHostRewrite bool

	// TunnelType is "http" (default) or "tcp". TCP tunnels expose a raw
	// byte stream on a server-allocated port rather than an HTTP subdomain.
	TunnelType string

	// LocalPort is the local TCP port for type=tcp tunnels. The server
	// echoes this back as the "port" field of authenticated and the client
	// dials 127.0.0.1:LocalPort for every inbound createTcpProxy.
	LocalPort int

	// Subdomain optionally requests a specific subdomain.
	Subdomain string

	// PreviousClientID is the client_id of this client's previous session.
	// RunWithRetry sets it on reconnect so the server can hand Subdomain back
	// to us even while it still holds it for that (now dead) session.
	PreviousClientID string

	// ServerHost optionally requests a custom server_host (Pro whitelabel).
	ServerHost string

	// PublicScheme is the scheme of public URLs the server exposes
	// ("http" or "https"). Used when rewriting Location headers on upstream
	// responses from a local URL to the public tunnel URL. Defaults to
	// "https" if empty.
	PublicScheme string

	// PreventCORS, when true, makes the client inject
	// Access-Control-Allow-Origin: * on every non-upgrade upstream response.
	PreventCORS bool

	// CORSOrigins is an allow-list of origins for scoped CORS. When non-empty
	// and a request's Origin matches (case-insensitive, or "*" to match any),
	// the client reflects that Origin in Access-Control-Allow-Origin and adds
	// Vary: Origin — the form required for credentialed requests, which reject
	// the "*" wildcard. Takes precedence over PreventCORS.
	CORSOrigins []string

	// RewriteBody, when true, rewrites text responses (HTML/CSS/JS/JSON) so a
	// local app's absolute URLs resolve over the tunnel: the upstream host is
	// swapped for the public tunnel host automatically, plus any explicit
	// Rewrites pairs are applied. Needed for apps that emit absolute asset
	// URLs (Laravel APP_URL, a Vite dev-server URL, etc.).
	RewriteBody bool

	// Rewrites are extra literal from=>to replacements applied to rewritten
	// text bodies, each "from=to" (e.g. a Vite dev-server URL → its own public
	// tunnel URL). Applied in addition to the automatic upstream-host swap.
	Rewrites []string

	// ViteRewrite, when non-nil, is a live from→to replacement applied to
	// rewritten bodies — used for a Vite dev server whose tunnel comes and
	// goes while the main tunnel stays up. It's read per request so the value
	// can change (dev server started/stopped) without reconnecting.
	ViteRewrite *ViteRewrite

	// BasicAuth, when non-empty, gates every public request behind HTTP Basic
	// authentication enforced by the client (the origin never sees the
	// challenge). The value is "username:password", mirroring the PHP client's
	// --basicAuth. Visitors without matching credentials get a 401 with a
	// WWW-Authenticate: Basic realm=Expose challenge.
	BasicAuth string

	// MagicAuth, when true, gates every public request behind an email login
	// form served by the client, mirroring the PHP client's --magic-auth. A
	// visitor submits an email, and if it matches MagicAuthPatterns (or any
	// email when the list is empty) the client sets a signed cookie and lets
	// the request through. MagicAuthSecret keys the cookie's HMAC.
	MagicAuth         bool
	MagicAuthPatterns []string
	MagicAuthSecret   string

	// DNSServer, when non-empty, is the address of a DNS resolver (e.g.
	// "127.0.0.1") the client dials the upstream through, mirroring the PHP
	// client's --dns. Needed when the local host is a *.test name served by a
	// loopback resolver (Herd/Valet/dnsmasq) the system resolver can't see.
	DNSServer string

	// Recorder, when non-nil, captures each non-upgrade HTTP exchange for
	// the local inspector. WS-upgrade and TCP tunnels are not recorded —
	// their payloads have no HTTP-level structure to surface.
	Recorder Recorder

	// KeepaliveInterval is how often the client pings the server on the
	// control connection; after wstransport.DefaultKeepaliveMisses
	// unanswered pings it drops the connection so RunWithRetry reconnects.
	// Zero uses wstransport.DefaultKeepaliveInterval; negative disables.
	KeepaliveInterval time.Duration

	// Logger receives diagnostic messages. nil disables logging.
	Logger *log.Logger
}

// Recorder is the interface internal/inspector.Inspector satisfies. It
// lives here as an interface so the client package does not depend on the
// inspector at compile time — operators can plug in any sink they like.
type Recorder interface {
	Record(ctx context.Context, e RecordedExchange) error
}

// RecordedExchange is one captured HTTP request/response pair the client
// sends to its Recorder. Bytes are the wire-form headers + body, capped
// per-direction with Truncated set if a cap was hit.
type RecordedExchange struct {
	RequestID  string
	Subdomain  string
	Method     string
	URI        string
	Host       string
	StartedAt  time.Time
	Duration   time.Duration
	Request    []byte
	StatusCode int
	Response   []byte
	Truncated  bool
}

func (o *Options) logf(format string, args ...any) {
	if o.Logger == nil {
		return
	}
	o.Logger.Printf(format, args...)
}

// Session is an established control-channel connection.
type Session struct {
	opts    Options
	conn    *protocol.Conn
	info    protocol.Authenticated
	ctrlURL string // the resolved control-channel URL, used for dialling proxy WSes

	clientOnce sync.Once
	client     *http.Client // upstream HTTP client, DNS-aware when opts.DNSServer is set
}

// Info returns the server's authenticated reply (subdomain, server_host, etc.).
func (s *Session) Info() protocol.Authenticated { return s.info }

// Close terminates the control connection.
func (s *Session) Close() error { return s.conn.Close() }

// FatalError is returned by Connect or Run when the server sent a fatal
// event (authenticationFailed, subdomainTaken, closeWithoutReconnect).
// Callers can use errors.As to extract the originating event name.
type FatalError struct {
	Event   string
	Message string
}

func (f *FatalError) Error() string {
	if f.Message == "" {
		return "client: fatal: " + f.Event
	}
	return "client: fatal: " + f.Event + ": " + f.Message
}

// Connect dials the control endpoint, sends authenticate, and returns once
// the server replies with authenticated. Use Run to enter the steady-state
// event loop.
func Connect(ctx context.Context, opts Options) (*Session, error) {
	if opts.ServerURL == "" {
		return nil, errors.New("client: ServerURL is required")
	}
	if opts.Upstream == "" {
		return nil, errors.New("client: Upstream is required")
	}

	ctrlURL, err := buildControlURL(opts.ServerURL, opts.AuthToken, opts.Version)
	if err != nil {
		return nil, err
	}

	transport, _, err := wstransport.Dial(ctx, ctrlURL, http.Header{"X-Expose-Control": []string{"enabled"}})
	if err != nil {
		return nil, fmt.Errorf("client: dial %s: %w", ctrlURL, err)
	}
	conn := protocol.NewConn(transport)

	var authPayload any
	if opts.TunnelType == protocol.TunnelTCP {
		authPayload = protocol.AuthenticateTCP{
			Type: protocol.TunnelTCP,
			Port: opts.LocalPort,
		}
	} else {
		authPayload = protocol.AuthenticateHTTP{
			Type:             protocol.TunnelHTTP,
			Host:             opts.Upstream,
			Subdomain:        opts.Subdomain,
			ServerHost:       opts.ServerHost,
			PreviousClientID: opts.PreviousClientID,
		}
	}
	if err := conn.SendEvent(ctx, protocol.EventAuthenticate, authPayload); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("client: send authenticate: %w", err)
	}

	// A server may send non-fatal `error` events before its reply, e.g.
	// custom_subdomain_unauthorized when it ignores the requested subdomain
	// and assigns a random one (docs/protocol.md §5.1.2). Log and keep reading.
	var env protocol.Envelope
	for {
		env, err = conn.ReadEvent(ctx)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("client: read authenticate reply: %w", err)
		}
		if env.Event != protocol.EventError {
			break
		}
		var msg protocol.Message
		_ = protocol.DecodeAs(env, &msg)
		opts.logf("client: server: %s", msg.Message)
	}
	switch env.Event {
	case protocol.EventAuthenticated:
		var auth protocol.Authenticated
		if err := protocol.DecodeAs(env, &auth); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("client: decode authenticated: %w", err)
		}
		conn.SetClientID(auth.ClientID)
		return &Session{opts: opts, conn: conn, info: auth, ctrlURL: ctrlURL}, nil
	case protocol.EventAuthenticationFailed, protocol.EventSubdomainTaken, protocol.EventCloseWithoutReconnect:
		var msg protocol.Message
		_ = protocol.DecodeAs(env, &msg)
		_ = conn.Close()
		return nil, &FatalError{Event: env.Event, Message: msg.Message}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("client: unexpected reply %q to authenticate", env.Event)
	}
}

// ErrPeerClosed signals that the control connection ended without a fatal
// event from the server (network blip, server bounce, normal closure).
// RunWithRetry treats this as transient and retries.
var ErrPeerClosed = errors.New("client: peer closed connection")

// Run handles steady-state events on the control connection until ctx is
// done, the server closes the connection, or a fatal event arrives.
//
// Returns:
//   - ctx.Err() when the caller cancels.
//   - *FatalError on a server-initiated fatal event (do not retry).
//   - ErrPeerClosed on any other peer/transport disconnect (retry).
func (s *Session) Run(ctx context.Context) error {
	// Ping the server so idle tunnels survive proxies that drop quiet
	// connections (Cloudflare ~100s, nginx 60s) and a dead server is
	// noticed. Any WebSocket server answers pings, including ones that
	// never ping themselves.
	interval := s.opts.KeepaliveInterval
	if interval == 0 {
		interval = wstransport.DefaultKeepaliveInterval
	}
	if ka, ok := s.conn.Transport().(interface {
		Keepalive(context.Context, time.Duration, int)
	}); ok && interval > 0 {
		kctx, stopKeepalive := context.WithCancel(ctx)
		defer stopKeepalive()
		go ka.Keepalive(kctx, interval, wstransport.DefaultKeepaliveMisses)
	}
	for {
		env, err := s.conn.ReadEvent(ctx)
		if err != nil {
			// Caller cancellation wins, so RunWithRetry can distinguish
			// "user quit" from "peer disappeared".
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isExpectedCloseErr(err) {
				return ErrPeerClosed
			}
			return fmt.Errorf("client: read event: %w", err)
		}
		switch env.Event {
		case protocol.EventCreateProxy:
			var cp protocol.CreateProxy
			if err := protocol.DecodeAs(env, &cp); err != nil {
				s.opts.logf("client: bad createProxy payload: %v", err)
				continue
			}
			// Each public request gets its own goroutine; the proxy WS is
			// independent of the control WS and may outlive its createProxy
			// trigger when streaming a large response.
			go func(cp protocol.CreateProxy) {
				if err := s.handleProxy(ctx, cp); err != nil {
					s.opts.logf("client: proxy for request_id=%s: %v", cp.RequestID, err)
				}
			}(cp)
		case protocol.EventCreateTCPProxy:
			var ctp protocol.CreateTCPProxy
			if err := protocol.DecodeAs(env, &ctp); err != nil {
				s.opts.logf("client: bad createTcpProxy payload: %v", err)
				continue
			}
			go func(ctp protocol.CreateTCPProxy) {
				if err := s.handleTCPProxy(ctx, ctp); err != nil {
					s.opts.logf("client: tcp proxy for tcp_request_id=%s: %v", ctp.TCPRequestID, err)
				}
			}(ctp)
		case protocol.EventSetMaximumConnectionLength:
			var m protocol.SetMaximumConnectionLength
			_ = protocol.DecodeAs(env, &m)
			s.opts.logf("client: maximum connection length is %d minutes", m.Length)
		case protocol.EventCloseWithoutReconnect:
			var msg protocol.Message
			_ = protocol.DecodeAs(env, &msg)
			return &FatalError{Event: env.Event, Message: msg.Message}
		case protocol.EventError:
			var msg protocol.Message
			_ = protocol.DecodeAs(env, &msg)
			s.opts.logf("client: server error: %s", msg.Message)
		case protocol.EventInfo:
			var msg protocol.Message
			_ = protocol.DecodeAs(env, &msg)
			s.opts.logf("client: server info: %s", msg.Message)
		case protocol.EventWarning:
			var msg protocol.Message
			_ = protocol.DecodeAs(env, &msg)
			s.opts.logf("client: server warning: %s", msg.Message)
		default:
			s.opts.logf("client: ignoring unexpected event %q", env.Event)
		}
	}
}

// RetryOptions controls the reconnect behavior of RunWithRetry.
//
// MaxRetries is the number of additional connect attempts after a failure.
// 0 uses the package default (3). A negative value (RetryForever) retries
// without limit.
//
// Backoff is the delay before the first retry. 0 uses DefaultBackoff. When
// MaxBackoff is greater than Backoff, the delay doubles after each failed
// attempt up to MaxBackoff; otherwise it stays constant at Backoff.
//
// OnState, if non-nil, is told about every change in the tunnel's state, so
// a caller can print one line per change. When it is nil, RunWithRetry logs
// lost connections through Options.Logger instead.
type RetryOptions struct {
	MaxRetries int
	Backoff    time.Duration
	MaxBackoff time.Duration
	OnState    func(StateChange)
}

// Package-default reconnect tunables. Matches the PHP client's
// MAX_CONNECTION_RETRIES = 3 (docs/protocol.md §4.4).
const (
	DefaultMaxRetries = 3
	DefaultBackoff    = 10 * time.Second

	// RetryForever reconnects without a cap.
	RetryForever = -1

	// stableSession is how long a session has to stay up before a later
	// drop restarts the backoff from Backoff. A server that accepts and
	// then immediately drops the client keeps backing off instead of being
	// redialled at the shortest interval forever.
	stableSession = 30 * time.Second
)

// State is a tunnel lifecycle state reported through RetryOptions.OnState.
type State string

const (
	// StateConnected: the first successful connect.
	StateConnected State = "connected"
	// StateLost: an established session dropped, or a connect attempt failed.
	StateLost State = "lost"
	// StateReconnecting: waiting Delay before attempt number Attempt.
	StateReconnecting State = "reconnecting"
	// StateRestored: connected again after a loss.
	StateRestored State = "restored"
	// StateStopped: RunWithRetry is returning. Err is nil on a clean
	// shutdown (ctx cancelled).
	StateStopped State = "stopped"
)

// StateChange describes one tunnel state transition.
type StateChange struct {
	State   State
	Info    protocol.Authenticated // set for StateConnected and StateRestored
	Err     error                  // why: set for StateLost and StateStopped (nil on clean shutdown)
	Delay   time.Duration          // set for StateReconnecting
	Attempt int                    // set for StateReconnecting
}

// RunWithRetry orchestrates the full client lifecycle with reconnects.
// onConnected, if non-nil, fires after every successful authenticate so
// the CLI can print the public URL on each (re)connect.
//
// After the first successful connect, an HTTP tunnel asks for the same
// subdomain again on every reconnect and presents the previous session's
// client_id, so the server can hand the name back even while it still holds
// it for the dead session. A subdomainTaken refusal on a reconnect is
// retried rather than fatal: a server without that takeover drops the stale
// session after its keepalive misses, and the name frees up.
//
// The loop terminates with:
//   - ctx.Err() if the caller cancels.
//   - *FatalError if the server sent a do-not-retry event
//     (authenticationFailed, subdomainTaken on the first connect,
//     closeWithoutReconnect).
//   - the last transient error wrapped with a "gave up after N retries"
//     prefix if MaxRetries is exhausted.
func RunWithRetry(ctx context.Context, opts Options, retry RetryOptions, onConnected func(protocol.Authenticated)) (err error) {
	if retry.MaxRetries == 0 {
		retry.MaxRetries = DefaultMaxRetries
	}
	if retry.Backoff == 0 {
		retry.Backoff = DefaultBackoff
	}
	report := func(c StateChange) {
		if retry.OnState != nil {
			retry.OnState(c)
		}
	}
	defer func() {
		stopErr := err
		if ctx.Err() != nil && errors.Is(err, ctx.Err()) {
			stopErr = nil
		}
		report(StateChange{State: StateStopped, Err: stopErr})
	}()

	attempt := 0
	delay := retry.Backoff
	connectedBefore := false
	var lastErr error

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		sess, err := Connect(ctx, opts)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var fatal *FatalError
			if errors.As(err, &fatal) && !(connectedBefore && fatal.Event == protocol.EventSubdomainTaken) {
				return err
			}
			lastErr = err
		} else {
			info := sess.Info()
			if connectedBefore {
				report(StateChange{State: StateRestored, Info: info})
			} else {
				report(StateChange{State: StateConnected, Info: info})
			}
			connectedBefore = true
			attempt = 0
			if opts.TunnelType != protocol.TunnelTCP && info.Subdomain != "" {
				opts.Subdomain = info.Subdomain
				opts.PreviousClientID = info.ClientID
			}
			if onConnected != nil {
				onConnected(info)
			}
			started := time.Now()
			runErr := sess.Run(ctx)
			_ = sess.Close()

			if ctx.Err() != nil {
				return ctx.Err()
			}
			var fatal *FatalError
			if errors.As(runErr, &fatal) {
				return runErr
			}
			if runErr == nil {
				// Defensive: a future refactor of Run that returns nil for
				// a non-cancellation reason should still trigger a retry.
				runErr = ErrPeerClosed
			}
			lastErr = runErr
			if time.Since(started) >= stableSession {
				delay = retry.Backoff
			}
		}

		attempt++
		if retry.MaxRetries > 0 && attempt > retry.MaxRetries {
			return fmt.Errorf("client: gave up after %d retries: %w", retry.MaxRetries, lastErr)
		}
		if retry.OnState != nil {
			report(StateChange{State: StateLost, Err: lastErr})
			report(StateChange{State: StateReconnecting, Delay: delay, Attempt: attempt})
		} else if retry.MaxRetries > 0 {
			opts.logf("client: connection lost (%v); retrying in %s (attempt %d/%d)",
				lastErr, delay, attempt, retry.MaxRetries)
		} else {
			opts.logf("client: connection lost (%v); retrying in %s (attempt %d)",
				lastErr, delay, attempt)
		}
		if err := waitBackoff(ctx, delay); err != nil {
			return err
		}
		if retry.MaxBackoff > retry.Backoff {
			delay *= 2
			if delay > retry.MaxBackoff {
				delay = retry.MaxBackoff
			}
		}
	}
}

func waitBackoff(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// buildControlURL constructs the dial URL: ws[s]://host[:port]/expose/control?authToken=...&version=...
func buildControlURL(serverURL, authToken, version string) (string, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", fmt.Errorf("client: parse server URL: %w", err)
	}
	switch u.Scheme {
	case "ws", "wss":
		// fine
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "":
		// Treat bare "host:port" as ws.
		u, err = url.Parse("ws://" + serverURL)
		if err != nil {
			return "", fmt.Errorf("client: parse server URL: %w", err)
		}
	default:
		return "", fmt.Errorf("client: unsupported scheme %q", u.Scheme)
	}
	u.Path = "/expose/control"
	q := u.Query()
	q.Set("authToken", authToken)
	if version != "" {
		q.Set("version", version)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func isExpectedCloseErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		switch ce.Code {
		case websocket.StatusNormalClosure, websocket.StatusGoingAway, websocket.StatusNoStatusRcvd:
			return true
		}
	}
	return false
}

// ViteRewrite is a concurrency-safe live from→to body replacement. The Vite
// manager sets it when a dev-server tunnel is up and clears it when the dev
// server stops; the proxy reads it per request, so the main tunnel never has
// to reconnect to start or stop rewriting Vite URLs.
type ViteRewrite struct {
	mu       sync.RWMutex
	from, to string
}

// NewViteRewrite returns an empty (inactive) ViteRewrite.
func NewViteRewrite() *ViteRewrite { return &ViteRewrite{} }

// Set activates the replacement.
func (v *ViteRewrite) Set(from, to string) {
	v.mu.Lock()
	v.from, v.to = from, to
	v.mu.Unlock()
}

// Clear deactivates the replacement.
func (v *ViteRewrite) Clear() { v.Set("", "") }

// Get returns the current from,to (both empty when inactive).
func (v *ViteRewrite) Get() (string, string) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.from, v.to
}
