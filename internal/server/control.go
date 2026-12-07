// Package server implements the expose-server tunnel surface.
//
// At this stage the control-channel handshake (authenticate +
// registerProxy), the in-memory registry, and the public-traffic catch-all
// are implemented. TCP port sharing, custom-domain ownership checks, and
// auth-token validation are still TODO; see docs/protocol.md for the full
// surface.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/ratelimit"
	"github.com/adrum/expose-go/internal/wstransport"
)

// ControlOptions configures the control endpoint.
type ControlOptions struct {
	// Hostname is the public hostname clients land on. Used as the
	// server_host field in the authenticated reply when the client does not
	// request a custom domain.
	Hostname string

	// WelcomeMessage is sent in the authenticated event's message field.
	WelcomeMessage string

	// AllowedOrigins is passed through to coder/websocket's AcceptOptions.
	// nil/empty means same-origin only.
	AllowedOrigins []string

	// Registry is the shared in-memory registry. Required.
	Registry *Registry

	// ValidateAuthTokens enforces the docs/protocol.md §4.2 token check: the
	// dial-time ?authToken= value is looked up in Users; missing or unknown
	// tokens fatal out with authenticationFailed. When false, every
	// connection is bound to the AnonymousUser regardless of token value.
	ValidateAuthTokens bool

	// Users is consulted when ValidateAuthTokens is true. Required in that
	// mode; ignored otherwise.
	Users UserStore

	// ReservedSubdomains are blocked from being claimed. A client requesting
	// a reserved subdomain receives subdomainTaken and the connection closes.
	// Comparison is case-insensitive.
	ReservedSubdomains []string

	// MaximumConnectionLength caps an authenticated tunnel's lifetime.
	// Zero means unlimited (the default). After authenticated, the server
	// sends setMaximumConnectionLength with the value in minutes
	// (rounded up to the nearest whole minute) and, when the timer fires,
	// emits closeWithoutReconnect and closes the connection
	// (docs/protocol.md §6.4 / §4.4).
	MaximumConnectionLength time.Duration

	// AllowTCPPortSharing enables the type=tcp authenticate path. When
	// false, TCP clients receive authenticationFailed: tcp_port_sharing_disabled.
	AllowTCPPortSharing bool

	// TCPPortRange is the inclusive [min, max] from which TCP shared ports
	// are allocated. When the range is zero, [50000, 60000] is used.
	TCPPortRange [2]int

	// AuthFailureLimiter, when non-nil, blocks the upgrade for source
	// IPs that have exhausted their failed-auth budget within the
	// limiter's sliding window. A FailureLimiter at the package zero
	// value means "no rate limiting" — i.e. the field can be left nil
	// to disable the check entirely.
	AuthFailureLimiter *ratelimit.FailureLimiter

	// TrustForwardedFor honors the X-Forwarded-For header when computing
	// the source IP for AuthFailureLimiter. Set to true only when the
	// server sits behind a trusted reverse proxy that controls the header;
	// otherwise it lets a client spoof its IP.
	TrustForwardedFor bool

	// KeepaliveInterval, when positive, makes the server ping authenticated
	// control connections at this interval and drop them after
	// wstransport.DefaultKeepaliveMisses unanswered pings. Zero disables it.
	// Proxy connections are short-lived and are never pinged.
	KeepaliveInterval time.Duration

	// Logger receives structured diagnostic messages. nil disables logging.
	Logger *slog.Logger
}

// lastSharedRecorder is implemented by user stores that track when a user
// last shared (sqlstore.Store, matching the PHP server's last_shared_at).
type lastSharedRecorder interface {
	UpdateLastSharedAt(id int) error
}

// keepaliver is implemented by transports that support WebSocket keepalive
// (wstransport.CoderConn). In-memory test transports don't.
type keepaliver interface {
	Keepalive(ctx context.Context, interval time.Duration, misses int)
}

// AuthRequest carries per-connection information from the HTTP upgrade that
// the control handshake needs — currently the auth token from ?authToken=
// and the client version from ?version=.
type AuthRequest struct {
	AuthToken     string
	ClientVersion string
}

// log returns o.Logger or a discard logger so call sites never need a
// nil check. The discard logger is preallocated so the hot path does
// not construct a fresh handler per call.
func (o *ControlOptions) log() *slog.Logger {
	if o.Logger == nil {
		return discardLogger
	}
	return o.Logger
}

var discardLogger = slog.New(slog.DiscardHandler)

// ControlHandler returns an http.Handler that serves GET /expose/control.
// Requests without the X-Expose-Control: enabled header return 404 so the
// route can coexist with the public-traffic catch-all (see
// docs/protocol.md §2).
func ControlHandler(opts ControlOptions) http.Handler {
	if opts.Registry == nil {
		panic("server: ControlHandler requires a non-nil Registry")
	}
	if opts.ValidateAuthTokens && opts.Users == nil {
		panic("server: ControlHandler with ValidateAuthTokens requires a non-nil Users store")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Expose-Control") != "enabled" {
			http.NotFound(w, r)
			return
		}
		// Reject upgrades from IPs that have burned their failed-auth budget.
		ip := clientIP(r, opts.TrustForwardedFor)
		if opts.AuthFailureLimiter != nil && !opts.AuthFailureLimiter.Allowed(ip) {
			opts.log().Warn("control: blocked auth attempt from throttled ip", "ip", ip)
			http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
			return
		}

		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			OriginPatterns: opts.AllowedOrigins,
		})
		if err != nil {
			opts.log().Error("control: websocket accept failed", "err", err)
			return
		}
		defer ws.Close(websocket.StatusInternalError, "handler exiting")

		auth := AuthRequest{
			AuthToken:     r.URL.Query().Get("authToken"),
			ClientVersion: r.URL.Query().Get("version"),
		}
		conn := protocol.NewConn(wstransport.Wrap(ws))
		err = HandleControl(r.Context(), conn, auth, opts)
		if err == nil {
			return
		}
		// Auth failures count against the per-IP budget; transport
		// errors (network blips, peer close) do not.
		var authErr *AuthError
		if errors.As(err, &authErr) {
			opts.log().Warn("control: auth failed", "ip", ip, "reason", authErr.Reason)
			if opts.AuthFailureLimiter != nil {
				opts.AuthFailureLimiter.RecordFailure(ip)
			}
			return
		}
		opts.log().Warn("control: session ended", "err", err)
	})
}

// clientIP returns the source IP for r. When trustForwardedFor is set,
// the first entry of X-Forwarded-For wins so deployments behind a
// trusted reverse proxy see real client IPs. Otherwise the IP comes from
// r.RemoteAddr.
func clientIP(r *http.Request, trustForwardedFor bool) string {
	if trustForwardedFor {
		if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
			if i := strings.IndexByte(fwd, ','); i > 0 {
				return strings.TrimSpace(fwd[:i])
			}
			return strings.TrimSpace(fwd)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// HandleControl runs the server side of the control-channel state machine
// on an established protocol.Conn. Exposed for tests that drive it with an
// in-memory transport.
func HandleControl(ctx context.Context, conn *protocol.Conn, auth AuthRequest, opts ControlOptions) error {
	env, err := conn.ReadEvent(ctx)
	if err != nil {
		return fmt.Errorf("read first event: %w", err)
	}
	switch env.Event {
	case protocol.EventAuthenticate:
		return runAuthenticatedSession(ctx, conn, env, auth, opts)
	case protocol.EventRegisterProxy, protocol.EventRegisterTCPProxy:
		return runProxyConnection(ctx, conn, env, opts)
	default:
		return fail(ctx, conn, fmt.Sprintf("unexpected first event %q", env.Event))
	}
}

// runAuthenticatedSession handles a control connection from the moment the
// client sends authenticate until it disconnects. After replying with
// authenticated it registers the site and blocks reading events; the
// connection lives for the duration of the tunnel.
func runAuthenticatedSession(ctx context.Context, conn *protocol.Conn, env protocol.Envelope, auth AuthRequest, opts ControlOptions) error {
	var probe struct {
		Type string `json:"type"`
	}
	if err := protocol.DecodeAs(env, &probe); err != nil {
		return fmt.Errorf("decode authenticate.type: %w", err)
	}

	user, err := resolveUser(auth, opts)
	if err != nil {
		return fail(ctx, conn, err.Error())
	}
	if !user.CooldownEndsAt.IsZero() && time.Now().Before(user.CooldownEndsAt) {
		return fail(ctx, conn, "connection_cooldown_active")
	}
	// Like the PHP server, record that a token-authenticated user is
	// sharing once the token and cooldown checks pass.
	if t, ok := opts.Users.(lastSharedRecorder); ok && opts.ValidateAuthTokens {
		if err := t.UpdateLastSharedAt(user.ID); err != nil {
			opts.log().Warn("control: update last_shared_at failed", "user_id", user.ID, "err", err)
		}
	}
	if user.MaxConnections > 0 {
		if opts.Registry.CountForUser(user.ID) >= user.MaxConnections {
			return fail(ctx, conn, "maximum_connection_count")
		}
	}

	clientID, err := newClientID()
	if err != nil {
		return fmt.Errorf("generate client id: %w", err)
	}
	conn.SetClientID(clientID)

	switch probe.Type {
	case protocol.TunnelHTTP:
		return runHTTPSession(ctx, conn, env, opts, user, clientID)
	case protocol.TunnelTCP:
		if !opts.AllowTCPPortSharing {
			return fail(ctx, conn, "tcp_port_sharing_disabled")
		}
		if !user.CanShareTCPPorts {
			return fail(ctx, conn, "tcp_port_sharing_unauthorized")
		}
		return runTCPSession(ctx, conn, env, opts, user, clientID)
	default:
		return fail(ctx, conn, fmt.Sprintf("unsupported tunnel type %q", probe.Type))
	}
}

// resolveUser looks up the dial-time auth token according to ValidateAuthTokens.
func resolveUser(auth AuthRequest, opts ControlOptions) (*User, error) {
	if !opts.ValidateAuthTokens {
		return AnonymousUser, nil
	}
	if opts.Users == nil {
		return nil, errors.New("server_misconfigured")
	}
	u, err := opts.Users.FindByToken(auth.AuthToken)
	if err != nil {
		return nil, errors.New("invalid_auth_token")
	}
	return u, nil
}

func runHTTPSession(ctx context.Context, conn *protocol.Conn, env protocol.Envelope, opts ControlOptions, user *User, clientID string) error {
	var req protocol.AuthenticateHTTP
	if err := protocol.DecodeAs(env, &req); err != nil {
		return fmt.Errorf("decode authenticate(http): %w", err)
	}

	// Custom-domain ownership (docs/protocol.md §5.1.1). The domains table
	// is not yet modelled; CanSpecifyDomains is the coarse gate for now.
	serverHost := req.ServerHost
	switch {
	case serverHost == "":
		serverHost = opts.Hostname
	case serverHost != opts.Hostname && !user.CanSpecifyDomains:
		return fail(ctx, conn, "custom_domain_unauthorized")
	}

	// Custom-subdomain authorization (§5.1.2). The PHP server emits a
	// non-fatal `error` event then proceeds with a random subdomain. A name in
	// the server's own random format is allowed without the permission: it is
	// what a reconnecting client asks for to keep the URL it was given, and
	// such a name carries no more value than any other random one.
	subdomain := req.Subdomain
	if subdomain != "" && !user.CanSpecifySubdomains && !isGeneratedSubdomain(subdomain) {
		_ = conn.SendEvent(ctx, protocol.EventError, protocol.Message{Message: "custom_subdomain_unauthorized"})
		subdomain = ""
	}
	if subdomain != "" && isReserved(subdomain, opts.ReservedSubdomains) {
		_ = conn.SendEvent(ctx, protocol.EventSubdomainTaken, protocol.Message{
			Message: fmt.Sprintf("subdomain %q is reserved", subdomain),
		})
		return fmt.Errorf("subdomain reserved: %q", subdomain)
	}
	if subdomain == "" {
		s, err := randomSubdomain()
		if err != nil {
			return fmt.Errorf("generate subdomain: %w", err)
		}
		subdomain = s
	}

	site := &Site{
		Subdomain:   subdomain,
		Host:        req.Host,
		ServerHost:  serverHost,
		ClientID:    clientID,
		UserID:      user.ID,
		ConnectedAt: time.Now(),
		Control:     conn,
	}
	if err := opts.Registry.AddSite(site); err != nil {
		if !errors.Is(err, ErrSubdomainTaken) {
			return err
		}
		// A client reconnecting after a network change finds its own old
		// session still registered: the server only drops it after three
		// unanswered keepalive pings, minutes later. When the subdomain's
		// holder is the same signed-in user and no longer answers a ping,
		// this connection takes over. A holder that answers keeps it, so two
		// live clients asking for one subdomain never trade it back and forth.
		//
		// A client that presents the client_id of the session holding the
		// subdomain is reconnecting from it, so that session is dead from
		// the client's side: take over at once, without waiting on a ping.
		// The client_id is random and only ever sent to its own client.
		old := opts.Registry.LookupSite(subdomain)
		if old == nil || !(ownSessionOf(old, user, req.PreviousClientID) || staleSessionOf(ctx, old, user)) || !opts.Registry.ReplaceSite(old, site) {
			_ = conn.SendEvent(ctx, protocol.EventSubdomainTaken, protocol.Message{
				Message: fmt.Sprintf("subdomain %q is already in use", subdomain),
			})
			return err
		}
		_ = old.Control.Close()
	}
	defer opts.Registry.RemoveSite(subdomain, clientID)

	reply := protocol.Authenticated{
		Message:    opts.WelcomeMessage,
		Subdomain:  subdomain,
		ServerHost: serverHost,
		User: protocol.AuthenticatedUser{
			ID:                   user.ID,
			CanSpecifySubdomains: boolToInt(user.CanSpecifySubdomains),
			CanSpecifyDomains:    boolToInt(user.CanSpecifyDomains),
			CanShareTCPPorts:     boolToInt(user.CanShareTCPPorts),
		},
		ClientID: clientID,
	}
	if err := conn.SendEvent(ctx, protocol.EventAuthenticated, reply); err != nil {
		return fmt.Errorf("send authenticated: %w", err)
	}
	opts.log().Info("control: session up",
		"subdomain", subdomain,
		"user_id", user.ID,
		"client_id", clientID)

	// Maximum connection length (docs/protocol.md §6.4): announce the
	// limit and arm a timer that emits closeWithoutReconnect then cancels
	// the steady-state context so the read loop exits.
	loopCtx := ctx
	if opts.MaximumConnectionLength > 0 {
		minutes := int((opts.MaximumConnectionLength + time.Minute - 1) / time.Minute)
		if minutes < 1 {
			minutes = 1
		}
		if err := conn.SendEvent(ctx, protocol.EventSetMaximumConnectionLength, protocol.SetMaximumConnectionLength{
			Length: minutes,
		}); err != nil {
			return fmt.Errorf("send setMaximumConnectionLength: %w", err)
		}
		var cancelLoop context.CancelFunc
		loopCtx, cancelLoop = context.WithCancel(ctx)
		defer cancelLoop()
		timer := time.AfterFunc(opts.MaximumConnectionLength, func() {
			// context.Background here so the cancel below does not race
			// the send-then-cancel ordering. We deliberately ignore the
			// send error: if the write fails the conn is already gone.
			_ = conn.SendEvent(context.Background(), protocol.EventCloseWithoutReconnect, protocol.Message{
				Message: "maximum connection length reached",
			})
			cancelLoop()
		})
		defer timer.Stop()
	}

	// Ping the client so idle tunnels survive proxies that drop quiet
	// connections and a vanished client is noticed (its read then fails).
	if ka, ok := conn.Transport().(keepaliver); ok && opts.KeepaliveInterval > 0 {
		kctx, stopKeepalive := context.WithCancel(loopCtx)
		defer stopKeepalive()
		go ka.Keepalive(kctx, opts.KeepaliveInterval, wstransport.DefaultKeepaliveMisses)
	}

	// Steady state: there are currently no client→server steady-state events
	// (pong is vestigial; see protocol.md §12). Block reading until the
	// client disconnects, the max-length timer fires, or ctx is cancelled.
	for {
		evt, err := conn.ReadEvent(loopCtx)
		if err != nil {
			if isExpectedCloseErr(err) {
				return nil
			}
			return fmt.Errorf("steady-state read: %w", err)
		}
		opts.log().Debug("control: ignoring unexpected steady-state event", "event", evt.Event)
	}
}

// runProxyConnection handles a control connection whose first event is
// registerProxy. It binds the connection to raw mode, sends the request
// headers frame to the client, signals the tunnel handler that the pipe is
// live, and runs a bidirectional byte pipe between the public connection
// (via Pending.PublicReader / PublicWriter) and the proxy WS frames.
//
// The pipe is opaque — no further HTTP parsing happens on the server side
// — so a 101 Switching Protocols response followed by WebSocket frames
// flows through identically to a vanilla GET (docs/protocol.md §8).
func runProxyConnection(ctx context.Context, conn *protocol.Conn, env protocol.Envelope, opts ControlOptions) error {
	var requestID string
	switch env.Event {
	case protocol.EventRegisterProxy:
		var req protocol.RegisterProxy
		if err := protocol.DecodeAs(env, &req); err != nil {
			return fmt.Errorf("decode registerProxy: %w", err)
		}
		requestID = req.RequestID
		if requestID == "" {
			return fail(ctx, conn, "registerProxy missing request_id")
		}
		conn.BindRequest(requestID)
	case protocol.EventRegisterTCPProxy:
		var req protocol.RegisterTCPProxy
		if err := protocol.DecodeAs(env, &req); err != nil {
			return fmt.Errorf("decode registerTcpProxy: %w", err)
		}
		requestID = req.TCPRequestID
		if requestID == "" {
			return fail(ctx, conn, "registerTcpProxy missing tcp_request_id")
		}
		conn.BindTCPRequest(requestID)
	default:
		return fmt.Errorf("runProxyConnection called for unexpected event %q", env.Event)
	}

	pending := opts.Registry.TakePending(requestID)
	if pending == nil {
		return fmt.Errorf("registerProxy: no pending request %q", requestID)
	}
	// Whatever happens from here, free the tunnel handler and close the
	// hijacked conn so it does not leak.
	defer pending.MarkDone()

	// HTTP tunnels send a request-headers frame first; TCP tunnels skip
	// straight to the byte pipe since there are no headers to forward.
	if len(pending.HeaderBytes) > 0 {
		if err := conn.SendBinary(ctx, pending.HeaderBytes); err != nil {
			return fmt.Errorf("send request headers: %w", err)
		}
	}
	pending.MarkReady()

	// Bidirectional pipe. Two goroutines, each exiting on its own error
	// (peer close, write failure, ctx cancel). The first to exit wins and
	// the defer above tears down the other side via MarkDone → closes the
	// hijacked conn → the still-running goroutine errors out and exits.
	errs := make(chan error, 2)

	// public → proxy: forward raw bytes from the hijacked conn as binary
	// frames. This carries the request body and, post-upgrade, WS frames.
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := pending.PublicReader.Read(buf)
			if n > 0 {
				frame := make([]byte, n)
				copy(frame, buf[:n])
				if werr := conn.SendBinary(ctx, frame); werr != nil {
					errs <- werr
					return
				}
			}
			if err != nil {
				errs <- err
				return
			}
		}
	}()

	// proxy → public: write each binary frame straight to the hijacked
	// conn. The bytes are wire-form HTTP responses initially and, after
	// the upstream's 101, raw WS frames.
	go func() {
		for {
			kind, data, err := conn.ReadFrame(ctx)
			if err != nil {
				errs <- err
				return
			}
			if kind != protocol.FrameBinary {
				opts.log().Debug("proxy: ignoring text frame on bound conn", "request_id", requestID)
				continue
			}
			if _, err := pending.PublicWriter.Write(data); err != nil {
				errs <- err
				return
			}
		}
	}()

	// Wait for the first side to finish. The defer (MarkDone) then closes
	// the public conn, which unblocks the surviving goroutine; returning
	// closes the proxy WS via ControlHandler's defer, which would also
	// unblock it. Either tear-down path lands us in the same final state.
	<-errs
	return nil
}

// AuthError is returned by HandleControl when the server emitted an
// authenticationFailed event. Distinct from transport errors so the HTTP
// wrapper can increment per-IP failure counters without spuriously
// counting network blips.
type AuthError struct{ Reason string }

func (e *AuthError) Error() string { return "auth failed: " + e.Reason }

// fail sends authenticationFailed with the given message and returns an
// *AuthError to the caller.
func fail(ctx context.Context, conn *protocol.Conn, msg string) error {
	if err := conn.SendEvent(ctx, protocol.EventAuthenticationFailed, protocol.Message{Message: msg}); err != nil {
		return fmt.Errorf("send authenticationFailed (%s): %w", msg, err)
	}
	return &AuthError{Reason: msg}
}

// isExpectedCloseErr reports whether err represents a clean transport shutdown
// (peer close, EOF) that should not be logged as an error.
func isExpectedCloseErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, context.Canceled) {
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

func newClientID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// generatedSubdomainLen is the length of a randomSubdomain name: 6 random
// bytes, hex-encoded.
const generatedSubdomainLen = 12

// isGeneratedSubdomain reports whether s has the shape randomSubdomain
// produces (12 lowercase hex characters).
func isGeneratedSubdomain(s string) bool {
	if len(s) != generatedSubdomainLen {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ownSessionOf reports whether site is the previous session of a client
// reconnecting as user with previousClientID.
func ownSessionOf(site *Site, user *User, previousClientID string) bool {
	return previousClientID != "" && user != nil &&
		site.ClientID == previousClientID && site.UserID == user.ID
}

func randomSubdomain() (string, error) {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isReserved(subdomain string, reserved []string) bool {
	s := strings.ToLower(subdomain)
	return slices.ContainsFunc(reserved, func(r string) bool { return strings.EqualFold(r, s) })
}

func newRequestID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// staleTakeoverPing is how long a subdomain's current holder has to answer a
// ping before a reconnecting session of the same user replaces it.
const staleTakeoverPing = 3 * time.Second

// staleSessionOf reports whether site belongs to user (a signed-in one, never
// the shared AnonymousUser) and its control connection has stopped answering.
func staleSessionOf(ctx context.Context, site *Site, user *User) bool {
	if user == nil || user.ID == 0 || site.UserID != user.ID || site.Control == nil {
		return false
	}
	pinger, ok := site.Control.Transport().(interface{ Ping(context.Context) error })
	if !ok {
		return false // can't tell, so treat it as alive
	}
	pctx, cancel := context.WithTimeout(ctx, staleTakeoverPing)
	defer cancel()
	return pinger.Ping(pctx) != nil
}
