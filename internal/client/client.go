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

	// Upstream is the local host:port to forward requests to, e.g. 127.0.0.1:3000.
	// Required for HTTP tunnels.
	Upstream string

	// Subdomain optionally requests a specific subdomain.
	Subdomain string

	// ServerHost optionally requests a custom server_host (Pro whitelabel).
	ServerHost string

	// Logger receives diagnostic messages. nil disables logging.
	Logger *log.Logger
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

	if err := conn.SendEvent(ctx, protocol.EventAuthenticate, protocol.AuthenticateHTTP{
		Type:       protocol.TunnelHTTP,
		Host:       opts.Upstream,
		Subdomain:  opts.Subdomain,
		ServerHost: opts.ServerHost,
	}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("client: send authenticate: %w", err)
	}

	env, err := conn.ReadEvent(ctx)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("client: read authenticate reply: %w", err)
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

// Run handles steady-state events on the control connection until ctx is
// done, the server closes the connection, or a fatal event arrives.
func (s *Session) Run(ctx context.Context) error {
	for {
		env, err := s.conn.ReadEvent(ctx)
		if err != nil {
			if isExpectedCloseErr(err) {
				return nil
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
