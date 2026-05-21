// Package server implements the expose-server tunnel surface.
//
// At this stage only the control-channel route (GET /expose/control with the
// X-Expose-Control: enabled header) is wired up, and only the
// authenticate → authenticated handshake is implemented. The proxy WS
// handshake, public-traffic data path, and TCP port sharing are tracked in
// docs/protocol.md but not yet built.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/wstransport"
)

// ControlOptions configures the control endpoint.
type ControlOptions struct {
	// Hostname is the public hostname clients land on. It is sent back to
	// clients as server_host when they do not request a custom domain.
	Hostname string

	// WelcomeMessage is sent in the authenticated event's message field.
	// Empty string is allowed.
	WelcomeMessage string

	// AllowedOrigins is passed through to coder/websocket's AcceptOptions.
	// nil/empty means same-origin only.
	AllowedOrigins []string

	// Logger receives diagnostic messages. nil disables logging.
	Logger *log.Logger
}

func (o *ControlOptions) logf(format string, args ...any) {
	if o.Logger == nil {
		return
	}
	o.Logger.Printf(format, args...)
}

// ControlHandler returns an http.Handler that serves GET /expose/control.
// It rejects requests missing the X-Expose-Control: enabled header with a
// 404 so the route can coexist with the public-traffic catch-all (see
// docs/protocol.md §2).
func ControlHandler(opts ControlOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Expose-Control") != "enabled" {
			http.NotFound(w, r)
			return
		}
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			OriginPatterns: opts.AllowedOrigins,
		})
		if err != nil {
			opts.logf("control: websocket accept: %v", err)
			return
		}
		// coder/websocket's Conn.Close is idempotent; we always close at the end.
		defer ws.Close(websocket.StatusInternalError, "handler exiting")

		conn := protocol.NewConn(wstransport.Wrap(ws))
		ctx := r.Context()
		if err := HandleControl(ctx, conn, opts); err != nil {
			opts.logf("control: %v", err)
		}
	})
}

// HandleControl runs the server side of the control-channel state machine on
// an established protocol.Conn. It is exported separately from the HTTP
// handler so tests can drive it with an in-memory transport.
//
// Current scope: read the initial authenticate event and reply with
// authenticated (or authenticationFailed for unsupported tunnel types).
// Subsequent steady-state behavior (createProxy, etc.) is not yet implemented.
func HandleControl(ctx context.Context, conn *protocol.Conn, opts ControlOptions) error {
	env, err := conn.ReadEvent(ctx)
	if err != nil {
		return fmt.Errorf("read first event: %w", err)
	}
	if env.Event != protocol.EventAuthenticate {
		// Mirror the PHP server's behavior: anything other than authenticate
		// first gets a fatal authenticationFailed and the connection closes.
		_ = conn.SendEvent(ctx, protocol.EventAuthenticationFailed, protocol.Message{
			Message: fmt.Sprintf("expected first event %q, got %q", protocol.EventAuthenticate, env.Event),
		})
		return fmt.Errorf("unexpected first event %q", env.Event)
	}

	// authenticate dispatches by type. Peek at type first.
	var probe struct {
		Type string `json:"type"`
	}
	if err := protocol.DecodeAs(env, &probe); err != nil {
		return fmt.Errorf("decode authenticate.type: %w", err)
	}

	clientID, err := newClientID()
	if err != nil {
		return fmt.Errorf("generate client id: %w", err)
	}
	conn.SetClientID(clientID)

	switch probe.Type {
	case protocol.TunnelHTTP:
		return handleHTTPAuthenticate(ctx, conn, env, opts, clientID)
	case protocol.TunnelTCP:
		// TCP port sharing is not yet implemented; refuse cleanly.
		return fail(ctx, conn, "TCP port sharing is not yet implemented by this server")
	default:
		return fail(ctx, conn, fmt.Sprintf("unsupported tunnel type %q", probe.Type))
	}
}

func handleHTTPAuthenticate(ctx context.Context, conn *protocol.Conn, env protocol.Envelope, opts ControlOptions, clientID string) error {
	var req protocol.AuthenticateHTTP
	if err := protocol.DecodeAs(env, &req); err != nil {
		return fmt.Errorf("decode authenticate(http): %w", err)
	}

	serverHost := req.ServerHost
	if serverHost == "" {
		serverHost = opts.Hostname
	}
	subdomain := req.Subdomain
	if subdomain == "" {
		s, err := randomSubdomain()
		if err != nil {
			return fmt.Errorf("generate subdomain: %w", err)
		}
		subdomain = s
	}

	reply := protocol.Authenticated{
		Message:    opts.WelcomeMessage,
		Subdomain:  subdomain,
		ServerHost: serverHost,
		User:       protocol.AuthenticatedUser{ID: 0},
		ClientID:   clientID,
	}
	if err := conn.SendEvent(ctx, protocol.EventAuthenticated, reply); err != nil {
		return fmt.Errorf("send authenticated: %w", err)
	}
	return nil
}

// fail sends authenticationFailed with the given message and returns a
// matching error for the caller to log.
func fail(ctx context.Context, conn *protocol.Conn, msg string) error {
	if err := conn.SendEvent(ctx, protocol.EventAuthenticationFailed, protocol.Message{Message: msg}); err != nil {
		return fmt.Errorf("send authenticationFailed (%s): %w", msg, err)
	}
	return errors.New(msg)
}

func newClientID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func randomSubdomain() (string, error) {
	// Six bytes → 12 hex chars; collision risk is acceptable while there is
	// no registry to dedupe against.
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
