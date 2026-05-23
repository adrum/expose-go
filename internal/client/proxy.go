package client

import (
	"context"
	"fmt"
	"net"
	"net/http"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/wstransport"
)

// handleProxy opens a fresh proxy WS, registers it against the given
// request_id, dials the local upstream over TCP, and runs a bidirectional
// byte pipe between the proxy WS frames and the upstream connection.
//
// Treating the upstream as a raw TCP socket — rather than using
// http.Client.Do — is what makes WebSocket upgrades work transparently:
// the upstream's 101 Switching Protocols response and the subsequent
// WebSocket frames are just bytes on the same socket, and the proxy WS
// carries them like any other payload (docs/protocol.md §8).
func (s *Session) handleProxy(ctx context.Context, cp protocol.CreateProxy) error {
	transport, _, err := wstransport.Dial(ctx, s.ctrlURL, http.Header{"X-Expose-Control": []string{"enabled"}})
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	proxy := protocol.NewConn(transport)
	defer proxy.Close()

	if err := proxy.SendEvent(ctx, protocol.EventRegisterProxy, protocol.RegisterProxy{
		RequestID: cp.RequestID,
		ClientID:  cp.ClientID,
	}); err != nil {
		return fmt.Errorf("send registerProxy: %w", err)
	}
	proxy.BindRequest(cp.RequestID)

	// Dial the upstream over plain TCP. If this fails the public caller
	// gets a synthetic 502 — the PHP reference silently swallows upstream
	// errors (docs/protocol.md §12 item 6); we deliberately diverge so
	// the caller does not hang.
	dialer := net.Dialer{}
	upstream, err := dialer.DialContext(ctx, "tcp", s.opts.Upstream)
	if err != nil {
		return s.writeErrorResponse(ctx, proxy, http.StatusBadGateway, "expose: dial upstream: "+err.Error())
	}
	defer upstream.Close()

	// Bidirectional pipe. Either direction's exit (peer close, write
	// failure, ctx cancel) signals the other to tear down via the deferred
	// Close calls above.
	errs := make(chan error, 2)

	// proxy → upstream: write each binary frame to the upstream socket.
	// The first frame is the wire-form HTTP request headers; subsequent
	// frames are body bytes and, post-upgrade, WS frames.
	go func() {
		for {
			kind, data, err := proxy.ReadFrame(ctx)
			if err != nil {
				errs <- err
				return
			}
			if kind != protocol.FrameBinary {
				continue
			}
			if _, err := upstream.Write(data); err != nil {
				errs <- err
				return
			}
		}
	}()

	// upstream → proxy: forward raw bytes (response headers, body, and
	// post-101 WS frames) as binary proxy frames.
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := upstream.Read(buf)
			if n > 0 {
				frame := make([]byte, n)
				copy(frame, buf[:n])
				if werr := proxy.SendBinary(ctx, frame); werr != nil {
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

	<-errs
	return nil
}

// writeErrorResponse synthesizes a minimal HTTP/1.1 response and ships it
// over the proxy WS. Used when the upstream cannot be dialed at all.
func (s *Session) writeErrorResponse(ctx context.Context, proxy *protocol.Conn, status int, body string) error {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Error"
	}
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, statusText, len(body), body,
	)
	if err := proxy.SendBinary(ctx, []byte(resp)); err != nil {
		return fmt.Errorf("send error response: %w", err)
	}
	return nil
}
