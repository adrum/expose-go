// Package wstransport adapts a WebSocket library to the
// protocol.FrameTransport interface. The protocol package is library-agnostic
// so the WS dependency lives here, isolated from the rest of the codebase.
package wstransport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
)

// DefaultReadLimit raises coder/websocket's per-message read limit to 16 MiB.
// The library's stock 32 KiB default cuts off serialized HTTP requests for
// even modest uploads and headers, so we lift it everywhere we wrap a Conn.
const DefaultReadLimit = 16 << 20

// CoderConn wraps a *websocket.Conn from github.com/coder/websocket so it can
// be used as a protocol.FrameTransport.
type CoderConn struct {
	c *websocket.Conn
}

// Wrap returns a FrameTransport backed by c. The caller is responsible for
// closing it (Close also closes c with status 1000/normal). Wrap raises the
// per-message read limit to DefaultReadLimit.
func Wrap(c *websocket.Conn) *CoderConn {
	c.SetReadLimit(DefaultReadLimit)
	return &CoderConn{c: c}
}

// Dial opens a WebSocket connection to url and returns it wrapped as a
// FrameTransport. header is sent verbatim; pass nil for none.
func Dial(ctx context.Context, url string, header http.Header) (*CoderConn, *http.Response, error) {
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		return nil, resp, err
	}
	return Wrap(c), resp, nil
}

// ReadFrame reads the next WebSocket message. coder/websocket coalesces
// continuation frames into one logical message; we surface that as a single
// FrameKind/data pair.
func (w *CoderConn) ReadFrame(ctx context.Context) (protocol.FrameKind, []byte, error) {
	mt, data, err := w.c.Read(ctx)
	if err != nil {
		return 0, nil, err
	}
	switch mt {
	case websocket.MessageText:
		return protocol.FrameText, data, nil
	case websocket.MessageBinary:
		return protocol.FrameBinary, data, nil
	}
	return 0, nil, fmt.Errorf("wstransport: unexpected message type %v", mt)
}

// WriteFrame sends a single WebSocket message of the requested kind.
func (w *CoderConn) WriteFrame(ctx context.Context, kind protocol.FrameKind, data []byte) error {
	var mt websocket.MessageType
	switch kind {
	case protocol.FrameText:
		mt = websocket.MessageText
	case protocol.FrameBinary:
		mt = websocket.MessageBinary
	default:
		return fmt.Errorf("wstransport: unknown frame kind %v", kind)
	}
	return w.c.Write(ctx, mt, data)
}

// Close closes the underlying WebSocket with a normal-closure status.
func (w *CoderConn) Close() error {
	return w.c.Close(websocket.StatusNormalClosure, "")
}

// Ping sends one WebSocket ping and waits for its pong. Pongs are consumed
// by the reader, so another goroutine must be reading the connection, as a
// control loop always is.
func (w *CoderConn) Ping(ctx context.Context) error {
	return w.c.Ping(ctx)
}

// DefaultKeepaliveInterval is how often control connections ping the peer.
// It keeps idle tunnels alive through proxies that drop quiet connections
// (Cloudflare closes idle WebSockets after ~100s, nginx's default
// proxy_read_timeout is 60s) and bounds how long a dead peer goes unnoticed.
const DefaultKeepaliveInterval = 30 * time.Second

// DefaultKeepaliveMisses is how many consecutive unanswered pings close the
// connection.
const DefaultKeepaliveMisses = 3

// Keepalive pings the peer every interval until ctx is done or the
// connection closes. A ping counts as missed when no pong arrives within
// interval; after misses consecutive misses the connection is closed, so a
// blocked reader returns an error and the caller can reconnect.
//
// Pings and pongs are standard WebSocket control frames that any compliant
// peer answers, so this works against clients and servers that never ping
// themselves. Pongs are consumed by the reader, so Keepalive must run while
// another goroutine is reading the connection (as control loops always do).
// It blocks; run it in its own goroutine.
func (w *CoderConn) Keepalive(ctx context.Context, interval time.Duration, misses int) {
	if interval <= 0 {
		return
	}
	if misses < 1 {
		misses = 1
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, interval)
		err := w.c.Ping(pctx)
		cancel()
		switch {
		case err == nil:
			missed = 0
		case ctx.Err() != nil, errors.Is(err, net.ErrClosed):
			return
		default:
			missed++
			if missed >= misses {
				// The peer isn't answering, so skip the close handshake.
				_ = w.c.CloseNow()
				return
			}
		}
	}
}
