// Package wstransport adapts a WebSocket library to the
// protocol.FrameTransport interface. The protocol package is library-agnostic
// so the WS dependency lives here, isolated from the rest of the codebase.
package wstransport

import (
	"context"
	"fmt"
	"net/http"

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
