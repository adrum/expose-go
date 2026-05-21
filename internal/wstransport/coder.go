// Package wstransport adapts a WebSocket library to the
// protocol.FrameTransport interface. The protocol package is library-agnostic
// so the WS dependency lives here, isolated from the rest of the codebase.
package wstransport

import (
	"context"
	"fmt"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
)

// CoderConn wraps a *websocket.Conn from github.com/coder/websocket so it can
// be used as a protocol.FrameTransport.
type CoderConn struct {
	c *websocket.Conn
}

// Wrap returns a FrameTransport backed by c. The caller is responsible for
// closing it (Close also closes c with status 1000/normal).
func Wrap(c *websocket.Conn) *CoderConn { return &CoderConn{c: c} }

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
