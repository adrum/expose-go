package protocol

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// FrameKind distinguishes WebSocket text from binary frames.
type FrameKind int

const (
	FrameText FrameKind = iota
	FrameBinary
)

// FrameTransport is the minimal interface Conn needs from an underlying
// WebSocket implementation. Adapters for gorilla/websocket or nhooyr.io/websocket
// live outside this package so the protocol layer stays dependency-free.
type FrameTransport interface {
	ReadFrame(ctx context.Context) (FrameKind, []byte, error)
	WriteFrame(ctx context.Context, kind FrameKind, data []byte) error
	Close() error
}

// ErrRawMode is returned by ReadEvent when the connection has been bound to
// a request (and therefore subsequent frames are raw tunnel payload, not
// JSON events). See docs/protocol.md §3.
var ErrRawMode = errors.New("protocol: connection is in raw mode")

// Conn wraps a FrameTransport with the JSON-vs-raw dispatch flip described
// in docs/protocol.md §3: once a control connection has registered as a
// proxy WS for a particular request, all subsequent frames on it bypass
// JSON dispatch and are routed as raw tunnel bytes.
//
// Conn is safe for concurrent use.
type Conn struct {
	t FrameTransport

	mu           sync.RWMutex
	requestID    string
	tcpRequestID string
	clientID     string
}

// NewConn wraps t.
func NewConn(t FrameTransport) *Conn { return &Conn{t: t} }

// Transport returns the underlying FrameTransport, for adapter-specific
// features (such as WebSocket keepalive) the protocol layer doesn't model.
func (c *Conn) Transport() FrameTransport { return c.t }

// Close closes the underlying transport.
func (c *Conn) Close() error { return c.t.Close() }

// BindRequest marks the connection as a proxy WS for the given HTTP request id.
// After this call IsRaw() returns true and callers should forward frames as
// tunnel payload instead of decoding them as JSON.
func (c *Conn) BindRequest(requestID string) {
	c.mu.Lock()
	c.requestID = requestID
	c.mu.Unlock()
}

// BindTCPRequest marks the connection as a proxy WS for the given TCP request id.
func (c *Conn) BindTCPRequest(tcpRequestID string) {
	c.mu.Lock()
	c.tcpRequestID = tcpRequestID
	c.mu.Unlock()
}

// RequestID returns the bound HTTP request id, or "" if not bound.
func (c *Conn) RequestID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.requestID
}

// TCPRequestID returns the bound TCP request id, or "" if not bound.
func (c *Conn) TCPRequestID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.tcpRequestID
}

// IsRaw reports whether the connection has been bound to a request.
func (c *Conn) IsRaw() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.requestID != "" || c.tcpRequestID != ""
}

// SetClientID stores the server-assigned client id from an Authenticated event.
func (c *Conn) SetClientID(id string) {
	c.mu.Lock()
	c.clientID = id
	c.mu.Unlock()
}

// ClientID returns the stored client id.
func (c *Conn) ClientID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientID
}

// SendEvent encodes (event, data) as JSON and writes it as a text frame.
func (c *Conn) SendEvent(ctx context.Context, event string, data any) error {
	payload, err := Encode(event, data)
	if err != nil {
		return err
	}
	return c.t.WriteFrame(ctx, FrameText, payload)
}

// SendBinary writes data as a binary frame. Used for the tunnel data path
// (docs/protocol.md §7).
func (c *Conn) SendBinary(ctx context.Context, data []byte) error {
	return c.t.WriteFrame(ctx, FrameBinary, data)
}

// ReadFrame returns the next frame from the transport as-is. Callers should
// consult IsRaw() to decide whether to JSON-decode a text frame as an event
// or forward it as raw payload.
func (c *Conn) ReadFrame(ctx context.Context) (FrameKind, []byte, error) {
	return c.t.ReadFrame(ctx)
}

// ReadEvent reads the next frame and decodes it as a JSON envelope.
// Returns ErrRawMode if the connection has been bound to a request.
func (c *Conn) ReadEvent(ctx context.Context) (Envelope, error) {
	if c.IsRaw() {
		return Envelope{}, ErrRawMode
	}
	kind, data, err := c.t.ReadFrame(ctx)
	if err != nil {
		return Envelope{}, err
	}
	if kind != FrameText {
		return Envelope{}, fmt.Errorf("protocol: expected text frame, got binary")
	}
	return Decode(data)
}
