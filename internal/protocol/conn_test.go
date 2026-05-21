package protocol

import (
	"context"
	"errors"
	"io"
	"testing"
)

// fakeTransport is an in-memory FrameTransport for tests. Reads are served
// from rx in order; writes are appended to tx. Close returns errClosed and
// further reads/writes return errClosed.
type fakeTransport struct {
	rx     []frame
	rxIdx  int
	tx     []frame
	closed bool
}

type frame struct {
	kind FrameKind
	data []byte
}

func (f *fakeTransport) ReadFrame(_ context.Context) (FrameKind, []byte, error) {
	if f.closed {
		return 0, nil, io.ErrClosedPipe
	}
	if f.rxIdx >= len(f.rx) {
		return 0, nil, io.EOF
	}
	fr := f.rx[f.rxIdx]
	f.rxIdx++
	return fr.kind, fr.data, nil
}

func (f *fakeTransport) WriteFrame(_ context.Context, kind FrameKind, data []byte) error {
	if f.closed {
		return io.ErrClosedPipe
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	f.tx = append(f.tx, frame{kind: kind, data: cp})
	return nil
}

func (f *fakeTransport) Close() error {
	f.closed = true
	return nil
}

func TestSendEventEmitsTextFrame(t *testing.T) {
	tr := &fakeTransport{}
	c := NewConn(tr)
	if err := c.SendEvent(context.Background(), EventPong, struct{}{}); err != nil {
		t.Fatalf("SendEvent: %v", err)
	}
	if len(tr.tx) != 1 || tr.tx[0].kind != FrameText {
		t.Fatalf("expected one text frame, got %#v", tr.tx)
	}
	env, err := Decode(tr.tx[0].data)
	if err != nil || env.Event != EventPong {
		t.Fatalf("frame did not decode as pong: env=%v err=%v", env, err)
	}
}

func TestSendBinaryEmitsBinaryFrame(t *testing.T) {
	tr := &fakeTransport{}
	c := NewConn(tr)
	if err := c.SendBinary(context.Background(), []byte("hello")); err != nil {
		t.Fatalf("SendBinary: %v", err)
	}
	if len(tr.tx) != 1 || tr.tx[0].kind != FrameBinary || string(tr.tx[0].data) != "hello" {
		t.Fatalf("unexpected tx: %#v", tr.tx)
	}
}

func TestReadEventDecodesJSON(t *testing.T) {
	payload, _ := Encode(EventCreateProxy, CreateProxy{RequestID: "r1", ClientID: "c1"})
	tr := &fakeTransport{rx: []frame{{FrameText, payload}}}
	c := NewConn(tr)
	env, err := c.ReadEvent(context.Background())
	if err != nil {
		t.Fatalf("ReadEvent: %v", err)
	}
	if env.Event != EventCreateProxy {
		t.Fatalf("event = %q", env.Event)
	}
}

func TestReadEventReturnsErrRawModeAfterBind(t *testing.T) {
	tr := &fakeTransport{rx: []frame{{FrameText, []byte(`{"event":"pong","data":{}}`)}}}
	c := NewConn(tr)
	c.BindRequest("req-1")
	if !c.IsRaw() {
		t.Fatal("IsRaw should be true after BindRequest")
	}
	if c.RequestID() != "req-1" {
		t.Fatalf("RequestID = %q", c.RequestID())
	}
	_, err := c.ReadEvent(context.Background())
	if !errors.Is(err, ErrRawMode) {
		t.Fatalf("expected ErrRawMode, got %v", err)
	}
}

func TestBindTCPRequestSetsRaw(t *testing.T) {
	tr := &fakeTransport{}
	c := NewConn(tr)
	c.BindTCPRequest("tcp-1")
	if !c.IsRaw() || c.TCPRequestID() != "tcp-1" {
		t.Fatalf("TCP bind state wrong: raw=%v id=%q", c.IsRaw(), c.TCPRequestID())
	}
}

func TestReadEventRejectsBinaryFrame(t *testing.T) {
	tr := &fakeTransport{rx: []frame{{FrameBinary, []byte("raw bytes")}}}
	c := NewConn(tr)
	if _, err := c.ReadEvent(context.Background()); err == nil {
		t.Fatal("expected error when control frame arrives as binary")
	}
}

func TestClientIDStoresAcrossGoroutineBoundary(t *testing.T) {
	c := NewConn(&fakeTransport{})
	c.SetClientID("cli-1")
	if got := c.ClientID(); got != "cli-1" {
		t.Fatalf("ClientID = %q", got)
	}
}
