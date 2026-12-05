package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
)

// fakeTransport is a copy of the in-memory transport from internal/protocol;
// kept local so tests don't import another package's test file.
type fakeTransport struct {
	rx    []frame
	rxIdx int
	tx    []frame
}

type frame struct {
	kind protocol.FrameKind
	data []byte
}

func (f *fakeTransport) ReadFrame(_ context.Context) (protocol.FrameKind, []byte, error) {
	if f.rxIdx >= len(f.rx) {
		return 0, nil, io.EOF
	}
	fr := f.rx[f.rxIdx]
	f.rxIdx++
	return fr.kind, fr.data, nil
}

func (f *fakeTransport) WriteFrame(_ context.Context, kind protocol.FrameKind, data []byte) error {
	cp := make([]byte, len(data))
	copy(cp, data)
	f.tx = append(f.tx, frame{kind: kind, data: cp})
	return nil
}

func (f *fakeTransport) Close() error { return nil }

func mustEncode(t *testing.T, event string, data any) []byte {
	t.Helper()
	out, err := protocol.Encode(event, data)
	if err != nil {
		t.Fatalf("encode %q: %v", event, err)
	}
	return out
}

func TestHandleControlHTTPAuthenticate(t *testing.T) {
	tr := &fakeTransport{
		rx: []frame{{protocol.FrameText, mustEncode(t, protocol.EventAuthenticate, protocol.AuthenticateHTTP{
			Type:      protocol.TunnelHTTP,
			Host:      "127.0.0.1:3000",
			Subdomain: "myapp",
		})}},
	}
	conn := protocol.NewConn(tr)
	if err := HandleControl(context.Background(), conn, AuthRequest{}, ControlOptions{
		Hostname:       "expose.example.com",
		WelcomeMessage: "Welcome.",
		Registry:       NewRegistry(),
	}); err != nil {
		t.Fatalf("HandleControl: %v", err)
	}
	if len(tr.tx) != 1 || tr.tx[0].kind != protocol.FrameText {
		t.Fatalf("expected one text reply, got %#v", tr.tx)
	}
	env, err := protocol.Decode(tr.tx[0].data)
	if err != nil {
		t.Fatal(err)
	}
	if env.Event != protocol.EventAuthenticated {
		t.Fatalf("reply event = %q", env.Event)
	}
	var auth protocol.Authenticated
	if err := protocol.DecodeAs(env, &auth); err != nil {
		t.Fatal(err)
	}
	if auth.Subdomain != "myapp" {
		t.Errorf("subdomain echoed wrong: %q", auth.Subdomain)
	}
	if auth.ServerHost != "expose.example.com" {
		t.Errorf("server_host defaulted wrong: %q", auth.ServerHost)
	}
	if auth.Message != "Welcome." {
		t.Errorf("message = %q", auth.Message)
	}
	if auth.ClientID == "" || conn.ClientID() != auth.ClientID {
		t.Errorf("client id missing or mismatched: env=%q conn=%q", auth.ClientID, conn.ClientID())
	}
}

func TestHandleControlGeneratesSubdomainWhenOmitted(t *testing.T) {
	tr := &fakeTransport{
		rx: []frame{{protocol.FrameText, mustEncode(t, protocol.EventAuthenticate, protocol.AuthenticateHTTP{
			Type: protocol.TunnelHTTP,
			Host: "127.0.0.1:3000",
		})}},
	}
	conn := protocol.NewConn(tr)
	if err := HandleControl(context.Background(), conn, AuthRequest{}, ControlOptions{Hostname: "h", Registry: NewRegistry()}); err != nil {
		t.Fatal(err)
	}
	env, _ := protocol.Decode(tr.tx[0].data)
	var auth protocol.Authenticated
	_ = protocol.DecodeAs(env, &auth)
	if auth.Subdomain == "" {
		t.Fatal("expected server-generated subdomain")
	}
}

func TestHandleControlRejectsTCPForNow(t *testing.T) {
	tr := &fakeTransport{
		rx: []frame{{protocol.FrameText, mustEncode(t, protocol.EventAuthenticate, protocol.AuthenticateTCP{
			Type: protocol.TunnelTCP, Port: 8080,
		})}},
	}
	conn := protocol.NewConn(tr)
	err := HandleControl(context.Background(), conn, AuthRequest{}, ControlOptions{Hostname: "h", Registry: NewRegistry()})
	if err == nil {
		t.Fatal("expected error for unsupported TCP")
	}
	if len(tr.tx) != 1 {
		t.Fatalf("expected one reply frame, got %d", len(tr.tx))
	}
	env, _ := protocol.Decode(tr.tx[0].data)
	if env.Event != protocol.EventAuthenticationFailed {
		t.Fatalf("event = %q", env.Event)
	}
}

func TestHandleControlRejectsUnexpectedFirstEvent(t *testing.T) {
	tr := &fakeTransport{
		rx: []frame{{protocol.FrameText, mustEncode(t, protocol.EventPong, struct{}{})}},
	}
	conn := protocol.NewConn(tr)
	if err := HandleControl(context.Background(), conn, AuthRequest{}, ControlOptions{Registry: NewRegistry()}); err == nil {
		t.Fatal("expected error")
	}
	if len(tr.tx) != 1 {
		t.Fatalf("expected authenticationFailed reply, got %d frames", len(tr.tx))
	}
	env, _ := protocol.Decode(tr.tx[0].data)
	if env.Event != protocol.EventAuthenticationFailed {
		t.Fatalf("event = %q", env.Event)
	}
}

// End-to-end: spin up the HTTP handler, dial via coder/websocket, verify the
// X-Expose-Control header gate and a full authenticate handshake.
func TestControlHandlerRejectsMissingHeader(t *testing.T) {
	srv := httptest.NewServer(ControlHandler(ControlOptions{Hostname: "h", Registry: NewRegistry()}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/expose/control")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", resp.StatusCode)
	}
}

func TestControlHandlerEndToEnd(t *testing.T) {
	srv := httptest.NewServer(ControlHandler(ControlOptions{
		Hostname:       "expose.example.com",
		WelcomeMessage: "hi",
		Registry:       NewRegistry(),
	}))
	defer srv.Close()

	url := strings.Replace(srv.URL, "http://", "ws://", 1) + "/expose/control"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Expose-Control": []string{"enabled"}},
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close(websocket.StatusNormalClosure, "")

	authBody, _ := json.Marshal(map[string]any{
		"event": protocol.EventAuthenticate,
		"data":  protocol.AuthenticateHTTP{Type: protocol.TunnelHTTP, Host: "127.0.0.1:3000", Subdomain: "myapp"},
	})
	if err := c.Write(ctx, websocket.MessageText, authBody); err != nil {
		t.Fatalf("write authenticate: %v", err)
	}

	mt, data, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if mt != websocket.MessageText {
		t.Fatalf("reply mt = %v", mt)
	}
	env, err := protocol.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if env.Event != protocol.EventAuthenticated {
		t.Fatalf("event = %q", env.Event)
	}
	var auth protocol.Authenticated
	if err := protocol.DecodeAs(env, &auth); err != nil {
		t.Fatal(err)
	}
	if auth.Subdomain != "myapp" || auth.ServerHost != "expose.example.com" || auth.ClientID == "" {
		t.Fatalf("unexpected auth payload: %+v", auth)
	}
}

// pingTransport is a fakeTransport whose Ping answers with err.
type pingTransport struct {
	fakeTransport
	err error
}

func (p *pingTransport) Ping(context.Context) error { return p.err }

// A reconnecting session takes over its subdomain only from the same signed-in
// user's session, and only when that one has stopped answering pings.
func TestStaleSessionOf(t *testing.T) {
	dead := &Site{UserID: 7, Control: protocol.NewConn(&pingTransport{err: io.EOF})}
	alive := &Site{UserID: 7, Control: protocol.NewConn(&pingTransport{})}
	unknown := &Site{UserID: 7, Control: protocol.NewConn(&fakeTransport{})}
	anon := &Site{UserID: 0, Control: protocol.NewConn(&pingTransport{err: io.EOF})}
	me, other := &User{ID: 7}, &User{ID: 8}
	for _, tc := range []struct {
		name string
		site *Site
		user *User
		want bool
	}{
		{"same user, dead", dead, me, true},
		{"same user, still answering", alive, me, false},
		{"same user, can't ping", unknown, me, false},
		{"another user", dead, other, false},
		{"anonymous", anon, AnonymousUser, false},
	} {
		if got := staleSessionOf(context.Background(), tc.site, tc.user); got != tc.want {
			t.Errorf("%s: staleSessionOf = %v, want %v", tc.name, got, tc.want)
		}
	}
}
