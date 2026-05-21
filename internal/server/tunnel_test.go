package server

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
)

func TestSubdomainFromHost(t *testing.T) {
	cases := []struct {
		host, base, want string
	}{
		{"myapp.example.com", "example.com", "myapp"},
		{"myapp.example.com:8080", "example.com", "myapp"},
		{"deep.sub.example.com", "example.com", "deep.sub"},
		{"example.com", "example.com", ""},
		{"example.com:80", "example.com", ""},
		// Permissive fallback for tests / curl --resolve.
		{"myapp.localhost:1234", "", "myapp"},
		{"myapp", "", "myapp"},
		// Base mismatch falls through to first label.
		{"myapp.other.com", "example.com", "myapp"},
		{"", "example.com", ""},
	}
	for _, c := range cases {
		got := subdomainFromHost(c.host, c.base)
		if got != c.want {
			t.Errorf("subdomainFromHost(%q, %q) = %q, want %q", c.host, c.base, got, c.want)
		}
	}
}

func TestTunnelHandler404OnUnknownSubdomain(t *testing.T) {
	h := TunnelHandler(TunnelOptions{Registry: NewRegistry(), Hostname: "example.com"})
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "missing.example.com"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

func TestTunnelHandlerTimeoutWhenProxyDoesNotAttach(t *testing.T) {
	// Spin up a control endpoint + tunnel handler sharing one registry.
	reg := NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", ControlHandler(ControlOptions{
		Hostname: "example.com",
		Registry: reg,
	}))
	mux.Handle("/", TunnelHandler(TunnelOptions{
		Registry:          reg,
		Hostname:          "example.com",
		ProxyReadyTimeout: 100 * time.Millisecond,
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Authenticate as the client so a site exists.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := dialControl(t, ctx, srv.URL)
	defer client.Close(websocket.StatusNormalClosure, "")
	sendEvent(t, ctx, client, protocol.EventAuthenticate, protocol.AuthenticateHTTP{
		Type: protocol.TunnelHTTP, Host: "127.0.0.1:3000", Subdomain: "myapp",
	})
	mustReadEvent(t, ctx, client, protocol.EventAuthenticated)

	// Fire a public request but never respond as a proxy → expect 504.
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "myapp.example.com"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504", resp.StatusCode)
	}
}

// TestTunnelEndToEnd is the headline test: spin up the real HTTP server,
// connect as a client (authenticate + handle createProxy + register proxy WS
// + write a canned HTTP response), and assert the public caller sees the
// expected status, headers and body.
func TestTunnelEndToEnd(t *testing.T) {
	reg := NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", ControlHandler(ControlOptions{
		Hostname: "example.com",
		Registry: reg,
	}))
	mux.Handle("/", TunnelHandler(TunnelOptions{
		Registry: reg,
		Hostname: "example.com",
	}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Client: authenticate.
	ctrl := dialControl(t, ctx, srv.URL)
	defer ctrl.Close(websocket.StatusNormalClosure, "")
	sendEvent(t, ctx, ctrl, protocol.EventAuthenticate, protocol.AuthenticateHTTP{
		Type: protocol.TunnelHTTP, Host: "127.0.0.1:3000", Subdomain: "myapp",
	})
	mustReadEvent(t, ctx, ctrl, protocol.EventAuthenticated)

	// 2. Goroutine: watch for createProxy and stand up the proxy WS that
	// answers with a canned response.
	proxyDone := make(chan error, 1)
	go func() {
		env, err := readEnvelope(ctx, ctrl)
		if err != nil {
			proxyDone <- err
			return
		}
		if env.Event != protocol.EventCreateProxy {
			proxyDone <- &mismatch{"createProxy", env.Event}
			return
		}
		var cp protocol.CreateProxy
		_ = protocol.DecodeAs(env, &cp)

		// New WS for the proxy connection.
		proxy := dialControl(t, ctx, srv.URL)
		defer proxy.Close(websocket.StatusNormalClosure, "")
		if err := writeJSON(ctx, proxy, protocol.EventRegisterProxy, protocol.RegisterProxy{
			RequestID: cp.RequestID,
			ClientID:  cp.ClientID,
		}); err != nil {
			proxyDone <- err
			return
		}

		// Read the request bytes the server forwards.
		mt, reqBytes, err := proxy.Read(ctx)
		if err != nil {
			proxyDone <- err
			return
		}
		if mt != websocket.MessageBinary {
			proxyDone <- &mismatch{"binary frame", mt.String()}
			return
		}

		// Sanity-check the request crossed the tunnel intact.
		parsed, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(reqBytes)))
		if err != nil {
			proxyDone <- err
			return
		}
		if parsed.Header.Get("X-Expose-Request-ID") != cp.RequestID {
			proxyDone <- &mismatch{cp.RequestID, parsed.Header.Get("X-Expose-Request-ID")}
			return
		}
		if parsed.Header.Get("X-Original-Host") == "" {
			proxyDone <- &mismatch{"X-Original-Host set", "missing"}
			return
		}

		// Send a canned HTTP/1.1 response and close.
		resp := "HTTP/1.1 200 OK\r\n" +
			"Content-Type: text/plain\r\n" +
			"Content-Length: 11\r\n" +
			"\r\n" +
			"hello world"
		if err := proxy.Write(ctx, websocket.MessageBinary, []byte(resp)); err != nil {
			proxyDone <- err
			return
		}
		proxyDone <- nil
	}()

	// 3. Public caller hits the tunnel.
	req, _ := http.NewRequest("GET", srv.URL+"/whatever", nil)
	req.Host = "myapp.example.com"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("public request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
	if string(body) != "hello world" {
		t.Fatalf("body = %q", body)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/plain" {
		t.Errorf("Content-Type = %q", got)
	}

	if err := <-proxyDone; err != nil {
		t.Fatalf("proxy goroutine: %v", err)
	}
}

// --- helpers ---------------------------------------------------------------

type mismatch struct{ want, got string }

func (m *mismatch) Error() string {
	return "want " + m.want + ", got " + m.got
}

func dialControl(t *testing.T, ctx context.Context, baseURL string) *websocket.Conn {
	t.Helper()
	u := strings.Replace(baseURL, "http://", "ws://", 1) + "/expose/control"
	c, _, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPHeader: http.Header{"X-Expose-Control": []string{"enabled"}},
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	return c
}

func sendEvent(t *testing.T, ctx context.Context, c *websocket.Conn, event string, data any) {
	t.Helper()
	if err := writeJSON(ctx, c, event, data); err != nil {
		t.Fatalf("write %s: %v", event, err)
	}
}

func writeJSON(ctx context.Context, c *websocket.Conn, event string, data any) error {
	payload, err := protocol.Encode(event, data)
	if err != nil {
		return err
	}
	return c.Write(ctx, websocket.MessageText, payload)
}

func mustReadEvent(t *testing.T, ctx context.Context, c *websocket.Conn, want string) protocol.Envelope {
	t.Helper()
	env, err := readEnvelope(ctx, c)
	if err != nil {
		t.Fatalf("read event: %v", err)
	}
	if env.Event != want {
		t.Fatalf("event = %q, want %q", env.Event, want)
	}
	return env
}

func readEnvelope(ctx context.Context, c *websocket.Conn) (protocol.Envelope, error) {
	mt, data, err := c.Read(ctx)
	if err != nil {
		return protocol.Envelope{}, err
	}
	if mt != websocket.MessageText {
		return protocol.Envelope{}, &mismatch{"text frame", mt.String()}
	}
	return protocol.Decode(data)
}
