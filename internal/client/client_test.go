package client_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/server"
)

// fixture spins up an upstream, an expose-server, and a client all wired
// together. Public requests against fix.publicURL are tunnelled through to
// the upstream handler.
type fixture struct {
	upstream  *httptest.Server
	tunnelSrv *httptest.Server
	sess      *client.Session
	runErr    chan error
	cancel    context.CancelFunc
}

func newFixture(t *testing.T, upstreamHandler http.Handler, subdomain string) *fixture {
	t.Helper()

	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname: "example.com",
		Registry: reg,
	}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{
		Registry:          reg,
		Hostname:          "example.com",
		ProxyReadyTimeout: 2 * time.Second,
	}))
	tunnelSrv := httptest.NewServer(mux)
	t.Cleanup(tunnelSrv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	sess, err := client.Connect(ctx, client.Options{
		ServerURL: tunnelSrv.URL,
		Upstream:  upstreamHost,
		Subdomain: subdomain,
	})
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })

	runErr := make(chan error, 1)
	go func() { runErr <- sess.Run(ctx) }()

	return &fixture{
		upstream:  upstream,
		tunnelSrv: tunnelSrv,
		sess:      sess,
		runErr:    runErr,
		cancel:    cancel,
	}
}

// publicRequest builds an http.Request targeting the public tunnel URL with
// Host: <subdomain>.example.com so the server's subdomain lookup hits.
func (f *fixture) publicRequest(t *testing.T, method, path, body string) *http.Response {
	t.Helper()
	u, _ := url.Parse(f.tunnelSrv.URL)
	u.Path = path
	req, err := http.NewRequest(method, u.String(), strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Host = f.sess.Info().Subdomain + ".example.com"
	resp, err := f.tunnelSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("public request: %v", err)
	}
	return resp
}

func TestEndToEndGET(t *testing.T) {
	var sawHeaders http.Header
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Upstream-Echo", r.URL.Path)
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	})
	f := newFixture(t, upstream, "myapp")

	resp := f.publicRequest(t, "GET", "/greet/world", "")
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
	if string(body) != "hello /greet/world" {
		t.Fatalf("body = %q", body)
	}
	if got := resp.Header.Get("X-Upstream-Echo"); got != "/greet/world" {
		t.Errorf("X-Upstream-Echo = %q", got)
	}
	if sawHeaders.Get("X-Expose-Request-ID") == "" {
		t.Error("upstream did not see X-Expose-Request-ID")
	}
	if sawHeaders.Get("X-Original-Host") == "" {
		t.Error("upstream did not see X-Original-Host")
	}
}

func TestEndToEndPOSTWithBody(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "got %d bytes: %s", len(b), b)
	})
	f := newFixture(t, upstream, "echo")

	resp := f.publicRequest(t, "POST", "/", "hello body")
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if string(body) != "got 10 bytes: hello body" {
		t.Fatalf("body = %q", body)
	}
}

// TestEndToEndLargeUploadStreams exercises the multi-frame body path.
// The body is large enough that the server's 64 KiB frame buffer slices it
// into many frames; we assert the upstream sees every byte intact.
func TestEndToEndLargeUploadStreams(t *testing.T) {
	const size = 512 * 1024 // 512 KiB → ~8 frames at 64 KiB each
	expected := bytes.Repeat([]byte("expose-streaming-test\n"), size/22+1)[:size]
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if !bytes.Equal(got, expected) {
			http.Error(w, fmt.Sprintf("body mismatch: got %d bytes, want %d", len(got), len(expected)), 400)
			return
		}
		fmt.Fprintf(w, "echoed %d bytes", len(got))
	})
	f := newFixture(t, upstream, "uploader")

	u, _ := url.Parse(f.tunnelSrv.URL)
	req, _ := http.NewRequest("POST", u.String(), bytes.NewReader(expected))
	req.Host = f.sess.Info().Subdomain + ".example.com"
	req.ContentLength = int64(len(expected))
	resp, err := f.tunnelSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
	if string(body) != fmt.Sprintf("echoed %d bytes", size) {
		t.Fatalf("body = %q", body)
	}
}

// TestEndToEndChunkedUploadPassesThrough drives a chunked transfer-encoded
// request body through the tunnel and asserts the upstream sees the
// decoded bytes. The capture path goes through httputil.NewChunkedReader,
// so this test pins that decoding stays correct as the rest of the data
// path evolves.
func TestEndToEndChunkedUploadPassesThrough(t *testing.T) {
	var seenBody []byte
	var seenTE string
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenTE = strings.Join(r.TransferEncoding, ",")
		seenBody, _ = io.ReadAll(r.Body)
		fmt.Fprintf(w, "got %d bytes", len(seenBody))
	})
	f := newFixture(t, upstream, "chunked")

	// Hand-craft a chunked HTTP/1.1 request over a raw TCP connection so we
	// have full control over the wire format — http.Client only sends
	// chunked for a narrow set of conditions and even then re-frames.
	addr := strings.TrimPrefix(f.tunnelSrv.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	host := f.sess.Info().Subdomain + ".example.com"
	wire := "POST /upload HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"Content-Type: text/plain\r\n" +
		"Connection: close\r\n" +
		"\r\n" +
		"5\r\nhello\r\n" +
		"6\r\n world\r\n" +
		"7\r\n chunks\r\n" +
		"0\r\n\r\n"
	if _, err := conn.Write([]byte(wire)); err != nil {
		t.Fatalf("write: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %q", resp.StatusCode, body)
	}
	if string(body) != "got 18 bytes" {
		t.Fatalf("response body = %q", body)
	}
	if string(seenBody) != "hello world chunks" {
		t.Fatalf("upstream body = %q, want %q", seenBody, "hello world chunks")
	}
	// Go's net/http server transparently decodes chunked, so r.Body yields
	// the decoded bytes. r.TransferEncoding may or may not be populated;
	// we don't assert on it, just on the decoded body.
	_ = seenTE
}

func TestEndToEndUpstreamRedirectForwarded(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	f := newFixture(t, upstream, "redir")

	noFollow := *f.tunnelSrv.Client()
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	u, _ := url.Parse(f.tunnelSrv.URL)
	req, _ := http.NewRequest("GET", u.String(), nil)
	req.Host = "redir.example.com"
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/elsewhere" {
		t.Errorf("Location = %q", loc)
	}
}

// TestEndToEndWebSocketUpgrade asserts that an Upgrade: websocket request
// flows through the tunnel transparently — request, 101 Switching Protocols
// response, and post-upgrade frames travel as opaque bytes on the proxy WS
// (docs/protocol.md §8). The upstream is a coder/websocket echo server.
func TestEndToEndWebSocketUpgrade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			t.Errorf("upstream accept: %v", err)
			return
		}
		defer ws.Close(websocket.StatusInternalError, "upstream exiting")
		mt, data, err := ws.Read(r.Context())
		if err != nil {
			return
		}
		_ = ws.Write(r.Context(), mt, append([]byte("echo:"), data...))
		_ = ws.Close(websocket.StatusNormalClosure, "")
	}))
	t.Cleanup(upstream.Close)
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname: "example.com", Registry: reg,
	}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{
		Registry: reg, Hostname: "example.com",
	}))
	tunnelSrv := httptest.NewServer(mux)
	t.Cleanup(tunnelSrv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, client.Options{
		ServerURL: tunnelSrv.URL,
		Upstream:  upstreamHost,
		Subdomain: "ws-app",
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	// Open a public WS through the tunnel. Host header points at the
	// subdomain so the server's lookup hits.
	dialURL := strings.Replace(tunnelSrv.URL, "http://", "ws://", 1) + "/ws"
	c, _, err := websocket.Dial(ctx, dialURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Host": []string{"ws-app.example.com"}},
		Host:       "ws-app.example.com",
	})
	if err != nil {
		t.Fatalf("public dial: %v", err)
	}
	defer c.Close(websocket.StatusNormalClosure, "")

	if err := c.Write(ctx, websocket.MessageText, []byte("hello")); err != nil {
		t.Fatalf("write: %v", err)
	}
	mt, got, err := c.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if mt != websocket.MessageText {
		t.Fatalf("mt = %v", mt)
	}
	if string(got) != "echo:hello" {
		t.Fatalf("body = %q", got)
	}
}

// TestEndToEndLocationRewrite verifies docs/protocol.md §7.5: a Location
// header from the upstream that points at the local upstream is rewritten
// to the public tunnel URL.
func TestEndToEndLocationRewrite(t *testing.T) {
	// Capture the upstream URL so the handler can return a fully-qualified
	// Location pointing at its own local listener — the typical "leaky"
	// upstream behavior that motivates §7.5.
	var upstreamURL string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, upstreamURL+"/dashboard", http.StatusFound)
	}))
	t.Cleanup(upstream.Close)
	upstreamURL = upstream.URL
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")

	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname: "example.com", Registry: reg,
	}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{
		Registry: reg, Hostname: "example.com",
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, client.Options{
		ServerURL:    srv.URL,
		Upstream:     upstreamHost,
		Subdomain:    "redir",
		PublicScheme: "https",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	noFollow := *srv.Client()
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	u, _ := url.Parse(srv.URL)
	req, _ := http.NewRequest("GET", u.String(), nil)
	req.Host = "redir.example.com"
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	got := resp.Header.Get("Location")
	want := "https://redir.example.com/dashboard"
	if got != want {
		t.Fatalf("Location = %q, want %q", got, want)
	}
}

// TestEndToEndPreventCORS verifies the optional CORS injection.
func TestEndToEndPreventCORS(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(upstream.Close)

	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{Hostname: "example.com", Registry: reg}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{Registry: reg, Hostname: "example.com"}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, client.Options{
		ServerURL:   srv.URL,
		Upstream:    strings.TrimPrefix(upstream.URL, "http://"),
		Subdomain:   "cors",
		PreventCORS: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "cors.example.com"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
	}
}

// TestEndToEndTCPTunnel exposes a local TCP echo server through the
// tunnel and verifies that a public TCP client connecting to the server-
// allocated shared_port can round-trip bytes (docs/protocol.md §9).
func TestEndToEndTCPTunnel(t *testing.T) {
	localListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = localListener.Close() })
	localPort := localListener.Addr().(*net.TCPAddr).Port
	// Read one chunk, echo it, close. Closing is what propagates "response
	// done" all the way back to the public TCP client — TCP tunnels do not
	// have a half-close path through the WS proxy (spec §9: "close on
	// either side closes the other").
	go func() {
		for {
			c, err := localListener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				n, _ := c.Read(buf)
				if n > 0 {
					_, _ = c.Write(buf[:n])
				}
			}(c)
		}
	}()

	store := server.NewMemoryUserStore(&server.User{ID: 1, Token: "tok", CanShareTCPPorts: true})
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname:            "example.com",
		Registry:            server.NewRegistry(),
		ValidateAuthTokens:  true,
		Users:               store,
		AllowTCPPortSharing: true,
		TCPPortRange:        [2]int{55000, 55050},
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, client.Options{
		ServerURL:  srv.URL,
		AuthToken:  "tok",
		TunnelType: "tcp",
		LocalPort:  localPort,
		Upstream:   fmt.Sprintf("127.0.0.1:%d", localPort),
	})
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	sharedPort := sess.Info().SharedPort
	if sharedPort == 0 {
		t.Fatal("server did not allocate a shared_port")
	}

	pub, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", sharedPort))
	if err != nil {
		t.Fatalf("public dial: %v", err)
	}
	defer pub.Close()
	if _, err := pub.Write([]byte("hello tcp")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(pub)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello tcp" {
		t.Fatalf("got %q, want %q", got, "hello tcp")
	}
}

func TestEndToEndTCPRejectedWithoutFlag(t *testing.T) {
	store := server.NewMemoryUserStore(&server.User{ID: 1, Token: "tok", CanShareTCPPorts: true})
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname:           "example.com",
		Registry:           server.NewRegistry(),
		ValidateAuthTokens: true,
		Users:              store,
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := client.Connect(ctx, client.Options{
		ServerURL: srv.URL, AuthToken: "tok",
		TunnelType: "tcp", LocalPort: 1234, Upstream: "127.0.0.1:1234",
	})
	var fatal *client.FatalError
	if !errors.As(err, &fatal) || fatal.Message != "tcp_port_sharing_disabled" {
		t.Fatalf("expected tcp_port_sharing_disabled fatal, got %v", err)
	}
}

// TestEndToEndInspectorRecorder verifies that handleHTTPRequest reports
// every captured exchange to the configured Recorder.
func TestEndToEndInspectorRecorder(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "captured-body")
	})
	rec := &countingRecorder{}
	f := newFixture(t, upstream, "recme")
	// Replace the session that newFixture started — we need our own
	// Recorder option, so re-Connect with the same fixture's tunnel server.
	f.sess.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sess, err := client.Connect(ctx, client.Options{
		ServerURL: f.tunnelSrv.URL,
		Upstream:  strings.TrimPrefix(f.upstream.URL, "http://"),
		Subdomain: "recme2",
		Recorder:  rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	u, _ := url.Parse(f.tunnelSrv.URL)
	req, _ := http.NewRequest("GET", u.String()+"/hello", nil)
	req.Host = "recme2.example.com"
	resp, err := f.tunnelSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.ReadAll(resp.Body)

	// Recorder gets called once per non-upgrade exchange.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && rec.count() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if rec.count() != 1 {
		t.Fatalf("Recorder.Record called %d times, want 1", rec.count())
	}
	got := rec.last()
	if got.Method != "GET" || got.URI != "/hello" {
		t.Errorf("Method=%q URI=%q", got.Method, got.URI)
	}
	if got.StatusCode != 200 {
		t.Errorf("StatusCode = %d", got.StatusCode)
	}
	if !strings.Contains(string(got.Response), "captured-body") {
		t.Errorf("Response missing body: %q", got.Response)
	}
	if got.RequestID == "" {
		t.Error("RequestID empty")
	}
}

type countingRecorder struct {
	mu     sync.Mutex
	calls  []client.RecordedExchange
}

func (r *countingRecorder) Record(_ context.Context, e client.RecordedExchange) error {
	r.mu.Lock()
	r.calls = append(r.calls, e)
	r.mu.Unlock()
	return nil
}

func (r *countingRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.calls)
}

func (r *countingRecorder) last() client.RecordedExchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[len(r.calls)-1]
}

func TestEndToEndUpstreamFailureProduces502(t *testing.T) {
	// Point client at a port nothing is listening on.
	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{Hostname: "example.com", Registry: reg}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{Registry: reg, Hostname: "example.com", ProxyReadyTimeout: 2 * time.Second}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sess, err := client.Connect(ctx, client.Options{
		ServerURL: srv.URL,
		Upstream:  "127.0.0.1:1", // closed port
		Subdomain: "dead",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "dead.example.com"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
}

func TestConnectReportsFatalSubdomainTaken(t *testing.T) {
	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{Hostname: "example.com", Registry: reg}))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// First client claims "taken".
	sess1, err := client.Connect(ctx, client.Options{
		ServerURL: srv.URL, Upstream: "127.0.0.1:80", Subdomain: "taken",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess1.Close()
	go sess1.Run(ctx)

	// Second client trying the same subdomain should get a FatalError.
	_, err = client.Connect(ctx, client.Options{
		ServerURL: srv.URL, Upstream: "127.0.0.1:80", Subdomain: "taken",
	})
	if err == nil {
		t.Fatal("expected error")
	}
	var fatal *client.FatalError
	if !errors.As(err, &fatal) {
		t.Fatalf("expected FatalError, got %T: %v", err, err)
	}
	if fatal.Event != "subdomainTaken" {
		t.Errorf("event = %q", fatal.Event)
	}
}
