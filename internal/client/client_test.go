package client_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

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
