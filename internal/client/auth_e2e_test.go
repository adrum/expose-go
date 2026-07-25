package client_test

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/server"
)

// tunnelTo wires an upstream handler behind a fresh expose-server + client and
// returns a public URL plus a redirect-following-disabled HTTP client. The
// caller supplies the client Options (Upstream/ServerURL are filled in).
func tunnelTo(t *testing.T, upstreamHandler http.Handler, opts client.Options) (publicURL string, httpc *http.Client) {
	t.Helper()
	upstream := httptest.NewServer(upstreamHandler)
	t.Cleanup(upstream.Close)

	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{Hostname: "example.com", Registry: reg}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{Registry: reg, Hostname: "example.com"}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)

	opts.ServerURL = srv.URL
	opts.Upstream = strings.TrimPrefix(upstream.URL, "http://")
	if opts.Subdomain == "" {
		opts.Subdomain = "auth"
	}
	sess, err := client.Connect(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	go sess.Run(ctx)

	hc := *srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return srv.URL, &hc
}

// TestEndToEndHeadContentLength verifies that a HEAD request to a rewritable
// (text) resource preserves the upstream Content-Length instead of clobbering
// it to 0 — the bug that made HTTP/2 clients reject rewritten assets. The body
// carries no rewritable URLs so the GET length equals the HEAD length.
func TestEndToEndHeadContentLength(t *testing.T) {
	const body = "<html><head></head><body>plain, no absolute urls</body></html>"
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			return
		}
		io.WriteString(w, body)
	})
	publicURL, hc := tunnelTo(t, handler, client.Options{Subdomain: "head", RewriteBody: true})

	req, _ := http.NewRequest("HEAD", publicURL+"/", nil)
	req.Host = "head.example.com"
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(body)) {
		t.Fatalf("HEAD Content-Length = %q, want %d (must not be clobbered to 0)", got, len(body))
	}
}

// TestEndToEndLargeRewrittenBody verifies a rewritable body larger than a
// single proxy frame is delivered complete with a matching Content-Length —
// the framing bug that truncated big Vite deps and produced
// ERR_HTTP2_PROTOCOL_ERROR. The body has no rewritable URLs, so its length is
// unchanged and must survive the multi-frame send intact.
func TestEndToEndLargeRewrittenBody(t *testing.T) {
	const size = 300 * 1024 // several 64 KiB frames
	body := strings.Repeat("x", size)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		io.WriteString(w, body)
	})
	publicURL, hc := tunnelTo(t, handler, client.Options{Subdomain: "large", RewriteBody: true})

	req, _ := http.NewRequest("GET", publicURL+"/", nil)
	req.Host = "large.example.com"
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if cl := resp.Header.Get("Content-Length"); cl != strconv.Itoa(size) {
		t.Fatalf("Content-Length = %q, want %d", cl, size)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != size {
		t.Fatalf("delivered %d bytes, want %d (body truncated)", len(got), size)
	}
}

// TestEndToEndCORSOrigin exercises -cors-origin through the tunnel: an allowed
// Origin is reflected in Access-Control-Allow-Origin with Vary: Origin, while a
// disallowed Origin gets no CORS header.
func TestEndToEndCORSOrigin(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	})
	publicURL, hc := tunnelTo(t, handler, client.Options{
		Subdomain:   "cors2",
		CORSOrigins: []string{"https://app.example.com"},
	})

	// Allowed origin → reflected.
	req, _ := http.NewRequest("GET", publicURL+"/", nil)
	req.Host = "cors2.example.com"
	req.Header.Set("Origin", "https://app.example.com")
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("ACAO = %q, want reflected origin", got)
	}
	if got := resp.Header.Get("Vary"); got != "Origin" {
		t.Fatalf("Vary = %q, want Origin", got)
	}
	resp.Body.Close()

	// Disallowed origin → no CORS header.
	req2, _ := http.NewRequest("GET", publicURL+"/", nil)
	req2.Host = "cors2.example.com"
	req2.Header.Set("Origin", "https://evil.example.com")
	resp2, err := hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if got := resp2.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("ACAO = %q, want empty for a disallowed origin", got)
	}
}

// TestEndToEndBasicAuth exercises the --basic-auth gate through the tunnel:
// requests without valid credentials are challenged by the client before the
// upstream is ever contacted; a correct Authorization header passes through.
func TestEndToEndBasicAuth(t *testing.T) {
	var upstreamHit bool
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		fmt.Fprint(w, "secret content")
	})
	publicURL, hc := tunnelTo(t, handler, client.Options{
		Subdomain: "basic",
		BasicAuth: "alice:s3cret",
	})

	// No credentials → 401, upstream untouched.
	req, _ := http.NewRequest("GET", publicURL+"/", nil)
	req.Host = "basic.example.com"
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Basic realm=Expose" {
		t.Fatalf("WWW-Authenticate = %q", got)
	}
	resp.Body.Close()
	if upstreamHit {
		t.Fatal("upstream must not be reached for an unauthorized request")
	}

	// Correct credentials → 200 from the upstream.
	req2, _ := http.NewRequest("GET", publicURL+"/", nil)
	req2.Host = "basic.example.com"
	req2.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:s3cret")))
	resp2, err := hc.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp2.StatusCode)
	}
	body, _ := io.ReadAll(resp2.Body)
	if string(body) != "secret content" {
		t.Fatalf("body = %q", body)
	}
	if !upstreamHit {
		t.Fatal("upstream should have been reached with valid credentials")
	}
}

// TestEndToEndMagicAuth exercises the --magic-auth gate through the tunnel:
// an uncredentialed request gets the login form, submitting an allowed email
// sets a cookie, and that cookie admits the follow-up request.
func TestEndToEndMagicAuth(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "members only")
	})
	publicURL, hc := tunnelTo(t, handler, client.Options{
		Subdomain:         "magic",
		MagicAuth:         true,
		MagicAuthPatterns: []string{"@example.com"},
		MagicAuthSecret:   "e2e-secret",
	})

	// 1. Uncredentialed request → login form.
	req, _ := http.NewRequest("GET", publicURL+"/", nil)
	req.Host = "magic.example.com"
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	resp.Body.Close()

	// 2. Submit an allowed email → 302 + Set-Cookie.
	form := strings.NewReader("email=dev@example.com&redirect_url=%2F")
	loginReq, _ := http.NewRequest("POST", publicURL+"/__expose_magic_login", form)
	loginReq.Host = "magic.example.com"
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResp, err := hc.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusFound {
		t.Fatalf("login status = %d, want 302", loginResp.StatusCode)
	}
	setCookie := loginResp.Header.Get("Set-Cookie")
	if setCookie == "" {
		t.Fatal("expected a Set-Cookie on successful login")
	}
	cookie := strings.SplitN(setCookie, ";", 2)[0]

	// 3. Replay with the cookie → upstream content.
	authed, _ := http.NewRequest("GET", publicURL+"/", nil)
	authed.Host = "magic.example.com"
	authed.Header.Set("Cookie", cookie)
	authedResp, err := hc.Do(authed)
	if err != nil {
		t.Fatal(err)
	}
	defer authedResp.Body.Close()
	if authedResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", authedResp.StatusCode)
	}
	body, _ := io.ReadAll(authedResp.Body)
	if string(body) != "members only" {
		t.Fatalf("body = %q", body)
	}
}
