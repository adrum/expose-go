package client

import (
	"net/http"
	"testing"
)

func TestBodyless(t *testing.T) {
	tests := []struct {
		method string
		status int
		want   bool
	}{
		{http.MethodHead, 200, true},
		{http.MethodGet, 200, false},
		{http.MethodGet, http.StatusNoContent, true},
		{http.MethodGet, http.StatusNotModified, true},
		{http.MethodGet, 100, true},
		{http.MethodPost, 201, false},
		{http.MethodHead, 404, true},
	}
	for _, tc := range tests {
		if got := bodyless(tc.method, tc.status); got != tc.want {
			t.Errorf("bodyless(%q, %d) = %v, want %v", tc.method, tc.status, got, tc.want)
		}
	}
}

// TestRewriteLinkHeader verifies a Link: rel=preload header pointing at the
// Vite dev origin is rewritten through the same pipeline as the body, so the
// browser preloads from the Vite tunnel rather than the un-routable loopback
// origin.
func TestRewriteLinkHeader(t *testing.T) {
	s := &Session{opts: Options{
		RewriteBody: true,
		Rewrites:    []string{"https://site.test:5173=https://site-vite.example.com"},
	}}
	resp := &http.Response{Header: make(http.Header)}
	resp.Header.Set("Link", `<https://site.test:5173/__laravel_vite_plugin__/fonts/a.woff2>; rel="preload"; as="font"`)

	s.rewriteResponseHeaders(resp)

	got := resp.Header.Get("Link")
	want := `<https://site-vite.example.com/__laravel_vite_plugin__/fonts/a.woff2>; rel="preload"; as="font"`
	if got != want {
		t.Fatalf("Link = %q, want %q", got, want)
	}
}

func TestRewriteMultipleLinkHeaders(t *testing.T) {
	s := &Session{opts: Options{
		RewriteBody: true,
		Rewrites:    []string{"https://site.test:5173=https://site-vite.example.com"},
	}}
	resp := &http.Response{Header: make(http.Header)}
	resp.Header.Add("Link", `<https://site.test:5173/a.woff2>; rel="preload"`)
	resp.Header.Add("Link", `<https://site.test:5173/b.woff2>; rel="preload"`)

	s.rewriteResponseHeaders(resp)

	vals := resp.Header.Values("Link")
	if len(vals) != 2 {
		t.Fatalf("expected 2 Link headers, got %d", len(vals))
	}
	for _, v := range vals {
		if want := "site-vite.example.com"; !contains(v, want) {
			t.Fatalf("Link %q not rewritten to %q", v, want)
		}
		if contains(v, "site.test:5173") {
			t.Fatalf("Link %q still references the raw origin", v)
		}
	}
}

func TestRewriteHeadersDisabledWhenNoRewrite(t *testing.T) {
	// Without RewriteBody, URL-bearing headers are left untouched.
	s := &Session{opts: Options{Rewrites: []string{"https://site.test:5173=https://x"}}}
	resp := &http.Response{Header: make(http.Header)}
	orig := `<https://site.test:5173/a.woff2>; rel="preload"`
	resp.Header.Set("Link", orig)
	s.rewriteResponseHeaders(resp)
	if got := resp.Header.Get("Link"); got != orig {
		t.Fatalf("Link = %q, want unchanged %q", got, orig)
	}
}

func TestStripHopByHopHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Connection", "keep-alive, X-Custom-Hop")
	h.Set("Keep-Alive", "timeout=5")
	h.Set("Transfer-Encoding", "chunked")
	h.Set("Upgrade", "h2c")
	h.Set("Proxy-Connection", "keep-alive")
	h.Set("X-Custom-Hop", "named in Connection, must be dropped")
	h.Set("Content-Type", "text/javascript")
	h.Set("Content-Length", "123")

	stripHopByHopHeaders(h)

	for _, gone := range []string{"Connection", "Keep-Alive", "Transfer-Encoding", "Upgrade", "Proxy-Connection", "X-Custom-Hop"} {
		if h.Get(gone) != "" {
			t.Errorf("%s should have been stripped, got %q", gone, h.Get(gone))
		}
	}
	// End-to-end (not hop-by-hop) headers survive.
	if h.Get("Content-Type") != "text/javascript" {
		t.Error("Content-Type must be preserved")
	}
	if h.Get("Content-Length") != "123" {
		t.Error("Content-Length must be preserved")
	}
}

func TestRewriteResponseHeadersStripsConnection(t *testing.T) {
	s := &Session{opts: Options{}}
	resp := &http.Response{Header: make(http.Header)}
	resp.Header.Set("Connection", "keep-alive")
	resp.Header.Set("Content-Type", "text/javascript")
	s.rewriteResponseHeaders(resp)
	if resp.Header.Get("Connection") != "" {
		t.Fatal("Connection header must be stripped for HTTP/2 safety")
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
