package client

import (
	"net/http"
	"testing"
)

func TestOriginAllowed(t *testing.T) {
	list := []string{"https://app.example.com", "https://Admin.example.com"}
	allowed := []string{"https://app.example.com", "https://admin.example.com" /* case-insensitive */}
	denied := []string{"https://evil.example.com", "http://app.example.com" /* scheme differs */, ""}
	for _, o := range allowed {
		if !originAllowed(o, list) {
			t.Errorf("originAllowed(%q) = false, want true", o)
		}
	}
	for _, o := range denied {
		if originAllowed(o, list) {
			t.Errorf("originAllowed(%q) = true, want false", o)
		}
	}
	if !originAllowed("https://anything.example", []string{"*"}) {
		t.Error("* should match any origin")
	}
}

// respWithOrigin builds a response whose Request carries the given Origin,
// mimicking what http.Client.Do attaches.
func respWithOrigin(origin string) *http.Response {
	req, _ := http.NewRequest("GET", "http://upstream/", nil)
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	return &http.Response{Header: make(http.Header), Request: req}
}

func TestApplyCORSAllowList(t *testing.T) {
	s := &Session{opts: Options{CORSOrigins: []string{"https://app.example.com"}}}

	// Allowed origin is reflected verbatim with Vary: Origin.
	resp := respWithOrigin("https://app.example.com")
	s.applyCORS(resp)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("ACAO = %q, want reflected origin", got)
	}
	if got := resp.Header.Get("Vary"); got != "Origin" {
		t.Fatalf("Vary = %q, want Origin", got)
	}

	// Disallowed origin gets no CORS header (and never a wildcard).
	resp = respWithOrigin("https://evil.example.com")
	s.applyCORS(resp)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("ACAO = %q, want empty for a disallowed origin", got)
	}

	// No Origin header at all → nothing injected.
	resp = respWithOrigin("")
	s.applyCORS(resp)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("ACAO = %q, want empty when no Origin present", got)
	}
}

func TestApplyCORSAllowListPrecedesWildcard(t *testing.T) {
	// Both set: the allow-list wins, so a non-matching origin is NOT wildcarded.
	s := &Session{opts: Options{PreventCORS: true, CORSOrigins: []string{"https://app.example.com"}}}
	resp := respWithOrigin("https://evil.example.com")
	s.applyCORS(resp)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("ACAO = %q, want empty — allow-list must take precedence over the wildcard", got)
	}
}

func TestApplyCORSWildcardFallback(t *testing.T) {
	s := &Session{opts: Options{PreventCORS: true}}
	resp := respWithOrigin("https://whoever.example.com")
	s.applyCORS(resp)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("ACAO = %q, want * from PreventCORS", got)
	}
}

func TestApplyCORSStarEntryReflects(t *testing.T) {
	// A "*" entry in the allow-list reflects the actual origin (usable with
	// credentials), not the literal "*".
	s := &Session{opts: Options{CORSOrigins: []string{"*"}}}
	resp := respWithOrigin("https://client.example.com")
	s.applyCORS(resp)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "https://client.example.com" {
		t.Fatalf("ACAO = %q, want reflected origin for * entry", got)
	}
	if got := resp.Header.Get("Vary"); got != "Origin" {
		t.Fatalf("Vary = %q, want Origin", got)
	}
}
