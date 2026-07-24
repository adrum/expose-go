package client

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestBasicAuthResponse(t *testing.T) {
	s := &Session{opts: Options{BasicAuth: "alice:s3cret"}}

	tests := []struct {
		name       string
		authHeader string
		wantNil    bool
	}{
		{"correct credentials", basicAuthHeader("alice", "s3cret"), true},
		{"wrong password", basicAuthHeader("alice", "nope"), false},
		{"wrong user", basicAuthHeader("bob", "s3cret"), false},
		{"missing header", "", false},
		{"garbage header", "Basic not-base64!!", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := http.NewRequest("GET", "http://x/", nil)
			if tc.authHeader != "" {
				r.Header.Set("Authorization", tc.authHeader)
			}
			resp := s.basicAuthResponse(r)
			if tc.wantNil {
				if resp != nil {
					t.Fatalf("expected nil (authorized), got %d", resp.StatusCode)
				}
				return
			}
			if resp == nil {
				t.Fatal("expected a 401 challenge, got nil")
			}
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			if got := resp.Header.Get("WWW-Authenticate"); got != "Basic realm=Expose" {
				t.Fatalf("WWW-Authenticate = %q", got)
			}
		})
	}
}

func TestBasicAuthDisabledWhenEmpty(t *testing.T) {
	s := &Session{opts: Options{}}
	r, _ := http.NewRequest("GET", "http://x/", nil)
	if resp := s.basicAuthResponse(r); resp != nil {
		t.Fatalf("basic auth should be off when unconfigured, got %d", resp.StatusCode)
	}
}

func TestMagicCookieRoundTrip(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "topsecret"}}

	cookie := s.magicCookieValue("user@example.com", time.Now().Unix())
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.AddCookie(&http.Cookie{Name: magicCookieName, Value: cookie})
	if !s.hasValidMagicCookie(r) {
		t.Fatal("freshly signed cookie should validate")
	}
}

func TestMagicCookieRejectsTamperedSignature(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "topsecret"}}

	// Re-sign the same payload under a different secret: valid structure,
	// wrong signature.
	forger := &Session{opts: Options{MagicAuthSecret: "different"}}
	cookie := forger.magicCookieValue("user@example.com", time.Now().Unix())
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.AddCookie(&http.Cookie{Name: magicCookieName, Value: cookie})
	if s.hasValidMagicCookie(r) {
		t.Fatal("cookie signed with a different secret must not validate")
	}
}

func TestMagicCookieRejectsExpired(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "topsecret"}}

	old := time.Now().Add(-magicCookieLifetime - time.Hour).Unix()
	cookie := s.magicCookieValue("user@example.com", old)
	r, _ := http.NewRequest("GET", "http://x/", nil)
	r.AddCookie(&http.Cookie{Name: magicCookieName, Value: cookie})
	if s.hasValidMagicCookie(r) {
		t.Fatal("expired cookie must not validate")
	}
}

func TestMagicCookieRejectsGarbage(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "topsecret"}}
	for _, val := range []string{"", "not-base64!!", base64.StdEncoding.EncodeToString([]byte("only|two"))} {
		r, _ := http.NewRequest("GET", "http://x/", nil)
		r.AddCookie(&http.Cookie{Name: magicCookieName, Value: val})
		if s.hasValidMagicCookie(r) {
			t.Fatalf("garbage cookie %q must not validate", val)
		}
	}
}

func TestEmailAllowed(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		email    string
		want     bool
	}{
		{"empty list allows any", nil, "anyone@wherever.com", true},
		{"exact match", []string{"me@example.com"}, "me@example.com", true},
		{"exact match case-insensitive", []string{"Me@Example.com"}, "me@example.com", true},
		{"exact mismatch", []string{"me@example.com"}, "you@example.com", false},
		{"domain match", []string{"@company.com"}, "dev@company.com", true},
		{"domain mismatch", []string{"@company.com"}, "dev@other.com", false},
		{"one of several", []string{"@a.com", "b@b.com"}, "b@b.com", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{opts: Options{MagicAuthPatterns: tc.patterns}}
			if got := s.emailAllowed(tc.email); got != tc.want {
				t.Fatalf("emailAllowed(%q) = %v, want %v", tc.email, got, tc.want)
			}
		})
	}
}

func TestValidEmail(t *testing.T) {
	valid := []string{"a@b.com", "first.last@sub.example.org"}
	invalid := []string{"", "notanemail", "no@domain", "Name <a@b.com>", "a@b@c.com"}
	for _, e := range valid {
		if !validEmail(e) {
			t.Errorf("validEmail(%q) = false, want true", e)
		}
	}
	for _, e := range invalid {
		if validEmail(e) {
			t.Errorf("validEmail(%q) = true, want false", e)
		}
	}
}

func TestMagicAuthServesLoginForm(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "k"}}
	r, _ := http.NewRequest("GET", "http://x/dashboard?tab=1", nil)
	resp := s.magicAuthResponse(r)
	if resp == nil {
		t.Fatal("expected login form response for uncredentialed request")
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), magicLoginPath) {
		t.Fatal("login form should post to the magic login path")
	}
	// The originally requested URL is preserved for post-login redirect.
	if !strings.Contains(string(body), "/dashboard?tab=1") {
		t.Fatalf("redirect target not embedded in form: %s", body)
	}
}

func TestMagicAuthLoginSuccessSetsCookieAndRedirects(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "k", MagicAuthPatterns: []string{"@example.com"}}}
	form := "email=dev@example.com&redirect_url=%2Fhome"
	r, _ := http.NewRequest("POST", "http://x"+magicLoginPath, strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp := s.magicAuthResponse(r)
	if resp == nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 redirect on successful login, got %v", resp)
	}
	if loc := resp.Header.Get("Location"); loc != "/home" {
		t.Fatalf("Location = %q, want /home", loc)
	}
	sc := resp.Header.Get("Set-Cookie")
	if !strings.Contains(sc, magicCookieName+"=") || !strings.Contains(sc, "HttpOnly") {
		t.Fatalf("Set-Cookie missing or not hardened: %q", sc)
	}
}

func TestMagicAuthLoginRejectsUnauthorizedEmail(t *testing.T) {
	s := &Session{opts: Options{MagicAuth: true, MagicAuthSecret: "k", MagicAuthPatterns: []string{"@example.com"}}}
	form := "email=intruder@evil.com&redirect_url=%2F"
	r, _ := http.NewRequest("POST", "http://x"+magicLoginPath, strings.NewReader(form))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp := s.magicAuthResponse(r)
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthorized email, got %v", resp)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("no cookie should be set for a rejected email")
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "not authorized") {
		t.Fatalf("expected authorization error message, got: %s", body)
	}
}
