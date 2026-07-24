package client

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
)

// Client-side access control mirroring the PHP client's --basicAuth and
// --magic-auth. Both gate public requests before they reach the upstream:
// the origin never sees the challenge, and unauthenticated visitors get a
// synthetic response the client writes back over the proxy WS.

const (
	magicCookieName     = "expose_magic_auth"
	magicLoginPath      = "/__expose_magic_login"
	magicCookieLifetime = 7 * 24 * time.Hour
)

// authResponse returns a synthetic response to send back to the visitor when a
// request fails basic-auth or magic-auth, or nil when the request may proceed
// to the upstream. Basic auth is checked first (cheaper, header-only); magic
// auth may read the request body for a login-form submission.
func (s *Session) authResponse(r *http.Request) *http.Response {
	if resp := s.basicAuthResponse(r); resp != nil {
		return resp
	}
	return s.magicAuthResponse(r)
}

// basicAuthResponse enforces HTTP Basic authentication when opts.BasicAuth is
// set ("username:password"). It returns a 401 challenge when the Authorization
// header is missing or does not match, and nil when the request is authorized
// or basic auth is disabled.
func (s *Session) basicAuthResponse(r *http.Request) *http.Response {
	if s.opts.BasicAuth == "" {
		return nil
	}
	const prefix = "Basic "
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, prefix) {
		if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):])); err == nil {
			if hmac.Equal(dec, []byte(s.opts.BasicAuth)) {
				return nil
			}
		}
	}
	resp := textResponse(http.StatusUnauthorized, "Unauthorized")
	resp.Header.Set("WWW-Authenticate", "Basic realm=Expose")
	return resp
}

// magicAuthResponse enforces the email login gate when opts.MagicAuth is on.
// It handles the login-form POST, admits requests carrying a valid signed
// cookie, and otherwise serves the login form.
func (s *Session) magicAuthResponse(r *http.Request) *http.Response {
	if !s.opts.MagicAuth {
		return nil
	}
	if r.Method == http.MethodPost && r.URL.Path == magicLoginPath {
		return s.handleMagicLogin(r)
	}
	if s.hasValidMagicCookie(r) {
		return nil
	}
	return s.magicLoginForm("", r.URL.RequestURI())
}

// handleMagicLogin validates a submitted email against the allow-list and,
// on success, issues a signed cookie and redirects back to the originally
// requested URL. On failure it re-renders the form with an error.
func (s *Session) handleMagicLogin(r *http.Request) *http.Response {
	_ = r.ParseForm()
	email := strings.TrimSpace(r.PostFormValue("email"))
	redirect := r.PostFormValue("redirect_url")
	if redirect == "" {
		redirect = "/"
	}
	if !validEmail(email) {
		return s.magicLoginForm("Please enter a valid email address.", redirect)
	}
	if !s.emailAllowed(email) {
		return s.magicLoginForm("This email address is not authorized to access this site.", redirect)
	}
	resp := textResponse(http.StatusFound, "")
	resp.Header.Set("Location", redirect)
	resp.Header.Set("Set-Cookie", magicCookieName+"="+s.magicCookieValue(email, time.Now().Unix())+
		"; Path=/; Max-Age="+strconv.Itoa(int(magicCookieLifetime.Seconds()))+"; HttpOnly; SameSite=Lax")
	return resp
}

// emailAllowed reports whether email matches opts.MagicAuthPatterns. An empty
// pattern list admits any valid email. A pattern beginning with "@" matches
// any address on that domain; otherwise the whole address must match exactly.
// Comparison is case-insensitive, mirroring the PHP client.
func (s *Session) emailAllowed(email string) bool {
	if len(s.opts.MagicAuthPatterns) == 0 {
		return true
	}
	email = strings.ToLower(email)
	for _, pattern := range s.opts.MagicAuthPatterns {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if pattern == "" {
			continue
		}
		if strings.HasPrefix(pattern, "@") {
			if strings.HasSuffix(email, pattern) {
				return true
			}
		} else if email == pattern {
			return true
		}
	}
	return false
}

// magicCookieValue builds the signed cookie: base64("email|ts|hmac") where the
// HMAC covers "email|ts" under MagicAuthSecret. Byte-compatible with the PHP
// client so a cookie set by either validates against the other.
func (s *Session) magicCookieValue(email string, ts int64) string {
	payload := email + "|" + strconv.FormatInt(ts, 10)
	sig := hmac.New(sha256.New, []byte(s.opts.MagicAuthSecret))
	sig.Write([]byte(payload))
	signed := payload + "|" + hex.EncodeToString(sig.Sum(nil))
	return base64.StdEncoding.EncodeToString([]byte(signed))
}

// hasValidMagicCookie reports whether the request carries a magic-auth cookie
// with a valid signature that has not expired.
func (s *Session) hasValidMagicCookie(r *http.Request) bool {
	c, err := r.Cookie(magicCookieName)
	if err != nil {
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(c.Value)
	if err != nil {
		return false
	}
	parts := strings.Split(string(decoded), "|")
	if len(parts) != 3 {
		return false
	}
	email, tsStr, gotSig := parts[0], parts[1], parts[2]
	want := hmac.New(sha256.New, []byte(s.opts.MagicAuthSecret))
	want.Write([]byte(email + "|" + tsStr))
	if !hmac.Equal([]byte(hex.EncodeToString(want.Sum(nil))), []byte(gotSig)) {
		return false
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return false
	}
	return time.Since(time.Unix(ts, 0)) <= magicCookieLifetime
}

// validEmail reports whether s is a bare, syntactically valid email address
// (no display name), matching PHP's FILTER_VALIDATE_EMAIL closely enough for
// the gate.
func validEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && strings.Contains(s, ".")
}

// textResponse builds a minimal text/plain synthetic response.
func textResponse(status int, body string) *http.Response {
	resp := &http.Response{
		StatusCode: status,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	return resp
}

// magicLoginForm renders the email login page as a 401 response, optionally
// surfacing an error message and preserving the post-login redirect target.
func (s *Session) magicLoginForm(errMsg, redirect string) *http.Response {
	var buf strings.Builder
	_ = magicLoginTemplate.Execute(&buf, struct {
		Error       string
		RedirectURL string
	}{Error: errMsg, RedirectURL: redirect})
	resp := &http.Response{
		StatusCode: http.StatusUnauthorized,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(buf.String())),
	}
	resp.Header.Set("Content-Type", "text/html; charset=UTF-8")
	return resp
}

// magicLoginTemplate is the email-gate login page, mirroring the PHP client's
// resources/views/client/magic_login.blade.php.
var magicLoginTemplate = template.Must(template.New("magic_login").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Required - Expose</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background-color: #f4f4f5; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
        .container { background: #ffffff; border-radius: 12px; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); padding: 40px; max-width: 420px; width: 100%; border: 1px solid #e4e4e7; }
        h1 { font-size: 20px; font-weight: 600; color: #18181b; margin-bottom: 8px; }
        .description { color: #52525b; margin-bottom: 24px; font-size: 14px; line-height: 1.5; }
        .error { background: #fef2f2; color: #991b1b; padding: 12px 16px; border-radius: 8px; margin-bottom: 20px; font-size: 14px; border: 1px solid #fecaca; }
        label { display: block; font-size: 14px; font-weight: 500; color: #3f3f46; margin-bottom: 8px; }
        input[type="email"] { width: 100%; padding: 12px 16px; border: 1px solid #d4d4d8; border-radius: 8px; font-size: 15px; color: #18181b; }
        input[type="email"]:focus { outline: none; border-color: #DE4E78; box-shadow: 0 0 0 3px rgba(222,78,120,0.15); }
        button { width: 100%; padding: 12px 16px; background: #DE4E78; color: white; border: none; border-radius: 8px; font-size: 15px; font-weight: 500; cursor: pointer; margin-top: 16px; }
        button:hover { background: #c43d65; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Access Required</h1>
        <p class="description">Enter your email address to continue to this site.</p>
        {{if .Error}}<div class="error">{{.Error}}</div>{{end}}
        <form method="POST" action="/__expose_magic_login">
            <label for="email">Email Address</label>
            <input type="email" id="email" name="email" placeholder="you@example.com" required autofocus>
            <input type="hidden" name="redirect_url" value="{{.RedirectURL}}">
            <button type="submit">Continue</button>
        </form>
    </div>
</body>
</html>`))
