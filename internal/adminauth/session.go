package adminauth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// sessionPayload is what we serialize into the session cookie. ExpiresAt is
// a unix timestamp so the JSON is stable across time-zone changes.
type sessionPayload struct {
	Email     string `json:"email"`
	ExpiresAt int64  `json:"exp"`
}

// signSession produces a cookie value of the form
// "<base64(json-payload)>.<base64(hmac)>". The HMAC covers the JSON bytes
// (not the base64 form) so verification can re-encode deterministically.
func signSession(key []byte, p sessionPayload) (string, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	sig := mac.Sum(nil)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(body) + "." + enc.EncodeToString(sig), nil
}

// verifySession parses a cookie value produced by signSession, checks the
// HMAC, and returns the payload. ErrSessionInvalid is returned for any
// tamper / decode / expiry failure so callers do not have to distinguish.
var ErrSessionInvalid = errors.New("adminauth: session invalid")

func verifySession(key []byte, value string) (sessionPayload, error) {
	enc := base64.RawURLEncoding
	dot := -1
	for i := 0; i < len(value); i++ {
		if value[i] == '.' {
			dot = i
			break
		}
	}
	if dot < 0 {
		return sessionPayload{}, ErrSessionInvalid
	}
	body, err := enc.DecodeString(value[:dot])
	if err != nil {
		return sessionPayload{}, ErrSessionInvalid
	}
	sig, err := enc.DecodeString(value[dot+1:])
	if err != nil {
		return sessionPayload{}, ErrSessionInvalid
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return sessionPayload{}, ErrSessionInvalid
	}
	var p sessionPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return sessionPayload{}, ErrSessionInvalid
	}
	if p.ExpiresAt <= time.Now().Unix() {
		return sessionPayload{}, ErrSessionInvalid
	}
	return p, nil
}

// setSessionCookie writes the signed session cookie to w. Path is "/" so
// the cookie covers every admin route. Secure is set when the request was
// served over TLS so the browser will not transmit the cookie over http.
func setSessionCookie(w http.ResponseWriter, r *http.Request, name, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		Expires:  time.Now().Add(ttl),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
}

func clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
	})
}

// isSecureRequest reports whether the request was served over TLS — either
// directly (r.TLS) or via a reverse proxy that set X-Forwarded-Proto. The
// proxy-aware case is essential when expose-server sits behind nginx,
// Caddy, Cloudflare, etc., where r.TLS is always nil but the user-facing
// connection is HTTPS.
func isSecureRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// safeReturnTo bounds redirect targets to relative paths so an open
// redirect cannot be crafted via the `next` parameter.
func safeReturnTo(next string) string {
	if next == "" {
		return "/"
	}
	if len(next) > 0 && next[0] == '/' && (len(next) < 2 || next[1] != '/') {
		return next
	}
	return "/"
}

// stateValue couples the OAuth state CSRF token with the return-to URL.
// The signed form survives the user-agent round trip, so we do not need a
// server-side store of pending logins.
type stateValue struct {
	Nonce string `json:"n"`
	Next  string `json:"r"`
}

func signState(key []byte, sv stateValue) (string, error) {
	body, err := json.Marshal(sv)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(body) + "." + enc.EncodeToString(mac.Sum(nil)), nil
}

func verifyState(key []byte, value string) (stateValue, error) {
	enc := base64.RawURLEncoding
	dot := -1
	for i := 0; i < len(value); i++ {
		if value[i] == '.' {
			dot = i
			break
		}
	}
	if dot < 0 {
		return stateValue{}, fmt.Errorf("adminauth: malformed state")
	}
	body, err := enc.DecodeString(value[:dot])
	if err != nil {
		return stateValue{}, fmt.Errorf("adminauth: state payload: %w", err)
	}
	sig, err := enc.DecodeString(value[dot+1:])
	if err != nil {
		return stateValue{}, fmt.Errorf("adminauth: state signature: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(body)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return stateValue{}, fmt.Errorf("adminauth: state signature mismatch")
	}
	var sv stateValue
	if err := json.Unmarshal(body, &sv); err != nil {
		return stateValue{}, fmt.Errorf("adminauth: state json: %w", err)
	}
	return sv, nil
}
