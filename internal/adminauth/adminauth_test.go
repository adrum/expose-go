package adminauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBasicAuthAcceptsCorrectCreds(t *testing.T) {
	h := BasicAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}), "alice", "s3cret", "")

	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.SetBasicAuth("alice", "s3cret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusTeapot {
		t.Fatalf("status = %d", res.StatusCode)
	}
}

func TestBasicAuthRejectsWrongPass(t *testing.T) {
	h := BasicAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("inner handler should not run")
	}), "alice", "s3cret", "")
	srv := httptest.NewServer(h)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL, nil)
	req.SetBasicAuth("alice", "wrong")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if !strings.HasPrefix(res.Header.Get("WWW-Authenticate"), `Basic realm="`) {
		t.Errorf("WWW-Authenticate missing realm: %q", res.Header.Get("WWW-Authenticate"))
	}
}

func TestSessionRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	in := sessionPayload{Email: "alice@example.com", ExpiresAt: time.Now().Add(time.Hour).Unix()}
	value, err := signSession(key, in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := verifySession(key, value)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if out.Email != in.Email || out.ExpiresAt != in.ExpiresAt {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestSessionRejectsTamper(t *testing.T) {
	key := make([]byte, 32)
	value, _ := signSession(key, sessionPayload{Email: "x", ExpiresAt: time.Now().Add(time.Hour).Unix()})
	// Flip a character in the payload (before the '.').
	dot := strings.IndexByte(value, '.')
	if dot <= 0 {
		t.Fatal("no dot")
	}
	tampered := "A" + value[1:dot] + value[dot:]
	if _, err := verifySession(key, tampered); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid, got %v", err)
	}
}

func TestSessionRejectsExpired(t *testing.T) {
	key := make([]byte, 32)
	value, _ := signSession(key, sessionPayload{Email: "x", ExpiresAt: time.Now().Add(-time.Minute).Unix()})
	if _, err := verifySession(key, value); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid for expired, got %v", err)
	}
}

func TestSessionRejectsWrongKey(t *testing.T) {
	keyA := make([]byte, 32)
	for i := range keyA {
		keyA[i] = byte(i)
	}
	keyB := make([]byte, 32)
	for i := range keyB {
		keyB[i] = byte(255 - i)
	}
	value, _ := signSession(keyA, sessionPayload{Email: "x", ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if _, err := verifySession(keyB, value); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid across keys, got %v", err)
	}
}

func TestSafeReturnToBlocksOpenRedirect(t *testing.T) {
	cases := map[string]string{
		"":                "/",
		"/users":          "/users",
		"/users?x=1":      "/users?x=1",
		"//evil.example":  "/", // protocol-relative URL — blocked
		"https://evil":    "/",
		"javascript:foo":  "/",
		"foo.example.com": "/",
	}
	for in, want := range cases {
		if got := safeReturnTo(in); got != want {
			t.Errorf("safeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStateRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	in := stateValue{Nonce: "abc", Next: "/users?page=2"}
	value, err := signState(key, in)
	if err != nil {
		t.Fatal(err)
	}
	out, err := verifyState(key, value)
	if err != nil {
		t.Fatal(err)
	}
	if out != in {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestIsSecureRequestHonorsXForwardedProto(t *testing.T) {
	plain, _ := http.NewRequest("GET", "http://example.com/", nil)
	if isSecureRequest(plain) {
		t.Error("plain HTTP should not be considered secure")
	}

	forwarded, _ := http.NewRequest("GET", "http://example.com/", nil)
	forwarded.Header.Set("X-Forwarded-Proto", "https")
	if !isSecureRequest(forwarded) {
		t.Error("X-Forwarded-Proto: https should mark request as secure")
	}

	forwardedHTTP, _ := http.NewRequest("GET", "http://example.com/", nil)
	forwardedHTTP.Header.Set("X-Forwarded-Proto", "http")
	if isSecureRequest(forwardedHTTP) {
		t.Error("X-Forwarded-Proto: http should not mark request as secure")
	}
}

func TestOIDCNewRejectsMissingFields(t *testing.T) {
	cases := []OIDCOptions{
		{},
		{IssuerURL: "https://x"},
		{IssuerURL: "https://x", ClientID: "c"},
	}
	for _, c := range cases {
		if _, err := NewOIDC(t.Context(), c); err == nil {
			t.Errorf("expected error for %+v", c)
		}
	}
}
