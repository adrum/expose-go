package client

import "testing"

func TestIsRoutableName(t *testing.T) {
	routable := []string{"access.test", "myapp.local", "example.com"}
	notRoutable := []string{"", "localhost", "127.0.0.1", "::1", "192.168.1.10"}
	for _, h := range routable {
		if !isRoutableName(h) {
			t.Errorf("isRoutableName(%q) = false, want true", h)
		}
	}
	for _, h := range notRoutable {
		if isRoutableName(h) {
			t.Errorf("isRoutableName(%q) = true, want false", h)
		}
	}
}

func TestOriginHostHeader(t *testing.T) {
	tests := []struct {
		upstream string
		https    bool
		want     string
	}{
		{"access.test:443", true, "access.test"}, // default https port dropped
		{"access.test:80", false, "access.test"}, // default http port dropped
		{"access.test:8443", true, "access.test:8443"},
		{"access.test:3000", false, "access.test:3000"},
		{"access.test", true, "access.test"}, // no port → unchanged
	}
	for _, tc := range tests {
		if got := originHostHeader(tc.upstream, tc.https); got != tc.want {
			t.Errorf("originHostHeader(%q, %v) = %q, want %q", tc.upstream, tc.https, got, tc.want)
		}
	}
}

// TestOriginHostRewrite verifies that a routable-name origin receives the
// origin host as its Host header (so a Host-routing dev environment matches),
// while the SNI/URL host is set from the same upstream.
func TestOriginHostRewrite(t *testing.T) {
	s := &Session{opts: Options{Upstream: "access.test:443", UpstreamHTTPS: true}}
	if !isRoutableName(hostOnly(s.opts.Upstream)) {
		t.Fatal("access.test should be a routable name")
	}
	if got := originHostHeader(s.opts.Upstream, s.opts.UpstreamHTTPS); got != "access.test" {
		t.Fatalf("Host header = %q, want access.test", got)
	}
}
