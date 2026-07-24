package client

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestDNSServerAddr(t *testing.T) {
	tests := map[string]string{
		"127.0.0.1":       "127.0.0.1:53",       // bare host → default port
		"127.0.0.1:65053": "127.0.0.1:65053",    // Butler's embedded resolver, verbatim
		"dns.example.com": "dns.example.com:53", // named host → default port
		"::1":             "[::1]:53",           // bare IPv6 → default port, bracketed
		"[::1]:65053":     "[::1]:65053",        // IPv6 with port, verbatim
	}
	for in, want := range tests {
		if got := dnsServerAddr(in); got != want {
			t.Errorf("dnsServerAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNewResolverEmptyIsSystem(t *testing.T) {
	if NewResolver("") != nil {
		t.Fatal("empty server should yield the system resolver (nil)")
	}
	if NewResolver("127.0.0.1:65053") == nil {
		t.Fatal("a configured server should yield a custom resolver")
	}
}

// TestNewResolverHonorsPort proves the resolver dials the exact host:port it
// was given (not :53). It starts a UDP listener on an ephemeral port, points
// NewResolver at that address, and asserts a DNS query datagram actually
// arrives there. Regression guard for Butler's 127.0.0.1:65053.
func TestNewResolverHonorsPort(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	arrived := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 512)
		if n, _, err := pc.ReadFrom(buf); err == nil && n > 0 {
			select {
			case arrived <- struct{}{}:
			default:
			}
		}
	}()

	resolver := NewResolver(pc.LocalAddr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		// Never resolves (our listener sends no reply); it exists only to make
		// the resolver emit a query to the configured address.
		_, _ = resolver.LookupHost(ctx, "site.test")
	}()

	select {
	case <-arrived:
		// A query reached our custom port — the host:port was honored.
	case <-time.After(3 * time.Second):
		t.Fatal("resolver did not send a query to the configured host:port")
	}
}
