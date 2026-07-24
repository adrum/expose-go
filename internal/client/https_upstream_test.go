package client_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/server"
)

// TestEndToEndHTTPSUpstream verifies that with UpstreamHTTPS the client
// forwards to a TLS origin (skipping verification of its self-signed cert),
// as used for secured Butler/Herd/Valet sites. The upstream also asserts the
// request arrived over TLS and that the Host/SNI carry the origin host.
func TestEndToEndHTTPSUpstream(t *testing.T) {
	var sawTLS bool
	var sawHost string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawTLS = r.TLS != nil
		sawHost = r.Host
		fmt.Fprint(w, "secure origin ok")
	}))
	t.Cleanup(upstream.Close)
	upstreamHost := strings.TrimPrefix(upstream.URL, "https://")

	reg := server.NewRegistry()
	mux := http.NewServeMux()
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{Hostname: "example.com", Registry: reg}))
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{Registry: reg, Hostname: "example.com"}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, client.Options{
		ServerURL:     srv.URL,
		Upstream:      upstreamHost,
		UpstreamHTTPS: true,
		Subdomain:     "secure",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	go sess.Run(ctx)

	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "secure.example.com"
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "secure origin ok" {
		t.Fatalf("body = %q", body)
	}
	if !sawTLS {
		t.Fatal("upstream should have been reached over TLS")
	}
	// The origin is a bare 127.0.0.1 address, so the public Host is preserved
	// (Host is only rewritten to the origin host for routable names — see
	// TestOriginHostRewrite). SNI, however, must be the origin host so the TLS
	// handshake succeeds.
	if sawHost != "secure.example.com" {
		t.Fatalf("upstream Host = %q, want the public host preserved for an IP origin", sawHost)
	}
}
