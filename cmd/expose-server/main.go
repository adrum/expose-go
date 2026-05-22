// Command expose-server is the tunnel server — it accepts control-channel
// WebSocket connections from expose clients and proxies public HTTP/TCP
// traffic through them to the clients' local upstreams.
//
// At the moment HTTP tunnelling and the admin dashboard surface are wired
// up; TCP port sharing and auth-token validation are pending. See
// docs/protocol.md.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/adrum/expose-go/internal/admin"
	"github.com/adrum/expose-go/internal/server"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	var (
		addr     = flag.String("addr", ":8080", "address to listen on")
		hostname = flag.String("hostname", "localhost", "public hostname for tunnels (admin lives on this host; tunnels on subdomains)")
	)
	flag.Parse()

	registry := server.NewRegistry()
	logger := log.New(os.Stderr, "[expose-server] ", log.LstdFlags)

	adminMux := http.NewServeMux()
	admin.Mount(adminMux, admin.NewFakeDataSource(*hostname))

	control := server.ControlHandler(server.ControlOptions{
		Hostname:       *hostname,
		WelcomeMessage: "Thank you for using expose.",
		Registry:       registry,
		Logger:         logger,
	})
	tunnel := server.TunnelHandler(server.TunnelOptions{
		Registry: registry,
		Hostname: *hostname,
		Logger:   logger,
	})

	root := http.NewServeMux()
	// Control endpoint is reachable on any host (gated by the
	// X-Expose-Control header inside the handler).
	root.Handle("GET /expose/control", control)
	// Everything else is dispatched by Host header: requests landing on the
	// configured hostname hit the admin dashboard; everything else is
	// public tunnel traffic.
	root.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stripPort(r.Host) == *hostname {
			adminMux.ServeHTTP(w, r)
			return
		}
		tunnel.ServeHTTP(w, r)
	}))

	fmt.Printf("expose-server %s — listening on %s (admin host: %s)\n", Version, *addr, *hostname)
	if err := http.ListenAndServe(*addr, root); err != nil {
		log.Fatal(err)
	}
}

func stripPort(host string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		return host[:i]
	}
	return host
}
