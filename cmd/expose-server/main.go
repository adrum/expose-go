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
		addr        = flag.String("addr", ":8080", "address to listen on")
		hostname    = flag.String("hostname", "localhost", "public hostname for tunnels (admin lives on this host; tunnels on subdomains)")
		validate    = flag.Bool("validate-tokens", false, "require a known authToken on the dial query (otherwise accept all connections as anonymous)")
		seedToken   = flag.String("seed-token", "", "if set with -validate-tokens, seed a single user with this token having all flags enabled")
		seedUserID  = flag.Int("seed-user-id", 1, "id assigned to the seeded user")
		maxConns    = flag.Int("max-connections-per-user", 0, "per-user active connection cap (0 = unlimited)")
		reservedRaw = flag.String("reserved-subdomains", "", "comma-separated subdomains that clients cannot claim")
	)
	flag.Parse()

	registry := server.NewRegistry()
	logger := log.New(os.Stderr, "[expose-server] ", log.LstdFlags)

	var users server.UserStore
	if *validate {
		store := server.NewMemoryUserStore()
		if *seedToken != "" {
			store.Add(&server.User{
				ID:                   *seedUserID,
				Name:                 "seed",
				Token:                *seedToken,
				CanSpecifySubdomains: true,
				CanSpecifyDomains:    true,
				CanShareTCPPorts:     true,
				MaxConnections:       *maxConns,
			})
			fmt.Printf("seeded user id=%d token=%s\n", *seedUserID, *seedToken)
		}
		users = store
	}

	var reserved []string
	if *reservedRaw != "" {
		for _, s := range strings.Split(*reservedRaw, ",") {
			if s = strings.TrimSpace(s); s != "" {
				reserved = append(reserved, s)
			}
		}
	}

	adminMux := http.NewServeMux()
	admin.Mount(adminMux, admin.NewFakeDataSource(*hostname))

	control := server.ControlHandler(server.ControlOptions{
		Hostname:           *hostname,
		WelcomeMessage:     "Thank you for using expose.",
		Registry:           registry,
		ValidateAuthTokens: *validate,
		Users:              users,
		ReservedSubdomains: reserved,
		Logger:             logger,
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
