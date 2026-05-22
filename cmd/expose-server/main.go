// Command expose-server is the tunnel server — it accepts control-channel
// WebSocket connections from expose clients and proxies public HTTP/TCP
// traffic through them to the clients' local upstreams.
//
// At the moment HTTP tunnelling and the admin dashboard surface are wired
// up; TCP port sharing is pending. See docs/protocol.md.
package main

import (
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"github.com/adrum/expose-go/internal/admin"
	"github.com/adrum/expose-go/internal/server"
	"github.com/adrum/expose-go/internal/sqlstore"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "expose-server:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr        = flag.String("addr", ":8080", "address to listen on")
		hostname    = flag.String("hostname", "localhost", "public hostname for tunnels (admin lives on this host; tunnels on subdomains)")
		dbPath      = flag.String("db", "expose-server.db", "SQLite database file; use \":memory:\" for ephemeral storage")
		validate    = flag.Bool("validate-tokens", false, "require a known authToken on the dial query (otherwise accept all connections as anonymous)")
		seedToken   = flag.String("seed-token", "", "if set, ensure a user with this token exists with all flags enabled (idempotent across restarts)")
		seedName    = flag.String("seed-name", "seed", "display name for the seeded user")
		maxConns    = flag.Int("seed-max-connections", 0, "per-user active connection cap for the seeded user (0 = unlimited)")
		reservedRaw = flag.String("reserved-subdomains", "", "comma-separated subdomains that clients cannot claim")
		adminUser   = flag.String("admin-user", "", "if set with -admin-pass, require HTTP Basic auth on the admin dashboard")
		adminPass   = flag.String("admin-pass", "", "see -admin-user")
	)
	flag.Parse()

	store, err := sqlstore.Open(*dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	if *seedToken != "" {
		if _, err := store.FindByToken(*seedToken); errors.Is(err, server.ErrUserNotFound) {
			id, err := store.AddUser(&server.User{
				Name:                 *seedName,
				Token:                *seedToken,
				CanSpecifySubdomains: true,
				CanSpecifyDomains:    true,
				CanShareTCPPorts:     true,
				MaxConnections:       *maxConns,
			})
			if err != nil {
				return fmt.Errorf("seed user: %w", err)
			}
			fmt.Printf("seeded user id=%d token=%s\n", id, *seedToken)
		}
	}

	registry := server.NewRegistry()
	logger := log.New(os.Stderr, "[expose-server] ", log.LstdFlags)

	var reserved []string
	for _, s := range strings.Split(*reservedRaw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			reserved = append(reserved, s)
		}
	}

	settings := []admin.Setting{
		{Label: "Hostname", Value: *hostname},
		{Label: "Validate auth tokens", Value: fmt.Sprintf("%v", *validate)},
		{Label: "Reserved subdomains", Value: strings.Join(reserved, ", ")},
		{Label: "Database", Value: *dbPath},
	}
	adminMux := http.NewServeMux()
	admin.Mount(adminMux, newAdminDataSource(registry, store, *hostname, settings))
	var adminHandler http.Handler = adminMux
	if *adminUser != "" && *adminPass != "" {
		adminHandler = basicAuth(adminMux, *adminUser, *adminPass)
		fmt.Printf("admin dashboard protected by HTTP Basic (-admin-user=%s)\n", *adminUser)
	}

	control := server.ControlHandler(server.ControlOptions{
		Hostname:           *hostname,
		WelcomeMessage:     "Thank you for using expose.",
		Registry:           registry,
		ValidateAuthTokens: *validate,
		Users:              store,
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
			adminHandler.ServeHTTP(w, r)
			return
		}
		tunnel.ServeHTTP(w, r)
	}))

	fmt.Printf("expose-server %s — listening on %s (admin host: %s, db: %s, validate-tokens: %v)\n",
		Version, *addr, *hostname, *dbPath, *validate)
	return http.ListenAndServe(*addr, root)
}

// basicAuth wraps h with HTTP Basic authentication. Constant-time
// comparison resists trivial timing oracles; the realm is fixed so the
// browser keeps prompts grouped.
func basicAuth(h http.Handler, wantUser, wantPass string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(u), []byte(wantUser)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(p), []byte(wantPass)) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="expose-server admin"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		h.ServeHTTP(w, r)
	})
}

func stripPort(host string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		return host[:i]
	}
	return host
}
