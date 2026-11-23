// Command expose-server is the tunnel server — it accepts control-channel
// WebSocket connections from expose clients and proxies public HTTP/TCP
// traffic through them to the clients' local upstreams.
//
// At the moment HTTP tunnelling and the admin dashboard surface are wired
// up; TCP port sharing is pending. See docs/protocol.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/adrum/expose-go/internal/admin"
	"github.com/adrum/expose-go/internal/adminauth"
	"github.com/adrum/expose-go/internal/ratelimit"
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
		dbPath      = flag.String("db", "expose-server.db", "SQLite database file (use \":memory:\" for ephemeral storage), or a MySQL DSN prefixed with \"mysql://\" e.g. \"mysql://user:pass@tcp(host:3306)/expose\"")
		validate    = flag.Bool("validate-tokens", false, "require a known authToken on the dial query (otherwise accept all connections as anonymous)")
		seedToken   = flag.String("seed-token", "", "if set, ensure a user with this token exists with all flags enabled (idempotent across restarts)")
		seedName    = flag.String("seed-name", "seed", "display name for the seeded user")
		maxConns    = flag.Int("seed-max-connections", 0, "per-user active connection cap for the seeded user (0 = unlimited)")
		reservedRaw = flag.String("reserved-subdomains", "", "comma-separated subdomains that clients cannot claim")
		maxConnLen  = flag.Duration("max-connection-length", 0, "force-close authenticated tunnels after this duration (0 = unlimited)")
		allowTCP    = flag.Bool("allow-tcp", false, "allow type=tcp tunnels (clients still need can_share_tcp_ports)")
		tcpPortMin  = flag.Int("tcp-port-min", 50000, "low end (inclusive) of the TCP port range used to allocate shared_port")
		tcpPortMax  = flag.Int("tcp-port-max", 60000, "high end (inclusive) of the TCP port range used to allocate shared_port")
		logFormat   = flag.String("log-format", "text", "log output format: text or json")
		logLevel    = flag.String("log-level", "info", "minimum log level: debug, info, warn, error")
		// Rate limiting.
		publicRPS         = flag.Float64("public-rps", 0, "per-subdomain public-traffic rate limit in requests/second (0 = unlimited)")
		publicBurst       = flag.Int("public-burst", 0, "per-subdomain public-traffic burst size (0 = same as -public-rps)")
		authBurst         = flag.Int("auth-failure-burst", 10, "failed auth attempts allowed per source IP within -auth-failure-window before throttling (0 = unlimited)")
		authWindow        = flag.Duration("auth-failure-window", 5*time.Minute, "sliding window for -auth-failure-burst")
		keepalive         = flag.Duration("keepalive-interval", 30*time.Second, "ping authenticated control connections this often and drop them after 3 unanswered pings, keeping idle tunnels alive through proxies (0 = disabled)")
		trustForwardedFor = flag.Bool("trust-forwarded-for", false, "honor the X-Forwarded-For header when computing source IPs (only safe behind a trusted reverse proxy)")
		adminUser     = flag.String("admin-user", "", "if set with -admin-pass, require HTTP Basic auth on the admin dashboard")
		adminPass     = flag.String("admin-pass", "", "see -admin-user")
		oidcIssuer    = flag.String("oidc-issuer", "", "if set, protect the admin with OIDC against this provider's issuer URL")
		oidcClientID  = flag.String("oidc-client-id", "", "OIDC client id")
		oidcSecret    = flag.String("oidc-client-secret", "", "OIDC client secret (optional for public clients)")
		oidcRedirect  = flag.String("oidc-redirect-url", "", "Public URL of /auth/callback as the provider sees it")
		oidcEmailsRaw = flag.String("oidc-allowed-emails", "", "comma-separated allowlist of emails permitted to admin (empty = any authenticated user)")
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
	logger, err := newSlogLogger(*logFormat, *logLevel)
	if err != nil {
		return err
	}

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
		{Label: "Database", Value: sqlstore.RedactDSN(*dbPath)},
	}
	adminMux := http.NewServeMux()
	admin.Mount(adminMux, newAdminDataSource(registry, store, *hostname, settings))
	var adminHandler http.Handler = adminMux

	switch {
	case *oidcIssuer != "":
		var allowed []string
		for _, e := range strings.Split(*oidcEmailsRaw, ",") {
			if e = strings.TrimSpace(e); e != "" {
				allowed = append(allowed, e)
			}
		}
		discoverCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		oa, err := adminauth.NewOIDC(discoverCtx, adminauth.OIDCOptions{
			IssuerURL:     *oidcIssuer,
			ClientID:      *oidcClientID,
			ClientSecret:  *oidcSecret,
			RedirectURL:   *oidcRedirect,
			AllowedEmails: allowed,
		})
		cancel()
		if err != nil {
			return fmt.Errorf("oidc setup: %w", err)
		}
		oa.Mount(adminMux)
		adminHandler = oa.Middleware(adminMux)
		fmt.Printf("admin dashboard protected by OIDC (issuer=%s, %d allowed emails)\n", *oidcIssuer, len(allowed))
	case *adminUser != "" && *adminPass != "":
		adminHandler = adminauth.BasicAuth(adminMux, *adminUser, *adminPass, "expose-server admin")
		fmt.Printf("admin dashboard protected by HTTP Basic (-admin-user=%s)\n", *adminUser)
	}

	var authLimiter *ratelimit.FailureLimiter
	if *authBurst > 0 {
		authLimiter = ratelimit.NewFailureLimiter(*authBurst, *authWindow)
	}
	var publicLimiter *ratelimit.Limiter
	if *publicRPS > 0 {
		burst := *publicBurst
		if burst <= 0 {
			burst = int(*publicRPS)
			if burst < 1 {
				burst = 1
			}
		}
		publicLimiter = ratelimit.NewLimiter(*publicRPS, burst, 30*time.Minute)
	}

	control := server.ControlHandler(server.ControlOptions{
		Hostname:                *hostname,
		WelcomeMessage:          "Thank you for using expose.",
		Registry:                registry,
		ValidateAuthTokens:      *validate,
		Users:                   store,
		ReservedSubdomains:      reserved,
		MaximumConnectionLength: *maxConnLen,
		AllowTCPPortSharing:     *allowTCP,
		TCPPortRange:            [2]int{*tcpPortMin, *tcpPortMax},
		AuthFailureLimiter:      authLimiter,
		TrustForwardedFor:       *trustForwardedFor,
		KeepaliveInterval:       *keepalive,
		Logger:                  logger,
	})
	tunnel := server.TunnelHandler(server.TunnelOptions{
		Registry:       registry,
		Hostname:       *hostname,
		RequestLimiter: publicLimiter,
		Logger:         logger,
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

	// Process-lifetime context wired to SIGINT/SIGTERM so the rate-limiter
	// GC goroutines exit cleanly on shutdown and the HTTP server gets a
	// chance to Drain its in-flight handlers.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	const gcInterval = 5 * time.Minute
	if authLimiter != nil {
		go authLimiter.RunGC(ctx, gcInterval)
	}
	if publicLimiter != nil {
		go publicLimiter.RunGC(ctx, gcInterval)
	}

	srv := &http.Server{Addr: *addr, Handler: root}
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- srv.ListenAndServe()
	}()

	fmt.Printf("expose-server %s — listening on %s (admin host: %s, db: %s, validate-tokens: %v)\n",
		Version, *addr, *hostname, sqlstore.RedactDSN(*dbPath), *validate)

	select {
	case err := <-serveErr:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		// Graceful shutdown: stop accepting new connections, wait up to
		// 10s for in-flight handlers, then force-close anything still open.
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	}
}

// newSlogLogger constructs the server's structured logger. format is
// "text" (human-readable) or "json" (one JSON object per line, friendly
// for log shippers like Loki/Datadog). level is debug/info/warn/error.
func newSlogLogger(format, level string) (*slog.Logger, error) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "info", "":
		lvl = slog.LevelInfo
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("unknown -log-level %q (want debug|info|warn|error)", level)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	switch strings.ToLower(format) {
	case "json":
		h = slog.NewJSONHandler(os.Stderr, opts)
	case "text", "":
		h = slog.NewTextHandler(os.Stderr, opts)
	default:
		return nil, fmt.Errorf("unknown -log-format %q (want text|json)", format)
	}
	return slog.New(h), nil
}

func stripPort(host string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		return host[:i]
	}
	return host
}
