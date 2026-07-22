// Command expose is the tunnel client — it opens a control connection to an
// expose-server and forwards traffic to a local upstream.
//
// Usage:
//
//	expose <subcommand> [args]   # token, default-server, default-domain, servers, config, migrate-config, version
//	expose [flags] <local-host>  # implicit "share" — opens a tunnel
//
// See docs/protocol.md and docs/client-config.md for the wire and config contracts.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"path/filepath"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/config"
	"github.com/adrum/expose-go/internal/inspector"
	"github.com/adrum/expose-go/internal/protocol"
)

// inspectorRecorder adapts an *inspector.Inspector to client.Recorder so
// the client package does not have to import the inspector at compile time.
type inspectorRecorder struct{ ins *inspector.Inspector }

func (r inspectorRecorder) Record(ctx context.Context, e client.RecordedExchange) error {
	return r.ins.Record(ctx, inspector.Entry{
		RequestID:  e.RequestID,
		Subdomain:  e.Subdomain,
		Method:     e.Method,
		URI:        e.URI,
		Host:       e.Host,
		StartedAt:  e.StartedAt,
		Duration:   e.Duration,
		Request:    e.Request,
		StatusCode: e.StatusCode,
		Response:   e.Response,
		Truncated:  e.Truncated,
	})
}

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "expose: "+err.Error())
		os.Exit(1)
	}
}

// dispatch routes to a subcommand handler or the implicit share flow.
//
// A token starts a subcommand when it matches a known verb. Everything
// else — including flag-prefixed args — falls through to share so the
// long-standing `expose [flags] <host>` invocation keeps working.
func dispatch(args []string) error {
	if len(args) == 0 {
		return runShare(args)
	}
	switch args[0] {
	case "share":
		return runShare(args[1:])
	case "share-port":
		return runSharePort(args[1:])
	case "token":
		return runToken(args[1:])
	case "default-server":
		return runDefaultServer(args[1:])
	case "default-domain":
		return runDefaultDomain(args[1:])
	case "servers":
		return runServers(args[1:])
	case "config":
		return runConfigShow(args[1:])
	case "migrate-config":
		return runMigrateConfig(args[1:])
	case "version", "--version", "-version":
		fmt.Println("expose", Version)
		return nil
	case "help", "--help", "-help", "-h":
		printRootUsage()
		return nil
	default:
		return runShare(args)
	}
}

func printRootUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  expose share [flags] <local-host>     open a tunnel (default when no subcommand matches)
  expose share-port [flags] <local-port> expose a raw TCP port through the server's TCP range
  expose token <new-token>              persist a new auth token
  expose default-server [<name>]        set (or clear) the default server
  expose default-domain [<domain>]      set (or clear) the default custom domain
  expose servers add <name> <host> <port>
  expose servers rm  <name>
  expose servers list
  expose config                         print the resolved config
  expose migrate-config                 convert a PHP config to YAML alongside it
  expose version`)
}

func runShare(args []string) error {
	fs := flag.NewFlagSet("expose share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		server        = fs.String("server", "", "expose-server URL (e.g. ws://localhost:8080) or named server from config")
		token         = fs.String("token", "", "auth token (defaults to config)")
		subdomain     = fs.String("subdomain", "", "requested subdomain")
		serverHost    = fs.String("server-host", "", "custom server_host (Pro whitelabel)")
		quiet         = fs.Bool("quiet", false, "suppress informational log output")
		preventCORS   = fs.Bool("prevent-cors", false, "inject Access-Control-Allow-Origin: * on upstream responses")
		noInspector   = fs.Bool("no-inspector", false, "disable the local inspector at 127.0.0.1:<inspector-port>")
		inspectorPort = fs.Int("inspector-port", 4040, "preferred port for the local inspector (auto-increments if busy)")
		rewriteAssets = fs.Bool("rewrite-assets", false, "rewrite absolute upstream-host URLs in text responses to the public tunnel URL")
		viteHot       = fs.String("vite-hot", "", "path to a Laravel/Vite public/hot file; while it exists the dev server is tunnelled + its URL rewritten (implies -rewrite-assets)")
		rewrites      stringSlice
	)
	fs.Var(&rewrites, "rewrite", "literal from=to replacement applied to rewritten text bodies (repeatable; implies -rewrite-assets)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: expose share [flags] <local-host>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("exactly one positional argument is required (local host)")
	}
	upstream := normalizeUpstream(fs.Arg(0))

	cfg, loc, err := config.Load()
	if err != nil {
		warnAboutConfigLoad(loc, err)
		cfg = config.Default()
	}

	resolvedToken := *token
	if resolvedToken == "" {
		resolvedToken = cfg.AuthToken
	}
	serverURL, err := resolveServer(*server, cfg)
	if err != nil {
		return err
	}

	logger := log.New(os.Stderr, "[expose] ", log.LstdFlags)
	if *quiet {
		logger = log.New(os.Stderr, "", 0)
		logger.SetOutput(devNull{})
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var recorder client.Recorder
	if !*noInspector {
		dbPath := filepath.Join(os.TempDir(), fmt.Sprintf("expose-inspector-%d.db", os.Getpid()))
		// Replay sends raw request bytes straight to the upstream — no WS
		// tunnel involvement. Same target the client itself dials.
		dialer := func(dctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "tcp", upstream)
		}
		insp, err := inspector.Start(inspector.Options{
			DBPath:         dbPath,
			Port:           *inspectorPort,
			PortTries:      50,
			UpstreamDialer: dialer,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "expose: warning: inspector disabled: %v\n", err)
		} else {
			defer insp.Close()
			if !*quiet {
				fmt.Printf("expose-inspector at http://%s\n", insp.Addr())
			}
			recorder = inspectorRecorder{insp}
		}
	}

	// The main tunnel's subdomain, published once it authenticates. The Vite
	// dev-server tunnel derives its own name from this so that name survives a
	// reconnect — see runViteManager.
	var appSubMu sync.Mutex
	appSub := ""
	setAppSub := func(s string) {
		appSubMu.Lock()
		appSub = s
		appSubMu.Unlock()
	}
	getAppSub := func() string {
		appSubMu.Lock()
		defer appSubMu.Unlock()
		return appSub
	}

	announce := func(info protocol.Authenticated) {
		setAppSub(info.Subdomain)
		if *quiet {
			return
		}
		host := info.ServerHost
		if host == "" {
			host = "<server>"
		}
		fmt.Printf("expose %s — forwarding https://%s.%s -> http://%s\n", Version, info.Subdomain, host, upstream)
		if info.Message != "" {
			fmt.Println(info.Message)
		}
	}

	base := client.Options{
		ServerURL:    serverURL,
		AuthToken:    resolvedToken,
		Version:      Version,
		Upstream:     upstream,
		Subdomain:    *subdomain,
		ServerHost:   *serverHost,
		PublicScheme: publicSchemeFor(serverURL),
		PreventCORS:  *preventCORS,
		RewriteBody:  *rewriteAssets || len(rewrites) > 0,
		Rewrites:     rewrites,
		Recorder:     recorder,
		Logger:       logger,
	}

	// Vite dev-server: watch public/hot. While it exists, tunnel the dev
	// server and rewrite its URL to the dev tunnel's public URL — without ever
	// reconnecting the main tunnel (its URL stays stable).
	if *viteHot != "" {
		base.RewriteBody = true
		rw := client.NewViteRewrite()
		base.ViteRewrite = rw
		go runViteManager(ctx, *viteHot, base, rw, logger, getAppSub)
	}

	err = client.RunWithRetry(ctx, base, client.RetryOptions{}, announce)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil // user quit
		}
		var fatal *client.FatalError
		if errors.As(err, &fatal) {
			return fmt.Errorf("server refused connection (%s): %s", fatal.Event, fatal.Message)
		}
		return err
	}
	return nil
}

func runSharePort(args []string) error {
	fs := flag.NewFlagSet("expose share-port", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var (
		server = fs.String("server", "", "expose-server URL or named server from config")
		token  = fs.String("token", "", "auth token (defaults to config)")
		quiet  = fs.Bool("quiet", false, "suppress informational log output")
	)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: expose share-port [flags] <local-port>\n\nflags:\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("exactly one positional argument is required (local port)")
	}
	port, err := strconv.Atoi(fs.Arg(0))
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("local-port must be a TCP port number 1-65535, got %q", fs.Arg(0))
	}

	cfg, loc, err := config.Load()
	if err != nil {
		warnAboutConfigLoad(loc, err)
		cfg = config.Default()
	}
	resolvedToken := *token
	if resolvedToken == "" {
		resolvedToken = cfg.AuthToken
	}
	serverURL, err := resolveServer(*server, cfg)
	if err != nil {
		return err
	}

	logger := log.New(os.Stderr, "[expose] ", log.LstdFlags)
	if *quiet {
		logger = log.New(os.Stderr, "", 0)
		logger.SetOutput(devNull{})
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	announce := func(info protocol.Authenticated) {
		if *quiet {
			return
		}
		host := info.ServerHost
		if host == "" {
			host = "<server>"
		}
		fmt.Printf("expose %s — forwarding tcp://%s:%d -> 127.0.0.1:%d\n",
			Version, host, info.SharedPort, info.Port)
		if info.Message != "" {
			fmt.Println(info.Message)
		}
	}

	err = client.RunWithRetry(ctx, client.Options{
		ServerURL:  serverURL,
		AuthToken:  resolvedToken,
		Version:    Version,
		TunnelType: "tcp",
		LocalPort:  port,
		Upstream:   "127.0.0.1:" + strconv.Itoa(port),
		Logger:     logger,
	}, client.RetryOptions{}, announce)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil
		}
		var fatal *client.FatalError
		if errors.As(err, &fatal) {
			return fmt.Errorf("server refused connection (%s): %s", fatal.Event, fatal.Message)
		}
		return err
	}
	return nil
}

// resolveServer turns the -server flag and config into a URL the client
// package understands. Precedence:
//  1. -server is a URL → use as-is.
//  2. -server is "host:port" → wrap as ws://...
//  3. -server is a named server from cfg.Servers → build from host:port.
//  4. -server is empty → use cfg.Servers[cfg.DefaultServer].
func resolveServer(flagVal string, cfg config.Config) (string, error) {
	if flagVal == "" {
		if cfg.DefaultServer == "" {
			return "", errors.New("no -server flag and no default_server in config")
		}
		spec, ok := cfg.Servers[cfg.DefaultServer]
		if !ok {
			return "", fmt.Errorf("default_server %q not in servers map; consider --server=ws://host:port", cfg.DefaultServer)
		}
		return serverSpecURL(spec), nil
	}
	if strings.Contains(flagVal, "://") {
		return flagVal, nil
	}
	if _, _, err := net.SplitHostPort(flagVal); err == nil {
		return "ws://" + flagVal, nil
	}
	if spec, ok := cfg.Servers[flagVal]; ok {
		return serverSpecURL(spec), nil
	}
	return "", fmt.Errorf("server %q is neither a URL, host:port, nor a configured server name", flagVal)
}

// publicSchemeFor returns the scheme of public URLs implied by the server
// URL: wss:// implies the server fronts public traffic with HTTPS, ws://
// implies plain HTTP. Used to rewrite Location headers from a local URL
// to the public tunnel URL with the correct scheme.
func publicSchemeFor(serverURL string) string {
	if strings.HasPrefix(serverURL, "wss://") || strings.HasPrefix(serverURL, "https://") {
		return "https"
	}
	return "http"
}

func serverSpecURL(spec config.ServerSpec) string {
	scheme := "ws"
	if spec.Port == 443 {
		scheme = "wss"
	}
	return scheme + "://" + net.JoinHostPort(spec.Host, strconv.Itoa(spec.Port))
}

// stringSlice is a repeatable string flag (e.g. -rewrite a=b -rewrite c=d).
type stringSlice []string

func (s *stringSlice) String() string     { return strings.Join(*s, ",") }
func (s *stringSlice) Set(v string) error { *s = append(*s, v); return nil }

// normalizeUpstream accepts forms like "3000", ":3000", "localhost:3000",
// "127.0.0.1:3000" and returns a host:port string suitable for http.Client.
func normalizeUpstream(s string) string {
	if s == "" {
		return ""
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "127.0.0.1:" + s
	}
	if strings.HasPrefix(s, ":") {
		return "127.0.0.1" + s
	}
	if !strings.Contains(s, ":") {
		return s + ":80"
	}
	return s
}

type devNull struct{}

func (devNull) Write(p []byte) (int, error) { return len(p), nil }

// runViteManager watches a Laravel/Vite public/hot file. While it exists it
// keeps a dev-server tunnel up and points the main tunnel's ViteRewrite at it;
// when it disappears it tears the dev tunnel down and clears the rewrite. The
// main tunnel never reconnects, so its public URL stays stable.
// viteTakenRetries bounds how long runViteSession waits for the server to
// release the dev tunnel's own previous session before giving up.
const viteTakenRetries = 6

// viteRestartDelay paces restarts after a dev-tunnel session dies on its own.
// Long enough that a permanently fatal refusal (bad token, say) retries at a
// readable cadence instead of spinning, short enough that a real blip is
// invisible to whoever is looking at the shared URL.
//
// viteHotPollInterval is how often the hot file is re-read.
//
// Both are vars, not consts, and the session runner is indirected through
// runViteSessionFn, purely so the restart logic is testable without a real
// server and without a 15-second test. Nothing reassigns them in production.
var (
	viteRestartDelay    = 15 * time.Second
	viteHotPollInterval = time.Second
	runViteSessionFn    = runViteSession
)

// runViteSession runs the dev-server tunnel, retrying past a "subdomainTaken"
// refusal.
//
// Now that the dev tunnel asks for a FIXED name, a reconnect can race the
// server's cleanup of our own previous session: the name is still held for a
// moment, the server refuses with subdomainTaken, and RunWithRetry treats that
// as fatal and gives up — leaving the dev server untunnelled for the rest of
// the share. Falling back to a random name would defeat the purpose (the point
// is that the public host stays put), so wait for the old session to age out
// and ask again.
//
// Any other error ends the session as before; it's logged rather than dropped,
// because a silently dead dev tunnel is what made this class of bug present as
// an unexplained CORS failure in the browser.
func runViteSession(ctx context.Context, opts client.Options, onConnected func(protocol.Authenticated), logger *log.Logger) {
	backoff := time.Second
	for attempt := 0; ; attempt++ {
		// RetryForever, not the default 3×10s. The main tunnel can afford to
		// give up — it runs on the foreground goroutine, so its death ends the
		// process and the supervisor starts a fresh share. Nothing watches this
		// one: it lives in a goroutine, and when it gave up after ~30s of
		// network trouble the share carried on with a dead dev tunnel and no
		// signal beyond one log line.
		err := client.RunWithRetry(ctx, opts, client.RetryOptions{MaxRetries: client.RetryForever}, onConnected)
		if err == nil || ctx.Err() != nil {
			return
		}
		var fatal *client.FatalError
		if !errors.As(err, &fatal) || fatal.Event != protocol.EventSubdomainTaken || attempt >= viteTakenRetries {
			if logger != nil {
				logger.Printf("vite: dev server tunnel stopped: %v", err)
			}
			return
		}
		if logger != nil {
			logger.Printf("vite: %q still held by the previous session — retrying in %s", opts.Subdomain, backoff)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

// viteSubdomain derives the dev-server tunnel's subdomain from the main
// tunnel's. Returns "" while the main tunnel hasn't authenticated, which is the
// caller's signal to wait rather than fall back to a random name.
//
// It MUST be a pure function of the app subdomain: the whole point is that the
// dev server keeps the same public host across reconnects, so HTML already
// served to a browser keeps resolving.
func viteSubdomain(appSub string) string {
	if appSub == "" {
		return ""
	}
	return appSub + "-vite"
}

// appSub returns the main tunnel's subdomain once it has authenticated, or ""
// before that. The dev-server tunnel's name is derived from it.
func runViteManager(ctx context.Context, hotPath string, base client.Options, rw *client.ViteRewrite, logger *log.Logger, appSub func() string) {
	var cancel context.CancelFunc
	prev := "\x00" // sentinel so the first observation always acts
	stop := func() {
		if cancel != nil {
			cancel()
			cancel = nil
		}
		rw.Clear()
	}
	defer stop()
	ticker := time.NewTicker(viteHotPollInterval)
	defer ticker.Stop()
	// Signalled when a dev-tunnel session ends on its own (a fatal refusal
	// survives even RetryForever). Buffered + non-blocking send, and `prev` is
	// only ever touched by this goroutine, so the session goroutine can report
	// its death without racing the manager.
	rearm := make(chan struct{}, 1)
	for {
		select {
		case <-ctx.Done():
			return
		case <-rearm:
			// Force the next tick to treat the (unchanged) hot file as new,
			// which tears down the dead session and starts a fresh one.
			prev = "\x00"
		case <-ticker.C:
			cur := readHotFile(hotPath)
			if cur == prev {
				continue
			}
			prev = cur
			stop()
			if cur == "" {
				if logger != nil {
					logger.Printf("vite: dev server stopped — serving built assets")
				}
				continue
			}
			up, https, err := viteUpstream(cur)
			if err != nil {
				continue
			}
			// Derive the dev-server subdomain from the main tunnel's, so it is
			// STABLE. Asking for "" got a fresh random subdomain on every
			// connect — and RunWithRetry reconnects on any drop, so the dev
			// server silently moved to a new host. rw.Set only rewrites HTML
			// served from that point on, so every page the browser had already
			// loaded kept pointing at the dead subdomain: its asset requests
			// 404'd at the server (no session by that name) and the browser
			// reported it as a CORS failure with a null status.
			app := viteSubdomain(appSub())
			if app == "" {
				// Main tunnel hasn't authenticated yet — there's no name to
				// derive from. Re-arm so the next tick retries this hot file
				// rather than treating it as already handled.
				prev = "\x00"
				continue
			}
			vctx, vcancel := context.WithCancel(ctx)
			cancel = vcancel
			vopts := base
			vopts.Upstream = up
			vopts.UpstreamHTTPS = https  // Vite (Herd/Valet) serves the dev server over TLS
			vopts.Subdomain = app        // stable across reconnects (see above)
			vopts.PreventCORS = true     // its assets load cross-origin from the app tunnel
			vopts.RewriteBody = true     // rewrite the HMR host Vite baked into @vite/client
			vopts.ViteHostRewrite = true // ...replacing <site>.test[:5173] → this tunnel's host
			vopts.ViteRewrite = nil
			hot := cur
			go func() {
				onConnected := func(info protocol.Authenticated) {
					pub := info.Subdomain
					if info.ServerHost != "" {
						pub = info.Subdomain + "." + info.ServerHost
					}
					scheme := base.PublicScheme
					if scheme == "" {
						scheme = "https"
					}
					rw.Set(hot, scheme+"://"+pub)
					if logger != nil {
						logger.Printf("vite: dev server tunnelled → %s://%s", scheme, pub)
					}
				}
				runViteSessionFn(vctx, vopts, onConnected, logger)
				// Distinguish "we cancelled it" (hot file changed, or the
				// share is shutting down) from "it died". Only the latter
				// needs a restart: the main tunnel is still serving HTML that
				// references this dev tunnel's public host, so leaving it dead
				// makes every asset request 404 at the server — which reaches
				// the browser as a text/html MIME error and a CORS failure
				// with a null status, nowhere near the real cause.
				if vctx.Err() != nil {
					return
				}
				select {
				case <-time.After(viteRestartDelay):
				case <-ctx.Done():
					return
				}
				select {
				case rearm <- struct{}{}:
				default: // a restart is already pending
				}
			}()
		}
	}
}

func readHotFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func viteUpstream(hot string) (upstream string, https bool, err error) {
	u, err := url.Parse(hot)
	if err != nil || u.Host == "" {
		return "", false, fmt.Errorf("bad vite hot url %q", hot)
	}
	https = u.Scheme == "https"
	host, port := u.Hostname(), u.Port()
	if port == "" {
		if https {
			port = "443"
		} else {
			port = "80"
		}
	}
	// Keep the host verbatim — converting ::1/localhost to 127.0.0.1 breaks
	// IPv6-only dev servers (Vite commonly binds [::1]:5173). The .test host
	// resolves to both ::1 and 127.0.0.1, so the dialer reaches whichever the
	// dev server bound; keeping it also makes the upstream Host header match
	// the dev server's configured host for Vite's allowed-hosts check.
	return net.JoinHostPort(host, port), https, nil
}
