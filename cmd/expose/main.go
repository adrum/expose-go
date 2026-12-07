// Command expose is the tunnel client — it opens a control connection to an
// expose-server and forwards traffic to a local upstream.
//
// Usage:
//
//	expose <subcommand> [args]   # token, default-server, default-domain, dns, servers, config, migrate-config, version
//	expose [flags] <local-host>  # implicit "share" — opens a tunnel
//
// See docs/protocol.md and docs/client-config.md for the wire and config contracts.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

	qrcode "github.com/skip2/go-qrcode"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/config"
	"github.com/adrum/expose-go/internal/devenv"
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
		if errors.Is(err, flag.ErrHelp) {
			return // a FlagSet already printed its usage
		}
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
	// Config subcommands answer -h/--help anywhere in their arguments
	// instead of taking it as a value (and saving it).
	if _, ok := findCommand(args[0]); ok && wantsHelp(args[1:]) {
		return printCommandHelp(helpTopic(args))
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
	case "dns":
		return runDNS(args[1:])
	case "config":
		return runConfig(args[1:])
	case "migrate-config":
		return runMigrateConfig(args[1:])
	case "version", "--version", "-version":
		fmt.Println("expose", Version)
		return nil
	case "help":
		return runHelp(args[1:])
	case "--help", "-help", "-h":
		printRootUsage(os.Stdout)
		return nil
	default:
		return runShare(args)
	}
}

// shareFlags holds the parsed values of `expose share` flags.
type shareFlags struct {
	server        *string
	token         *string
	subdomain     *string
	serverHost    *string
	serverPort    *int
	quiet         *bool
	preventCORS   *bool
	noInspector   *bool
	inspectorPort *int
	rewriteAssets *bool
	viteHot       *string
	auth          *string
	basicAuth     *string
	magicAuth     *string
	dns           *string
	domain        *string
	qr            *bool
	qrCode        *bool
	noViteDetect  *bool
	rewrites      *stringSlice
	corsOrigins   *stringSlice
}

// newShareFlagSet defines the `expose share` flags. It is shared by runShare
// and the help catalog, so documented flags always match the real ones.
func newShareFlagSet() (*flag.FlagSet, *shareFlags) {
	fs := flag.NewFlagSet("expose share", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	f := &shareFlags{
		server:        fs.String("server", "", "expose-server URL (e.g. ws://localhost:8080) or named server from config"),
		token:         fs.String("token", "", "auth token (defaults to config)"),
		subdomain:     fs.String("subdomain", "", "requested subdomain"),
		serverHost:    fs.String("server-host", "", "host of the expose-server to connect to (overrides the -server host; matches PHP --server-host)"),
		serverPort:    fs.Int("server-port", 0, "port of the expose-server to connect to (defaults to 443; matches PHP --server-port)"),
		quiet:         fs.Bool("quiet", false, "suppress informational log output"),
		preventCORS:   fs.Bool("prevent-cors", false, "inject Access-Control-Allow-Origin: * on upstream responses"),
		noInspector:   fs.Bool("no-inspector", false, "disable the local inspector at 127.0.0.1:<inspector-port>"),
		inspectorPort: fs.Int("inspector-port", 4040, "preferred port for the local inspector (auto-increments if busy)"),
		rewriteAssets: fs.Bool("rewrite-assets", false, "rewrite absolute upstream-host URLs in text responses to the public tunnel URL"),
		viteHot:       fs.String("vite-hot", "", "path to a Laravel/Vite public/hot file; while it exists the dev server is tunnelled + its URL rewritten (implies -rewrite-assets)"),
		auth:          fs.String("auth", "", "auth token (alias of -token, matches the PHP client's --auth)"),
		basicAuth:     fs.String("basic-auth", "", "protect the public URL with HTTP Basic auth, given as user:password"),
		magicAuth:     fs.String("magic-auth", "", "protect the public URL with an email login gate; comma-separated allowed emails or @domains, empty for any valid email"),
		dns:           fs.String("dns", "", "resolve the local host through this DNS server, host or host:port (e.g. 127.0.0.1 for Herd/Valet, or 127.0.0.1:65053 for Butler's embedded resolver)"),
		domain:        fs.String("domain", "", "custom public domain / server_host for the tunnel (Pro whitelabel; matches PHP --domain)"),
		qr:            fs.Bool("qr", false, "print a QR code of the public URL"),
		qrCode:        fs.Bool("qr-code", false, "alias of -qr"),
		noViteDetect:  fs.Bool("no-vite-detection", false, "disable automatic Vite dev-server detection (public/hot in the current directory)"),
		rewrites:      new(stringSlice),
		corsOrigins:   new(stringSlice),
	}
	fs.Var(f.rewrites, "rewrite", "literal from=to replacement applied to rewritten text bodies (repeatable; implies -rewrite-assets)")
	fs.Var(f.corsOrigins, "cors-origin", "allow CORS from this origin, reflecting it with Vary: Origin (repeatable, comma-separated; * matches any origin; takes precedence over -prevent-cors)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: expose share [flags] <local-host>\n\nflags:\n")
		fs.PrintDefaults()
	}
	return fs, f
}

func runShare(args []string) error {
	fs, f := newShareFlagSet()
	var (
		server        = f.server
		token         = f.token
		subdomain     = f.subdomain
		serverHost    = f.serverHost
		serverPort    = f.serverPort
		quiet         = f.quiet
		preventCORS   = f.preventCORS
		noInspector   = f.noInspector
		inspectorPort = f.inspectorPort
		rewriteAssets = f.rewriteAssets
		viteHot       = f.viteHot
		auth          = f.auth
		basicAuth     = f.basicAuth
		magicAuth     = f.magicAuth
		dns           = f.dns
		domain        = f.domain
		qr            = f.qr
		qrCode        = f.qrCode
		noViteDetect  = f.noViteDetect
		rewrites      = f.rewrites
		corsOrigins   = f.corsOrigins
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("exactly one positional argument is required (local host)")
	}
	// Resolve the shared host against the local dev environment once; used both
	// for the origin scheme (secured sites forward over HTTPS) and Vite hot-file
	// detection.
	rawHost := fs.Arg(0)
	site, siteOK := devenv.DetectSite(rawHost)

	upstreamHTTPS := resolveUpstreamHTTPS(rawHost, site, siteOK)
	upstream := normalizeUpstream(rawHost, upstreamHTTPS)

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	cfg, loc, err := loadConfig()
	if err != nil {
		warnAboutConfigLoad(loc, err)
		cfg = config.Default()
	}

	// The configured server this share connects through, if any. Its
	// per-server auth_token / default_domain override the top-level ones.
	// -server-host without -server bypasses the servers map entirely.
	spec, specOK := config.ServerSpec{}, false
	if *serverHost == "" || set["server"] {
		spec, specOK = selectedServer(*server, cfg)
	}
	cfgToken := configAuthToken(cfg, spec, specOK)

	// Auth token precedence: -auth (PHP name) > -token > server > config.
	resolvedToken := *auth
	if resolvedToken == "" {
		resolvedToken = *token
	}
	if resolvedToken == "" {
		resolvedToken = cfgToken
	}
	// Which expose-server to connect to. -server-host / -server-port override
	// the host/port of the resolved -server URL, matching PHP's --server-host /
	// --server-port; either alone is enough to define the connection.
	serverURL, err := resolveConnectURL(*server, set["server"], *serverHost, *serverPort, cfg)
	if err != nil {
		return err
	}

	// Custom public domain (wire server_host). Matches the PHP client: default
	// to the configured default_domain, drop it when an explicit -server is
	// chosen, and let -domain override. A selected server's own
	// default_domain applies even with an explicit -server, since it belongs
	// to that server. Note -server-host is the connection host, NOT the
	// public domain — use -domain for whitelabel.
	resolvedDomain := resolveDomain(*domain, set["server"], cfg, spec, specOK)

	// Magic-auth email gate. The flag being present (even empty) turns it on;
	// its value is a comma-separated allow-list of emails / @domains.
	magicAuthEnabled := set["magic-auth"]
	var magicAuthPatterns []string
	if magicAuthEnabled && strings.TrimSpace(*magicAuth) != "" {
		for _, p := range strings.Split(*magicAuth, ",") {
			if p = strings.TrimSpace(p); p != "" {
				magicAuthPatterns = append(magicAuthPatterns, p)
			}
		}
	}

	logger := log.New(os.Stderr, "[expose] ", log.LstdFlags)
	if *quiet {
		logger = log.New(os.Stderr, "", 0)
		logger.SetOutput(devNull{})
	}

	magicAuthSecret := ""
	if magicAuthEnabled {
		magicAuthSecret, err = resolveMagicAuthSecret(cfgToken)
		if err != nil {
			logger.Printf("warning: magic-auth secret: %v", err)
		}
		if cfgToken == "" {
			logger.Printf("warning: magic-auth has no auth token to derive a stable secret from; login cookies will not survive a restart")
		}
	}

	// DNS override for resolving the upstream (see NewResolver). Shared by the
	// tunnel dialer and the inspector's replay dialer so both reach a
	// loopback-served *.test origin.
	dnsServer := resolveDNS(*dns, set["dns"], cfg)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var recorder client.Recorder
	if !*noInspector {
		dbPath := filepath.Join(os.TempDir(), fmt.Sprintf("expose-inspector-%d.db", os.Getpid()))
		// Replay sends raw request bytes straight to the upstream — no WS
		// tunnel involvement. Same target (and resolver) the client itself dials.
		resolver := client.NewResolver(dnsServer)
		dialer := func(dctx context.Context) (net.Conn, error) {
			d := net.Dialer{Resolver: resolver}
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
	mainHost := ""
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
	setMainHost := func(s string) {
		appSubMu.Lock()
		mainHost = s
		appSubMu.Unlock()
	}
	getMainHost := func() string {
		appSubMu.Lock()
		defer appSubMu.Unlock()
		return mainHost
	}

	showQR := *qr || *qrCode
	announce := func(info protocol.Authenticated) {
		setAppSub(info.Subdomain)
		if info.ServerHost != "" {
			setMainHost(info.Subdomain + "." + info.ServerHost)
		} else {
			setMainHost(info.Subdomain)
		}
		if *quiet {
			return
		}
		host := info.ServerHost
		if host == "" {
			host = "<server>"
		}
		scheme := publicSchemeFor(serverURL)
		publicURL := fmt.Sprintf("%s://%s.%s", scheme, info.Subdomain, host)
		originScheme := "http"
		if upstreamHTTPS {
			originScheme = "https"
		}
		fmt.Printf("expose %s — forwarding %s -> %s://%s\n", Version, publicURL, originScheme, upstream)
		if showQR && info.ServerHost != "" {
			if code, qerr := qrcode.New(publicURL, qrcode.Medium); qerr == nil {
				fmt.Println(code.ToSmallString(false))
			}
		}
		if info.Message != "" {
			fmt.Println(info.Message)
		}
	}

	base := client.Options{
		ServerURL:         serverURL,
		AuthToken:         resolvedToken,
		Version:           Version,
		Upstream:          upstream,
		UpstreamHTTPS:     upstreamHTTPS,
		Subdomain:         *subdomain,
		ServerHost:        resolvedDomain,
		PublicScheme:      publicSchemeFor(serverURL),
		PreventCORS:       *preventCORS,
		CORSOrigins:       splitCommaList(*corsOrigins),
		BasicAuth:         *basicAuth,
		MagicAuth:         magicAuthEnabled,
		MagicAuthPatterns: magicAuthPatterns,
		MagicAuthSecret:   magicAuthSecret,
		DNSServer:         dnsServer,
		RewriteBody:       *rewriteAssets || len(*rewrites) > 0,
		Rewrites:          *rewrites,
		Recorder:          recorder,
		Logger:            logger,
	}

	// Vite dev-server: watch public/hot. While it exists, tunnel the dev
	// server and rewrite its URL to the dev tunnel's public URL — without ever
	// reconnecting the main tunnel (its URL stays stable). The hot-file path is
	// taken from -vite-hot, or auto-detected from the current directory unless
	// -no-vite-detection is set (mirroring the PHP client's auto detection).
	viteHotPath := resolveViteHotPath(*viteHot, *noViteDetect, site, siteOK)
	if viteHotPath != "" {
		if *viteHot == "" {
			logger.Printf("vite: watching %s for a dev server (disable with -no-vite-detection)", viteHotPath)
		}
		base.RewriteBody = true
		rw := client.NewViteRewrite()
		base.ViteRewrite = rw
		go runViteManager(ctx, viteHotPath, base, rw, logger, getAppSub, getMainHost)
	}

	err = client.RunWithRetry(ctx, base, tunnelRetry(logger, "tunnel", func(info protocol.Authenticated) string {
		return publicSchemeFor(serverURL) + "://" + publicHostOf(info)
	}), announce)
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

// sharePortFlags holds the parsed values of `expose share-port` flags.
type sharePortFlags struct {
	server *string
	token  *string
	quiet  *bool
}

// newSharePortFlagSet defines the `expose share-port` flags (see
// newShareFlagSet for why this is separate from runSharePort).
func newSharePortFlagSet() (*flag.FlagSet, *sharePortFlags) {
	fs := flag.NewFlagSet("expose share-port", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	f := &sharePortFlags{
		server: fs.String("server", "", "expose-server URL or named server from config"),
		token:  fs.String("token", "", "auth token (defaults to config)"),
		quiet:  fs.Bool("quiet", false, "suppress informational log output"),
	}
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: expose share-port [flags] <local-port>\n\nflags:\n")
		fs.PrintDefaults()
	}
	return fs, f
}

func runSharePort(args []string) error {
	fs, f := newSharePortFlagSet()
	server, token, quiet := f.server, f.token, f.quiet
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

	cfg, loc, err := loadConfig()
	if err != nil {
		warnAboutConfigLoad(loc, err)
		cfg = config.Default()
	}
	resolvedToken := *token
	if resolvedToken == "" {
		spec, ok := selectedServer(*server, cfg)
		resolvedToken = configAuthToken(cfg, spec, ok)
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
	}, tunnelRetry(logger, "tunnel", func(info protocol.Authenticated) string {
		return fmt.Sprintf("tcp://%s:%d", publicHostOf(protocol.Authenticated{ServerHost: info.ServerHost}), info.SharedPort)
	}), announce)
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

// selectedServer returns the configured server that -server (or, when the
// flag is empty, default_server) names. It reports false when the flag is a
// URL or host:port, or names nothing in the servers map — the same cases
// resolveServer treats as not-a-named-server.
func selectedServer(flagVal string, cfg config.Config) (config.ServerSpec, bool) {
	name := flagVal
	if name == "" {
		name = cfg.DefaultServer
	} else if strings.Contains(flagVal, "://") {
		return config.ServerSpec{}, false
	} else if _, _, err := net.SplitHostPort(flagVal); err == nil {
		return config.ServerSpec{}, false
	}
	spec, ok := cfg.Servers[name]
	return spec, ok
}

// configAuthToken is the auth token the config supplies for a connection:
// the selected server's own auth_token when set, else the top-level one.
func configAuthToken(cfg config.Config, spec config.ServerSpec, specOK bool) string {
	if specOK && spec.AuthToken != "" {
		return spec.AuthToken
	}
	return cfg.AuthToken
}

// resolveDomain picks the public domain: -domain wins, then the selected
// server's default_domain, then the top-level default_domain unless an
// explicit -server was given.
func resolveDomain(flagVal string, serverSet bool, cfg config.Config, spec config.ServerSpec, specOK bool) string {
	if flagVal != "" {
		return flagVal
	}
	if specOK && spec.DefaultDomain != nil {
		return *spec.DefaultDomain
	}
	if cfg.DefaultDomain != nil && !serverSet {
		return *cfg.DefaultDomain
	}
	return ""
}

// publicSchemeFor returns the scheme of public URLs implied by the server
// URL: wss:// implies the server fronts public traffic with HTTPS, ws://
// implies plain HTTP. Used to rewrite Location headers from a local URL
// to the public tunnel URL with the correct scheme.
// Reconnect pacing for every tunnel the CLI runs: retry without limit,
// starting after a second and doubling up to 30s, so a server restart or a
// network change of any length recovers without the process exiting.
const (
	retryInitialBackoff = time.Second
	retryMaxBackoff     = 30 * time.Second
)

// tunnelRetry returns the RetryOptions for a tunnel, logging one line per
// state change through logger as "<label> <state>[: detail]". Wrappers such
// as Butler read these lines to show tunnel status, so keep their shape:
//
//	tunnel connected: https://abc.example.com
//	tunnel lost: <reason>
//	tunnel reconnecting in 4s (attempt 3)
//	tunnel restored: https://abc.example.com
//	tunnel stopped[: <reason>]
func tunnelRetry(logger *log.Logger, label string, publicURL func(protocol.Authenticated) string) client.RetryOptions {
	return client.RetryOptions{
		MaxRetries: client.RetryForever,
		Backoff:    retryInitialBackoff,
		MaxBackoff: retryMaxBackoff,
		OnState: func(c client.StateChange) {
			if logger == nil {
				return
			}
			switch c.State {
			case client.StateConnected, client.StateRestored:
				logger.Printf("%s %s: %s", label, c.State, publicURL(c.Info))
			case client.StateLost:
				logger.Printf("%s lost: %v", label, c.Err)
			case client.StateReconnecting:
				logger.Printf("%s reconnecting in %s (attempt %d)", label, c.Delay, c.Attempt)
			case client.StateStopped:
				if c.Err != nil {
					logger.Printf("%s stopped: %v", label, c.Err)
				} else {
					logger.Printf("%s stopped", label)
				}
			}
		},
	}
}

// publicHostOf is the public host of an authenticated tunnel: its subdomain
// under the server host, or "<server>" when the server sent no host.
func publicHostOf(info protocol.Authenticated) string {
	host := info.ServerHost
	if host == "" {
		host = "<server>"
	}
	if info.Subdomain == "" {
		return host
	}
	return info.Subdomain + "." + host
}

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

// splitCommaList flattens a repeatable flag whose values may themselves be
// comma-separated (e.g. -cors-origin a,b -cors-origin c) into a trimmed list.
func splitCommaList(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
	}
	return out
}

// schemeOf returns the lowercase URL scheme prefixing s ("http" or "https"),
// or "" when s carries no scheme.
func schemeOf(s string) string {
	if i := strings.Index(s, "://"); i >= 0 {
		return strings.ToLower(s[:i])
	}
	return ""
}

// normalizeUpstream accepts forms like "3000", ":3000", "localhost:3000",
// "127.0.0.1:3000", "http://site.test", or "https://site.test:8443" and returns
// a host:port string suitable for http.Client. A scheme prefix is stripped (and
// must not be doubled back in — see the log line). When no port is given the
// default follows the scheme: 443 for an HTTPS origin, 80 otherwise.
func normalizeUpstream(s string, https bool) string {
	if s == "" {
		return ""
	}
	// Strip a scheme and any trailing path, keeping just host[:port].
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
		if j := strings.IndexByte(s, '/'); j >= 0 {
			s = s[:j]
		}
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "127.0.0.1:" + s
	}
	if strings.HasPrefix(s, ":") {
		return "127.0.0.1" + s
	}
	if !strings.Contains(s, ":") {
		if https {
			return s + ":443"
		}
		return s + ":80"
	}
	return s
}

// resolveDNS decides which DNS server the client resolves the upstream
// through, mirroring the PHP client's --dns. Precedence: an explicit -dns flag
// wins (a bare -dns with no value selects 127.0.0.1, the loopback resolver
// Herd/Valet run for *.test hosts); otherwise a literal `dns` address from the
// config file is honored (PHP defaults this to 127.0.0.1). `dns: true` in the
// config means "use the system resolver", which we represent as no override.
func resolveDNS(flagVal string, flagSet bool, cfg config.Config) string {
	if flagSet {
		if strings.TrimSpace(flagVal) == "" {
			return "127.0.0.1"
		}
		return flagVal
	}
	if !cfg.DNS.UseSystem && cfg.DNS.Address != "" {
		return cfg.DNS.Address
	}
	return ""
}

// resolveConnectURL resolves the expose-server connection URL, applying the
// PHP-compatible -server-host / -server-port overrides. When -server-host is
// given without -server it fully defines the connection (default port 443 →
// wss); otherwise the host/port replace those of the resolved -server URL.
func resolveConnectURL(serverFlag string, serverSet bool, serverHost string, serverPort int, cfg config.Config) (string, error) {
	if serverHost != "" && !serverSet {
		return serverHostPortURL(serverHost, serverPort), nil
	}
	base, err := resolveServer(serverFlag, cfg)
	if err != nil {
		return "", err
	}
	if serverHost == "" && serverPort == 0 {
		return base, nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("parse server URL %q: %w", base, err)
	}
	host := u.Hostname()
	if serverHost != "" {
		host = serverHost
	}
	port := u.Port()
	if serverPort != 0 {
		port = strconv.Itoa(serverPort)
	}
	if port != "" {
		u.Host = net.JoinHostPort(host, port)
	} else {
		u.Host = host
	}
	return u.String(), nil
}

// serverHostPortURL builds a ws(s):// URL from a host and optional port,
// mirroring PHP's default of port 443 (→ wss, the secured public edge).
func serverHostPortURL(host string, port int) string {
	if port == 0 {
		port = 443
	}
	scheme := "ws"
	if port == 443 {
		scheme = "wss"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// resolveUpstreamHTTPS decides whether to forward to the origin over TLS. An
// explicit scheme in the argument always wins — a pinned https://host or
// http://host is honored verbatim, regardless of what the dev environment
// reports — so callers (e.g. Butler) can force the origin scheme by flag.
// Without a scheme, a dev environment that serves the site over HTTPS selects
// TLS so the site never issues its http→https redirect.
func resolveUpstreamHTTPS(rawHost string, site devenv.Site, siteOK bool) bool {
	switch schemeOf(rawHost) {
	case "https":
		return true
	case "http":
		return false
	default:
		return siteOK && site.Secure
	}
}

// resolveViteHotPath returns the Vite public/hot file to watch, or "" for none.
// An explicit -vite-hot always wins — even alongside -no-vite-detection, which
// governs only automatic detection. Butler passes both together and expects the
// explicit path to drive the dev tunnel.
func resolveViteHotPath(explicit string, noDetect bool, site devenv.Site, siteOK bool) string {
	if explicit != "" {
		return explicit
	}
	if noDetect {
		return ""
	}
	return detectViteHotFile(site, siteOK)
}

// detectViteHotFile returns the Laravel/Vite public/hot path to watch for a
// dev server, or "" when none can be located. It uses the project directory
// already resolved from the shared host (Butler/Herd/Valet), then falls back to
// a public/ directory in the current working directory. runViteManager
// tolerates the file not existing yet, so we only need a plausible project
// root — the hot file appearing is what starts the tunnel.
func detectViteHotFile(site devenv.Site, siteOK bool) string {
	if siteOK && site.Path != "" {
		return filepath.Join(site.Path, "public", "hot")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	if fi, err := os.Stat(filepath.Join(cwd, "public")); err != nil || !fi.IsDir() {
		return ""
	}
	return filepath.Join(cwd, "public", "hot")
}

// resolveMagicAuthSecret returns the HMAC key used to sign magic-auth cookies.
// It is derived deterministically from the auth token so cookies survive a
// client restart without persisting extra state. With no token to derive from
// it falls back to an ephemeral random secret (cookies won't outlive the run).
func resolveMagicAuthSecret(authToken string) (string, error) {
	if authToken != "" {
		sum := sha256.Sum256([]byte("expose-magic-auth-secret:" + authToken))
		return hex.EncodeToString(sum[:]), nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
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
		// tunnelRetry retries forever, as for the main tunnel. That matters
		// even more here: this tunnel lives in a goroutine nothing watches,
		// so a give-up would leave the share running with a dead dev tunnel.
		err := client.RunWithRetry(ctx, opts, tunnelRetry(logger, "vite tunnel", func(info protocol.Authenticated) string {
			scheme := opts.PublicScheme
			if scheme == "" {
				scheme = "https"
			}
			return scheme + "://" + publicHostOf(info)
		}), onConnected)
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
func runViteManager(ctx context.Context, hotPath string, base client.Options, rw *client.ViteRewrite, logger *log.Logger, appSub func() string, mainHost func() string) {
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
			vopts.MainHost = mainHost()  // app-origin URLs (no dev port) → main tunnel, not this one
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
