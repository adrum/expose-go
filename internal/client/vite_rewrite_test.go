package client

import (
	"strings"
	"testing"

	"github.com/adrum/expose-go/internal/protocol"
)

// TestViteHostRewriteDistinguishesAppFromVite verifies the Vite dev-server
// tunnel routes Vite-origin URLs (host:5173) and the HMR host to itself, but
// app-origin URLs (the same host without the dev port, e.g. Wayfinder's
// https://<site>.test/login baked from APP_URL) to the main app tunnel.
func TestViteHostRewriteDistinguishesAppFromVite(t *testing.T) {
	s := &Session{
		opts: Options{
			Upstream:        "site.test:5173",
			ViteHostRewrite: true,
			MainHost:        "app.expose.test",
			PublicScheme:    "https",
		},
		info: protocol.Authenticated{Subdomain: "app-vite", ServerHost: "expose.test"},
	}
	const vitePub = "app-vite.expose.test"

	in := strings.Join([]string{
		`import x from "https://site.test:5173/@vite/client";`,   // vite asset
		`fetch("https://site.test:5173/resources/js/app.tsx");`,  // vite asset
		`login.definition = { url: "https://site.test/login" };`, // app route (Wayfinder)
		`const dash = "https://site.test/dashboard";`,            // app route
		`__HMR_HOSTNAME__ = "site.test"; __HMR_PORT__ = 5173;`,   // HMR host + port
		`const sock = "site.test:5173/";`,                        // directSocketHost
	}, "\n")

	out := s.rewriteURLs(in)

	// Vite assets → the Vite tunnel host.
	if !strings.Contains(out, "https://"+vitePub+"/@vite/client") {
		t.Errorf("vite asset not routed to vite host:\n%s", out)
	}
	if !strings.Contains(out, "https://"+vitePub+"/resources/js/app.tsx") {
		t.Errorf("vite resource not routed to vite host:\n%s", out)
	}
	// App routes → the main app tunnel host.
	if !strings.Contains(out, `"https://app.expose.test/login"`) {
		t.Errorf("app route /login not routed to main host:\n%s", out)
	}
	if !strings.Contains(out, `"https://app.expose.test/dashboard"`) {
		t.Errorf("app route /dashboard not routed to main host:\n%s", out)
	}
	// HMR host (bare, not a URL) → the Vite tunnel host; port → 443.
	if !strings.Contains(out, `__HMR_HOSTNAME__ = "`+vitePub+`"`) {
		t.Errorf("HMR hostname not routed to vite host:\n%s", out)
	}
	if !strings.Contains(out, `__HMR_PORT__ = 443`) {
		t.Errorf("HMR port not rewritten to 443:\n%s", out)
	}
	if !strings.Contains(out, `"`+vitePub+`/"`) {
		t.Errorf("directSocketHost not routed to vite host:\n%s", out)
	}
	// The raw dev origin must not leak anywhere.
	if strings.Contains(out, "site.test") {
		t.Errorf("raw dev host still present:\n%s", out)
	}
}

// TestViteHostRewriteFallsBackToViteHostWithoutMain ensures that when the main
// host is unknown, app-origin URLs fall back to the Vite host (prior behavior)
// rather than being left pointing at the un-routable loopback origin.
func TestViteHostRewriteFallsBackToViteHostWithoutMain(t *testing.T) {
	s := &Session{
		opts: Options{
			Upstream:        "site.test:5173",
			ViteHostRewrite: true,
			MainHost:        "", // unknown
			PublicScheme:    "https",
		},
		info: protocol.Authenticated{Subdomain: "app-vite", ServerHost: "expose.test"},
	}
	out := s.rewriteURLs(`a = "https://site.test/login";`)
	if !strings.Contains(out, "https://app-vite.expose.test/login") {
		t.Fatalf("without MainHost, app URL should fall back to vite host: %s", out)
	}
}
