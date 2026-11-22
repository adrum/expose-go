package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/adrum/expose-go/internal/config"
	"github.com/adrum/expose-go/internal/devenv"
)

func TestResolveDNS(t *testing.T) {
	systemDNS := config.Config{DNS: config.DNSSetting{UseSystem: true}}
	addrDNS := config.Config{DNS: config.DNSSetting{Address: "127.0.0.1"}}
	tests := []struct {
		name    string
		val     string
		flagSet bool
		cfg     config.Config
		want    string
	}{
		{"unset with system-resolver config", "", false, systemDNS, ""},
		{"unset honors config address", "", false, addrDNS, "127.0.0.1"},
		{"flag overrides config", "8.8.8.8", true, addrDNS, "8.8.8.8"},
		{"bare flag defaults to loopback", "", true, systemDNS, "127.0.0.1"},
		{"whitespace-only value defaults to loopback", "   ", true, systemDNS, "127.0.0.1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveDNS(tc.val, tc.flagSet, tc.cfg); got != tc.want {
				t.Fatalf("resolveDNS(%q, %v) = %q, want %q", tc.val, tc.flagSet, got, tc.want)
			}
		})
	}
}

func TestResolveConnectURL(t *testing.T) {
	cfg := config.Config{
		DefaultServer: "main",
		Servers:       map[string]config.ServerSpec{"main": {Host: "expose.example.com", Port: 443}},
	}
	tests := []struct {
		name       string
		serverFlag string
		serverSet  bool
		serverHost string
		serverPort int
		want       string
	}{
		{"plain server URL", "ws://localhost:8080", true, "", 0, "ws://localhost:8080"},
		{"default server from config", "", false, "", 0, "wss://expose.example.com:443"},
		{"server-host alone defaults to 443/wss", "", false, "custom.example.com", 0, "wss://custom.example.com:443"},
		{"server-host and port alone", "", false, "custom.example.com", 8080, "ws://custom.example.com:8080"},
		{"server-host overrides resolved host", "ws://localhost:8080", true, "override.example.com", 0, "ws://override.example.com:8080"},
		{"server-port overrides resolved port", "ws://localhost:8080", true, "", 9000, "ws://localhost:9000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveConnectURL(tc.serverFlag, tc.serverSet, tc.serverHost, tc.serverPort, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("resolveConnectURL = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDetectViteHotFileFromSite(t *testing.T) {
	site := devenv.Site{Name: "app", Path: "/projects/app", Secure: true}
	want := filepath.Join("/projects/app", "public", "hot")
	if got := detectViteHotFile(site, true); got != want {
		t.Fatalf("detectViteHotFile(site) = %q, want %q", got, want)
	}
}

func TestDetectViteHotFileCwdFallback(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)

	if got := detectViteHotFile(devenv.Site{}, false); got != "" {
		t.Fatalf("no public dir should yield no hot path, got %q", got)
	}
	if err := os.Mkdir(filepath.Join(dir, "public"), 0o755); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(dir, "public", "hot")
	if got := detectViteHotFile(devenv.Site{}, false); got != want {
		t.Fatalf("detectViteHotFile = %q, want %q", got, want)
	}
}

func TestResolveUpstreamHTTPS(t *testing.T) {
	secure := devenv.Site{Path: "/p", Secure: true}
	insecure := devenv.Site{Path: "/p", Secure: false}
	tests := []struct {
		name    string
		rawHost string
		site    devenv.Site
		siteOK  bool
		want    bool
	}{
		// Explicit scheme always wins, even against detection.
		{"explicit https honored", "https://access.test", secure, true, true},
		{"explicit https honored despite insecure detection", "https://access.test", insecure, true, true},
		{"explicit http honored despite secure detection", "http://access.test", secure, true, false},
		// No scheme falls back to dev-environment detection.
		{"no scheme, secure site", "access.test", secure, true, true},
		{"no scheme, insecure site", "access.test", insecure, true, false},
		{"no scheme, no site", "access.test", devenv.Site{}, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := resolveUpstreamHTTPS(tc.rawHost, tc.site, tc.siteOK); got != tc.want {
				t.Fatalf("resolveUpstreamHTTPS(%q) = %v, want %v", tc.rawHost, got, tc.want)
			}
		})
	}
}

func TestResolveViteHotPath(t *testing.T) {
	site := devenv.Site{Path: "/proj/app"}
	detected := filepath.Join("/proj/app", "public", "hot")

	// Explicit -vite-hot always wins, even with -no-vite-detection (Butler
	// passes both).
	if got := resolveViteHotPath("/explicit/hot", true, site, true); got != "/explicit/hot" {
		t.Fatalf("explicit path with -no-vite-detection = %q, want /explicit/hot", got)
	}
	if got := resolveViteHotPath("/explicit/hot", false, site, true); got != "/explicit/hot" {
		t.Fatalf("explicit path = %q, want /explicit/hot", got)
	}
	// -no-vite-detection suppresses only auto-detection.
	if got := resolveViteHotPath("", true, site, true); got != "" {
		t.Fatalf("no-vite-detection should suppress auto-detection, got %q", got)
	}
	// No explicit path, detection on, site resolved → detected path.
	if got := resolveViteHotPath("", false, site, true); got != detected {
		t.Fatalf("auto-detected path = %q, want %q", got, detected)
	}
}

func TestSplitCommaList(t *testing.T) {
	got := splitCommaList([]string{"a, b", "c", " ,d ,"})
	want := []string{"a", "b", "c", "d"}
	if len(got) != len(want) {
		t.Fatalf("splitCommaList = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("splitCommaList[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	if splitCommaList(nil) != nil {
		t.Fatal("splitCommaList(nil) should be nil")
	}
}

func TestSchemeOf(t *testing.T) {
	cases := map[string]string{
		"site.test":         "",
		"http://site.test":  "http",
		"https://site.test": "https",
		"HTTPS://Site.test": "https",
		"localhost:3000":    "",
	}
	for in, want := range cases {
		if got := schemeOf(in); got != want {
			t.Errorf("schemeOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeUpstream(t *testing.T) {
	tests := []struct {
		in    string
		https bool
		want  string
	}{
		{"3000", false, "127.0.0.1:3000"},
		{":3000", false, "127.0.0.1:3000"},
		{"localhost:3000", false, "localhost:3000"},
		{"site.test", false, "site.test:80"},
		{"site.test", true, "site.test:443"},
		{"http://site.test", false, "site.test:80"},
		{"https://site.test", true, "site.test:443"},
		{"https://site.test:8443", true, "site.test:8443"},
		{"https://site.test/path", true, "site.test:443"},
		{"", false, ""},
	}
	for _, tc := range tests {
		if got := normalizeUpstream(tc.in, tc.https); got != tc.want {
			t.Errorf("normalizeUpstream(%q, %v) = %q, want %q", tc.in, tc.https, got, tc.want)
		}
	}
}

func TestResolveMagicAuthSecretIsDeterministicFromToken(t *testing.T) {
	a, err := resolveMagicAuthSecret("tok-123")
	if err != nil {
		t.Fatal(err)
	}
	b, err := resolveMagicAuthSecret("tok-123")
	if err != nil {
		t.Fatal(err)
	}
	if a == "" || a != b {
		t.Fatalf("same token should yield the same non-empty secret: %q vs %q", a, b)
	}

	other, err := resolveMagicAuthSecret("different")
	if err != nil {
		t.Fatal(err)
	}
	if other == a {
		t.Fatal("different tokens should yield different secrets")
	}
}

func TestResolveMagicAuthSecretRandomWithoutToken(t *testing.T) {
	a, err := resolveMagicAuthSecret("")
	if err != nil {
		t.Fatal(err)
	}
	b, err := resolveMagicAuthSecret("")
	if err != nil {
		t.Fatal(err)
	}
	if a == "" || b == "" {
		t.Fatal("ephemeral secret must be non-empty")
	}
	if a == b {
		t.Fatal("ephemeral secrets should differ between runs")
	}
}

func TestPerServerTokenAndDomain(t *testing.T) {
	selfDom := "share.example.com"
	topDom := "top.example.com"
	cfg := config.Config{
		DefaultServer: "cloud",
		AuthToken:     "top-tok",
		DefaultDomain: &topDom,
		Servers: map[string]config.ServerSpec{
			"cloud": {Host: "cloud.example", Port: 443},
			"self":  {Host: "self.example", Port: 443, AuthToken: "self-tok", DefaultDomain: &selfDom},
		},
	}
	tests := []struct {
		name       string
		serverFlag string
		domainFlag string
		wantToken  string
		wantDomain string
	}{
		{"default server without overrides falls back to top-level", "", "", "top-tok", topDom},
		{"named server uses its own token and domain", "self", "", "self-tok", selfDom},
		{"explicit server without overrides drops top-level domain", "cloud", "", "top-tok", ""},
		{"URL server is not a named server", "ws://self.example:443", "", "top-tok", ""},
		{"-domain beats the server's domain", "self", "flag.example.com", "self-tok", "flag.example.com"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, ok := selectedServer(tc.serverFlag, cfg)
			if got := configAuthToken(cfg, spec, ok); got != tc.wantToken {
				t.Fatalf("token = %q, want %q", got, tc.wantToken)
			}
			if got := resolveDomain(tc.domainFlag, tc.serverFlag != "", cfg, spec, ok); got != tc.wantDomain {
				t.Fatalf("domain = %q, want %q", got, tc.wantDomain)
			}
		})
	}
}

func TestDefaultServerOverrideApplies(t *testing.T) {
	cfg := config.Config{
		DefaultServer: "self",
		AuthToken:     "top-tok",
		Servers:       map[string]config.ServerSpec{"self": {Host: "self.example", Port: 443, AuthToken: "self-tok"}},
	}
	spec, ok := selectedServer("", cfg)
	if got := configAuthToken(cfg, spec, ok); got != "self-tok" {
		t.Fatalf("token = %q, want self-tok", got)
	}
}
