package main

import (
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/adrum/expose-go/internal/config"
)

// withConfigFile points EXPOSE_CONFIG_FILE at a fresh path in t.TempDir
// and returns it. The file does not exist yet — the first mutator that
// runs creates it.
func withConfigFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	t.Setenv("EXPOSE_CONFIG_FILE", path)
	return path
}

func loadOrDie(t *testing.T, path string) config.Config {
	t.Helper()
	cfg, err := config.LoadFile(path, config.FormatYAML)
	if err != nil {
		t.Fatalf("loadFile %s: %v", path, err)
	}
	return cfg
}

func TestTokenWritesNewFile(t *testing.T) {
	path := withConfigFile(t)
	if err := runToken([]string{"new-token-123"}); err != nil {
		t.Fatal(err)
	}
	cfg := loadOrDie(t, path)
	if cfg.AuthToken != "new-token-123" {
		t.Fatalf("AuthToken = %q", cfg.AuthToken)
	}
}

func TestTokenRejectsBadUsage(t *testing.T) {
	withConfigFile(t)
	if err := runToken(nil); err == nil {
		t.Fatal("expected usage error")
	}
	if err := runToken([]string{"a", "b"}); err == nil {
		t.Fatal("expected usage error")
	}
}

func TestDefaultServerSetAndClear(t *testing.T) {
	path := withConfigFile(t)
	if err := runServersAdd([]string{"prod", "x.example", "443"}); err != nil {
		t.Fatal(err)
	}
	if err := runDefaultServer([]string{"prod"}); err != nil {
		t.Fatal(err)
	}
	if loadOrDie(t, path).DefaultServer != "prod" {
		t.Fatal("default_server not set")
	}
	if err := runDefaultServer(nil); err != nil {
		t.Fatal(err)
	}
	if got := loadOrDie(t, path).DefaultServer; got != "" {
		t.Fatalf("expected cleared default_server, got %q", got)
	}
}

func TestDefaultServerRequiresKnownName(t *testing.T) {
	withConfigFile(t)
	if err := runDefaultServer([]string{"nope"}); err == nil {
		t.Fatal("expected error for unknown server")
	}
}

func TestDefaultDomainSetAndClear(t *testing.T) {
	path := withConfigFile(t)
	if err := runDefaultDomain([]string{"whitelabel.example.com"}); err != nil {
		t.Fatal(err)
	}
	if d := loadOrDie(t, path).DefaultDomain; d == nil || *d != "whitelabel.example.com" {
		t.Fatalf("default_domain not set: %v", d)
	}
	if err := runDefaultDomain(nil); err != nil {
		t.Fatal(err)
	}
	if d := loadOrDie(t, path).DefaultDomain; d != nil {
		t.Fatalf("expected nil, got %q", *d)
	}
}

func TestServersAddValidatesPort(t *testing.T) {
	withConfigFile(t)
	for _, p := range []string{"0", "65536", "notaport", "-1"} {
		if err := runServersAdd([]string{"x", "h", p}); err == nil {
			t.Errorf("expected error for port %q", p)
		}
	}
}

func TestServersRmClearsDefaultServer(t *testing.T) {
	path := withConfigFile(t)
	if err := runServersAdd([]string{"prod", "x.example", "443"}); err != nil {
		t.Fatal(err)
	}
	if err := runDefaultServer([]string{"prod"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersRm([]string{"prod"}); err != nil {
		t.Fatal(err)
	}
	cfg := loadOrDie(t, path)
	if _, ok := cfg.Servers["prod"]; ok {
		t.Error("prod still in servers map")
	}
	if cfg.DefaultServer != "" {
		t.Errorf("default_server not cleared: %q", cfg.DefaultServer)
	}
}

func TestServersRmUnknownErrors(t *testing.T) {
	withConfigFile(t)
	if err := runServersRm([]string{"nope"}); err == nil {
		t.Fatal("expected error for unknown server")
	}
}

// TestPHPRoundTripPreservesShape exercises the corner of the lookup that
// matters most for backwards compat: a user already on `config.php` should
// see their mutation land in PHP (not silently get a new YAML file).
func TestPHPMutationRoundTrips(t *testing.T) {
	dir := t.TempDir()
	phpPath := filepath.Join(dir, "config.php")
	if err := os.WriteFile(phpPath, config.DefaultPHPSource(), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSE_CONFIG_FILE", phpPath)

	if err := runToken([]string{"php-token"}); err != nil {
		t.Fatal(err)
	}
	// Reload through the PHP parser — proves the writer still produces
	// a tier-1 literal PHP file.
	cfg, err := config.LoadFile(phpPath, config.FormatPHP)
	if err != nil {
		t.Fatalf("re-parse PHP: %v", err)
	}
	if cfg.AuthToken != "php-token" {
		t.Fatalf("AuthToken = %q", cfg.AuthToken)
	}
}

func TestMigrateConfigPHPToYAML(t *testing.T) {
	dir := t.TempDir()
	phpPath := filepath.Join(dir, "config.php")
	if err := os.WriteFile(phpPath, config.DefaultPHPSource(), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSE_CONFIG_FILE", phpPath)

	if err := runMigrateConfig(nil); err != nil {
		t.Fatal(err)
	}
	yamlPath := strings.TrimSuffix(phpPath, ".php") + ".yaml"
	if _, err := os.Stat(yamlPath); err != nil {
		t.Fatalf("yaml file not written: %v", err)
	}
	// PHP must still be on disk.
	if _, err := os.Stat(phpPath); err != nil {
		t.Errorf("PHP file should be preserved: %v", err)
	}
	// Re-migrating without -force must error.
	if err := runMigrateConfig(nil); err == nil {
		t.Error("expected error when YAML already exists without -force")
	}
	if err := runMigrateConfig([]string{"-force"}); err != nil {
		t.Errorf("-force should overwrite: %v", err)
	}
}

// The dev-server tunnel's public host must be derived from the main tunnel's
// and never random: asking the server for "" got a new subdomain on every
// reconnect, so pages the browser had already loaded kept requesting assets
// from a host that no longer existed (404 at the server, surfaced in the
// browser as a CORS failure with a null status).
func TestViteSubdomain(t *testing.T) {
	if got := viteSubdomain("z8qrbfjxoz"); got != "z8qrbfjxoz-vite" {
		t.Errorf("viteSubdomain = %q, want %q", got, "z8qrbfjxoz-vite")
	}
	// Stable across calls — a reconnect must reuse the same name.
	if viteSubdomain("abc") != viteSubdomain("abc") {
		t.Error("viteSubdomain is not deterministic")
	}
	// Empty means "main tunnel not authenticated yet"; the caller waits rather
	// than requesting a random subdomain.
	if got := viteSubdomain(""); got != "" {
		t.Errorf("viteSubdomain(\"\") = %q, want \"\"", got)
	}
}

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	runErr := fn()
	os.Stdout = orig
	w.Close()
	out, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatal(runErr)
	}
	return string(out)
}

func TestServersAddWithTokenAndDomainFlags(t *testing.T) {
	path := withConfigFile(t)
	if err := runServersAdd([]string{"self", "self.example", "443", "--token", "self-tok", "--domain", "share.example.com"}); err != nil {
		t.Fatal(err)
	}
	s := loadOrDie(t, path).Servers["self"]
	if s.AuthToken != "self-tok" || s.DefaultDomain == nil || *s.DefaultDomain != "share.example.com" {
		t.Fatalf("self = %#v", s)
	}
	// Re-adding with a new port keeps the token and domain.
	if err := runServersAdd([]string{"--token=", "self", "self.example", "8443"}); err != nil {
		t.Fatal(err)
	}
	s = loadOrDie(t, path).Servers["self"]
	if s.Port != 8443 || s.AuthToken != "" || s.DefaultDomain == nil {
		t.Fatalf("after re-add = %#v", s)
	}
}

func TestServersTokenAndDomainSetAndClear(t *testing.T) {
	path := withConfigFile(t)
	if err := runServersAdd([]string{"self", "self.example", "443"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersToken([]string{"self", "tok"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersDomain([]string{"self", "d.example"}); err != nil {
		t.Fatal(err)
	}
	s := loadOrDie(t, path).Servers["self"]
	if s.AuthToken != "tok" || s.DefaultDomain == nil || *s.DefaultDomain != "d.example" {
		t.Fatalf("self = %#v", s)
	}
	if err := runServersToken([]string{"self"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersDomain([]string{"self"}); err != nil {
		t.Fatal(err)
	}
	s = loadOrDie(t, path).Servers["self"]
	if s.AuthToken != "" || s.DefaultDomain != nil {
		t.Fatalf("not cleared: %#v", s)
	}
	if err := runServersToken([]string{"nope", "tok"}); err == nil {
		t.Fatal("expected error for unknown server")
	}
}

func TestServersListJSON(t *testing.T) {
	if out, _ := json.Marshal(serverListEntries(config.Config{})); string(out) != "[]" {
		t.Fatalf("empty list = %s, want []", out)
	}
	withConfigFile(t)
	if err := runServersRm([]string{"main"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersAdd([]string{"self", "self.example", "443", "--token", "secret-tok"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersAdd([]string{"alt", "alt.example", "8080"}); err != nil {
		t.Fatal(err)
	}
	if err := runDefaultServer([]string{"self"}); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() error { return runServersList([]string{"--json"}) })
	if strings.Contains(out, "secret-tok") {
		t.Fatalf("token leaked into list output: %s", out)
	}
	var got []serverListEntry
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal %q: %v", out, err)
	}
	want := []serverListEntry{
		{Name: "alt", Host: "alt.example", Port: 8080},
		{Name: "self", Host: "self.example", Port: 443, Default: true, HasToken: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v\nwant %#v", got, want)
	}
}

// isolateHome clears EXPOSE_CONFIG_FILE/XDG_CONFIG_HOME, points HOME at a
// fresh dir, and chdirs to an empty one so only test-written configs exist.
func isolateHome(t *testing.T) string {
	t.Helper()
	t.Chdir(t.TempDir())
	home := t.TempDir()
	t.Setenv("EXPOSE_CONFIG_FILE", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", home)
	return home
}

func TestNewConfigGoesToUserConfigDir(t *testing.T) {
	home := isolateHome(t)
	if err := runToken([]string{"tok"}); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, ".config", "expose", "config.yaml")
	if loadOrDie(t, want).AuthToken != "tok" {
		t.Fatal("token not written to new config dir")
	}
	if _, err := os.Stat(filepath.Join(home, ".expose")); !os.IsNotExist(err) {
		t.Fatalf("~/.expose should not be created, stat err = %v", err)
	}
}

func TestEditsStayInLegacyConfig(t *testing.T) {
	home := isolateHome(t)
	legacy := filepath.Join(home, ".expose", "config.php")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("<?php return ['auth_token' => 'old'];"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runToken([]string{"new"}); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(legacy, config.FormatPHP)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthToken != "new" {
		t.Fatalf("legacy token = %q, want new", cfg.AuthToken)
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "expose")); !os.IsNotExist(err) {
		t.Fatalf("new config dir should not be created, stat err = %v", err)
	}
}

func TestMigrateConfigFromLegacyDir(t *testing.T) {
	home := isolateHome(t)
	legacyDir := filepath.Join(home, ".expose")
	if err := os.MkdirAll(filepath.Join(legacyDir, "plugins"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Mirrors a real machine: PHP config, a YAML made by an older
	// migrate-config, and PHP-client state that must be left alone.
	files := map[string]string{
		"config.php":  "<?php return ['auth_token' => 'php-tok'];",
		"config.yaml": "auth_token: yaml-tok\n",
		"expose.db":   "db",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(legacyDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runMigrateConfig(nil); err != nil {
		t.Fatal(err)
	}
	newCfg := filepath.Join(home, ".config", "expose", "config.yaml")
	if got := loadOrDie(t, newCfg).AuthToken; got != "yaml-tok" {
		t.Fatalf("migrated token = %q, want yaml-tok (the YAML wins in ~/.expose)", got)
	}
	for name, body := range files {
		b, err := os.ReadFile(filepath.Join(legacyDir, name))
		if err != nil || string(b) != body {
			t.Fatalf("%s changed or removed: %q, %v", name, b, err)
		}
	}
	if _, err := os.Stat(filepath.Join(legacyDir, "plugins")); err != nil {
		t.Fatalf("plugins dir: %v", err)
	}
	// The new file now wins, and a second run has nothing to do.
	loc, err := config.Locate()
	if err != nil || loc.Path != newCfg {
		t.Fatalf("Locate = %+v, %v; want %s", loc, err, newCfg)
	}
	if err := runMigrateConfig(nil); err == nil {
		t.Fatal("expected already-YAML error on second run")
	}
}

func TestMigrateConfigPHPSiblingOutsideLegacyDir(t *testing.T) {
	isolateHome(t)
	path := filepath.Join(t.TempDir(), "custom.php")
	if err := os.WriteFile(path, []byte("<?php return ['auth_token' => 'x'];"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSE_CONFIG_FILE", path)
	if err := runMigrateConfig(nil); err != nil {
		t.Fatal(err)
	}
	if loadOrDie(t, strings.TrimSuffix(path, ".php")+".yaml").AuthToken != "x" {
		t.Fatal("sibling YAML not written")
	}
}

func TestDNSSetSystemAndReset(t *testing.T) {
	path := withConfigFile(t)
	if err := runDNS([]string{"127.0.0.1:65053"}); err != nil {
		t.Fatal(err)
	}
	if d := loadOrDie(t, path).DNS; d.UseSystem || d.Address != "127.0.0.1:65053" {
		t.Fatalf("dns = %#v", d)
	}
	if err := runDNS([]string{"system"}); err != nil {
		t.Fatal(err)
	}
	if d := loadOrDie(t, path).DNS; !d.UseSystem {
		t.Fatalf("dns = %#v, want system", d)
	}
	if err := runDNS(nil); err != nil {
		t.Fatal(err)
	}
	if d := loadOrDie(t, path).DNS; d != config.Default().DNS {
		t.Fatalf("dns = %#v, want default", d)
	}
	if err := runDNS([]string{" "}); err == nil {
		t.Fatal("expected error for blank address")
	}
	if err := runDNS([]string{"a", "b"}); err == nil {
		t.Fatal("expected usage error")
	}
}

func TestConfigPath(t *testing.T) {
	home := isolateHome(t)
	want := filepath.Join(home, ".config", "expose", "config.yaml")
	if got := strings.TrimSpace(captureStdout(t, func() error { return runConfig([]string{"path"}) })); got != want {
		t.Fatalf("no config: path = %q, want %q", got, want)
	}
	legacy := filepath.Join(home, ".expose", "config.php")
	if err := os.MkdirAll(filepath.Dir(legacy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, []byte("<?php return [];"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(captureStdout(t, func() error { return runConfig([]string{"path"}) })); got != legacy {
		t.Fatalf("legacy config: path = %q, want %q", got, legacy)
	}
}

func TestConfigJSONRedactsTokens(t *testing.T) {
	path := withConfigFile(t)
	if err := runToken([]string{"top-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersAdd([]string{"self", "self.example", "443", "--token", "srv-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := runDNS([]string{"system"}); err != nil {
		t.Fatal(err)
	}
	if err := runDefaultDomain([]string{"share.example.com"}); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() error { return runConfig([]string{"--json"}) })
	if strings.Contains(out, "secret") {
		t.Fatalf("token leaked: %s", out)
	}
	var got configSummary
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal %q: %v", out, err)
	}
	if got.Path != path || !got.Exists || !got.HasToken || got.DNS != "system" ||
		got.DefaultDomain == nil || *got.DefaultDomain != "share.example.com" || got.DefaultServer != "main" {
		t.Fatalf("summary = %+v", got)
	}
	var self *serverListEntry
	for i := range got.Servers {
		if got.Servers[i].Name == "self" {
			self = &got.Servers[i]
		}
	}
	if self == nil || !self.HasToken {
		t.Fatalf("servers = %+v", got.Servers)
	}
}

func TestHelpFlagNeverMutatesConfig(t *testing.T) {
	path := withConfigFile(t)
	cmds := [][]string{
		{"dns", "--help"},
		{"token", "-h"},
		{"default-domain", "--help"},
		{"default-server", "-help"},
		{"servers", "token", "main", "--help"},
		{"servers", "add", "x", "h", "443", "-h"},
		{"migrate-config", "--help"},
	}
	for _, args := range cmds {
		out := captureStdout(t, func() error { return dispatch(args) })
		if !strings.Contains(out, "usage: expose "+args[0]) {
			t.Errorf("%v: help not printed, got %q", args, out)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("help wrote a config file (stat err = %v)", err)
	}
}

func TestHelpCommand(t *testing.T) {
	for _, c := range catalog() {
		out := captureStdout(t, func() error { return dispatch([]string{"help", c.Name}) })
		if !strings.HasPrefix(out, "usage: "+c.Usage) {
			t.Errorf("help %s = %q", c.Name, out)
		}
	}
	out := captureStdout(t, func() error { return dispatch([]string{"help", "servers", "add"}) })
	if !strings.Contains(out, "-token <string>") {
		t.Errorf("help servers add = %q", out)
	}
	if out := captureStdout(t, func() error { return dispatch([]string{"help"}) }); !strings.Contains(out, "expose servers list") {
		t.Errorf("root help = %q", out)
	}
	if err := dispatch([]string{"help", "nope"}); err == nil {
		t.Error("expected error for unknown help topic")
	}
}

func TestHelpShareListsRealFlags(t *testing.T) {
	out := captureStdout(t, func() error { return dispatch([]string{"share", "--help"}) })
	fs, _ := newShareFlagSet()
	fs.VisitAll(func(f *flag.Flag) {
		if !strings.Contains(out, "  -"+f.Name) {
			t.Errorf("share help missing -%s", f.Name)
		}
	})
}

func TestHelpJSONCatalog(t *testing.T) {
	out := captureStdout(t, func() error { return dispatch([]string{"help", "--json"}) })
	var got struct {
		Name     string       `json:"name"`
		Commands []commandDoc `json:"commands"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out)
	}
	byName := map[string]commandDoc{}
	var walk func([]commandDoc)
	walk = func(cs []commandDoc) {
		for _, c := range cs {
			byName[c.Name] = c
			walk(c.Subcommands)
		}
	}
	walk(got.Commands)
	for _, name := range []string{"share", "dns", "servers list", "servers token", "config", "config path"} {
		if _, ok := byName[name]; !ok {
			t.Errorf("catalog missing %q", name)
		}
	}
	if !byName["dns"].MutatesConfig || byName["servers list"].MutatesConfig {
		t.Error("mutates_config wrong for dns / servers list")
	}
	if byName["servers list"].JSONOutput == "" || byName["config"].JSONOutput == "" {
		t.Error("json_output missing")
	}
	if len(byName["share"].Flags) < 10 {
		t.Errorf("share flags = %d", len(byName["share"].Flags))
	}
}

func TestHelpManualCoversEveryCommand(t *testing.T) {
	out := captureStdout(t, func() error { return dispatch([]string{"help", "--all"}) })
	for _, c := range catalog() {
		if !strings.Contains(out, "usage: "+c.Usage) {
			t.Errorf("manual missing %s", c.Name)
		}
	}
	if !strings.Contains(out, "~/.config/expose") {
		t.Error("manual missing config lookup section")
	}
}

func TestServersRenameKeepsSettingsAndDefault(t *testing.T) {
	for _, ext := range []string{"yaml", "php"} {
		t.Run(ext, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config."+ext)
			t.Setenv("EXPOSE_CONFIG_FILE", path)
			if err := runServersAdd([]string{"old", "self.example", "8443", "--token", "tok", "--domain", "d.example"}); err != nil {
				t.Fatal(err)
			}
			if err := runDefaultServer([]string{"old"}); err != nil {
				t.Fatal(err)
			}
			if err := runServersRename([]string{"old", "new"}); err != nil {
				t.Fatal(err)
			}
			cfg, err := config.LoadFile(path, config.FormatUnknown)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := cfg.Servers["old"]; ok {
				t.Fatal("old name still present")
			}
			s := cfg.Servers["new"]
			if s.Host != "self.example" || s.Port != 8443 || s.AuthToken != "tok" || s.DefaultDomain == nil || *s.DefaultDomain != "d.example" {
				t.Fatalf("new = %#v", s)
			}
			if cfg.DefaultServer != "new" {
				t.Fatalf("default_server = %q, want new", cfg.DefaultServer)
			}
		})
	}
}

func TestServersRenameRefusesBadNames(t *testing.T) {
	withConfigFile(t)
	if err := runServersAdd([]string{"a", "a.example", "443"}); err != nil {
		t.Fatal(err)
	}
	if err := runServersAdd([]string{"b", "b.example", "443"}); err != nil {
		t.Fatal(err)
	}
	cases := [][]string{{"a", "b"}, {"nope", "c"}, {"a", "a"}, {"a", " "}, {"a"}}
	for _, args := range cases {
		if err := runServersRename(args); err == nil {
			t.Errorf("rename %v: expected error", args)
		}
	}
	// A refused rename through dispatch exits non-zero via main's error path.
	if err := dispatch([]string{"servers", "rename", "a", "b"}); err == nil {
		t.Error("dispatch rename onto existing name: expected error")
	}
}
