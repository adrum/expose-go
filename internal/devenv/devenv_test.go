package devenv

import (
	"os"
	"path/filepath"
	"testing"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"myapp.test":          "myapp.test",
		"http://myapp.test":   "myapp.test",
		"https://myapp.test/": "myapp.test",
		"myapp.test:443":      "myapp.test",
		"user@myapp.test:80":  "myapp.test",
		"MyApp.Test":          "myapp.test",
		"myapp.test.":         "myapp.test",
	}
	for in, want := range cases {
		if got := normalizeHost(in); got != want {
			t.Errorf("normalizeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestButlerLinkedSite(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, "Library", "Application Support", "Butler", "Config")
	writeFile(t, filepath.Join(cfgDir, "butler.json"), `{"tld":"test","httpsMode":"wildcard"}`)
	writeFile(t, filepath.Join(cfgDir, "sites.json"),
		`[{"name":"access","path":"/proj/access","tld":"test","isSecure":true},
		  {"name":"insecure","path":"/proj/insecure","tld":"test","isSecure":false}]`)

	for _, host := range []string{"access.test", "http://access.test", "access.test:443"} {
		site, ok := detectSiteIn(host, home)
		if !ok {
			t.Fatalf("%s: expected a match", host)
		}
		if site.Path != "/proj/access" || !site.Secure {
			t.Fatalf("%s: got %+v", host, site)
		}
	}

	site, ok := detectSiteIn("insecure.test", home)
	if !ok || site.Secure {
		t.Fatalf("insecure.test should resolve but not be secure: %+v ok=%v", site, ok)
	}
}

func TestButlerParkedSite(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, "Library", "Application Support", "Butler", "Config")
	parkedRoot := filepath.Join(home, "Herd")
	if err := os.MkdirAll(filepath.Join(parkedRoot, "blog"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(cfgDir, "butler.json"), `{"tld":"test","httpsMode":"wildcard"}`)
	writeFile(t, filepath.Join(cfgDir, "sites.json"), `[]`)
	writeFile(t, filepath.Join(cfgDir, "parked.json"), `[`+quote(parkedRoot)+`]`)

	site, ok := detectSiteIn("blog.test", home)
	if !ok {
		t.Fatal("blog.test should resolve via parked path")
	}
	if site.Path != filepath.Join(parkedRoot, "blog") || !site.Secure {
		t.Fatalf("got %+v", site)
	}

	if _, ok := detectSiteIn("missing.test", home); ok {
		t.Fatal("a non-existent parked dir must not resolve")
	}
}

func TestHerdParkedAndSecure(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, "Library", "Application Support", "Herd", "config", "valet")
	sitesRoot := filepath.Join(home, "code")
	if err := os.MkdirAll(filepath.Join(sitesRoot, "myapp"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(cfgDir, "config.json"), `{"tld":"test","paths":[`+quote(sitesRoot)+`]}`)
	// A cert marks the site as HTTPS.
	writeFile(t, filepath.Join(cfgDir, "Certificates", "myapp.test.crt"), "cert")

	site, ok := detectSiteIn("myapp.test", home)
	if !ok {
		t.Fatal("myapp.test should resolve via Herd parked path")
	}
	if site.Path != filepath.Join(sitesRoot, "myapp") || !site.Secure {
		t.Fatalf("got %+v", site)
	}
}

func TestValetLinkedSiteInsecure(t *testing.T) {
	home := t.TempDir()
	cfgDir := filepath.Join(home, ".config", "valet")
	target := filepath.Join(home, "projects", "linked-app")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(cfgDir, "config.json"), `{"tld":"test","paths":[]}`)
	// Symlink Sites/linked-app -> the project.
	if err := os.MkdirAll(filepath.Join(cfgDir, "Sites"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(cfgDir, "Sites", "linked-app")); err != nil {
		t.Fatal(err)
	}

	site, ok := detectSiteIn("linked-app.test", home)
	if !ok {
		t.Fatal("linked-app.test should resolve via Valet Sites symlink")
	}
	// The resolver evaluates symlinks, so compare against the real path (on
	// macOS the temp dir itself lives under /private/var).
	wantPath, _ := filepath.EvalSymlinks(target)
	if site.Path != wantPath {
		t.Fatalf("path = %q, want %q", site.Path, wantPath)
	}
	if site.Secure {
		t.Fatal("no cert present, site should be insecure")
	}
}

func TestButlerWinsOverHerd(t *testing.T) {
	home := t.TempDir()
	butler := filepath.Join(home, "Library", "Application Support", "Butler", "Config")
	writeFile(t, filepath.Join(butler, "butler.json"), `{"tld":"test"}`)
	writeFile(t, filepath.Join(butler, "sites.json"),
		`[{"name":"shared","path":"/butler/shared","tld":"test","isSecure":true}]`)

	herd := filepath.Join(home, "Library", "Application Support", "Herd", "config", "valet")
	sitesRoot := filepath.Join(home, "code")
	if err := os.MkdirAll(filepath.Join(sitesRoot, "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(herd, "config.json"), `{"tld":"test","paths":[`+quote(sitesRoot)+`]}`)

	site, ok := detectSiteIn("shared.test", home)
	if !ok || site.Path != "/butler/shared" {
		t.Fatalf("Butler should take precedence: %+v ok=%v", site, ok)
	}
}

func TestNoEnvironmentNoMatch(t *testing.T) {
	home := t.TempDir()
	if _, ok := detectSiteIn("anything.test", home); ok {
		t.Fatal("no config files present should yield no match")
	}
	if _, ok := detectSiteIn("", home); ok {
		t.Fatal("empty host should yield no match")
	}
}

// quote returns a JSON string literal for a path, escaping backslashes so the
// fixtures are valid JSON on Windows too.
func quote(s string) string {
	out := make([]rune, 0, len(s)+2)
	out = append(out, '"')
	for _, r := range s {
		if r == '\\' || r == '"' {
			out = append(out, '\\')
		}
		out = append(out, r)
	}
	out = append(out, '"')
	return string(out)
}
