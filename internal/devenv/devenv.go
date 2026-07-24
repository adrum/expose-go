// Package devenv resolves a shared hostname (e.g. "myapp.test") to the local
// project directory that serves it, by reading the config files of the local
// development environments expose commonly runs alongside: Butler, Herd, and
// Valet. It is used to auto-detect a project's Vite dev server (public/hot)
// without the user pointing at it explicitly.
package devenv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Site is a resolved local development site.
type Site struct {
	Name   string // site name (hostname without the TLD)
	Path   string // absolute path to the project root
	Secure bool   // whether the dev environment serves it over HTTPS
}

// DetectSite resolves host to a local project directory by consulting Butler,
// Herd, and Valet (in that order). host may be a bare hostname, host:port, or a
// full URL. It returns ok=false when no environment knows the host.
func DetectSite(host string) (Site, bool) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return Site{}, false
	}
	return detectSiteIn(host, home)
}

// detectSiteIn is DetectSite with an explicit home directory, for testing.
func detectSiteIn(host, home string) (Site, bool) {
	host = normalizeHost(host)
	if host == "" {
		return Site{}, false
	}
	for _, dir := range butlerDirs(home) {
		if s, ok := resolveButler(dir, host); ok {
			return s, true
		}
	}
	for _, dir := range herdValetDirs(home) {
		if s, ok := resolveHerdValet(dir, host); ok {
			return s, true
		}
	}
	return Site{}, false
}

// normalizeHost reduces a share target to a bare lowercase hostname: it strips
// any scheme, userinfo, port, and trailing dot.
func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if i := strings.Index(host, "://"); i >= 0 {
		host = host[i+3:]
	}
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if i := strings.IndexByte(host, '@'); i >= 0 {
		host = host[i+1:]
	}
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// siteName returns the host with a trailing ".<tld>" removed.
func siteName(host, tld string) string {
	if tld != "" && strings.HasSuffix(host, "."+tld) {
		return host[:len(host)-len(tld)-1]
	}
	// Fall back to dropping the last label.
	if i := strings.LastIndexByte(host, '.'); i >= 0 {
		return host[:i]
	}
	return host
}

func isDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.IsDir()
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// --- Butler ---------------------------------------------------------------

func butlerDirs(home string) []string {
	return []string{filepath.Join(home, "Library", "Application Support", "Butler", "Config")}
}

type butlerConfig struct {
	TLD       string `json:"tld"`
	HTTPSMode string `json:"httpsMode"`
}

type butlerSite struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	TLD            string `json:"tld"`
	IsSecure       bool   `json:"isSecure"`
	ShareSubdomain string `json:"shareSubdomain"`
}

// resolveButler resolves host against a Butler config directory. It prefers the
// explicit site list (sites.json), which carries each site's exact path and
// security flag, and falls back to scanning parked directories (parked.json).
func resolveButler(dir, host string) (Site, bool) {
	if !isDir(dir) {
		return Site{}, false
	}
	var cfg butlerConfig
	readJSON(filepath.Join(dir, "butler.json"), &cfg)
	globalTLD := cfg.TLD
	if globalTLD == "" {
		globalTLD = "test"
	}

	var sites []butlerSite
	if readJSON(filepath.Join(dir, "sites.json"), &sites) {
		for _, s := range sites {
			tld := s.TLD
			if tld == "" {
				tld = globalTLD
			}
			if strings.EqualFold(s.Name+"."+tld, host) {
				return Site{Name: s.Name, Path: s.Path, Secure: s.IsSecure}, true
			}
		}
	}

	// Parked directories: <parkedDir>/<siteName> serves <siteName>.<tld>.
	var parked []string
	if readJSON(filepath.Join(dir, "parked.json"), &parked) {
		name := siteName(host, globalTLD)
		secure := cfg.HTTPSMode == "wildcard"
		for _, base := range parked {
			path := filepath.Join(base, name)
			if isDir(path) {
				return Site{Name: name, Path: path, Secure: secure}, true
			}
		}
	}
	return Site{}, false
}

// --- Herd / Valet ---------------------------------------------------------

func herdValetDirs(home string) []string {
	var dirs []string
	if runtime.GOOS == "windows" {
		dirs = append(dirs, filepath.Join(home, ".config", "herd", "config", "valet"))
	} else {
		dirs = append(dirs, filepath.Join(home, "Library", "Application Support", "Herd", "config", "valet"))
	}
	dirs = append(dirs, filepath.Join(home, ".config", "valet"))
	return dirs
}

type valetConfig struct {
	TLD   string   `json:"tld"`
	Paths []string `json:"paths"`
}

// resolveHerdValet resolves host against a Herd or Valet config directory,
// which share the same layout: config.json lists parked paths and the TLD,
// linked sites live as symlinks under Sites/, and a cert under Certificates/
// marks a site as HTTPS.
func resolveHerdValet(dir, host string) (Site, bool) {
	var cfg valetConfig
	if !readJSON(filepath.Join(dir, "config.json"), &cfg) {
		return Site{}, false
	}
	tld := cfg.TLD
	if tld == "" {
		tld = "test"
	}
	name := siteName(host, tld)
	secure := fileExists(filepath.Join(dir, "Certificates", host+".crt"))

	// Linked site: a symlink named after the site under Sites/.
	if linked := filepath.Join(dir, "Sites", name); isDir(linked) {
		if target, err := filepath.EvalSymlinks(linked); err == nil {
			return Site{Name: name, Path: target, Secure: secure}, true
		}
		return Site{Name: name, Path: linked, Secure: secure}, true
	}

	// Parked site: a directory named after the site inside a parked path.
	for _, base := range cfg.Paths {
		path := filepath.Join(base, name)
		if isDir(path) {
			return Site{Name: name, Path: path, Secure: secure}, true
		}
	}
	return Site{}, false
}

// readJSON decodes the JSON file at path into v, returning false if the file is
// missing or malformed.
func readJSON(path string, v any) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return json.Unmarshal(data, v) == nil
}
