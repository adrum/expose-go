package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Format identifies the on-disk encoding of a config file.
type Format int

const (
	FormatUnknown Format = iota
	FormatPHP
	FormatYAML
)

// String returns a lowercase name for the format.
func (f Format) String() string {
	switch f {
	case FormatPHP:
		return "php"
	case FormatYAML:
		return "yaml"
	}
	return "unknown"
}

// FormatFromPath returns the Format implied by a file extension.
func FormatFromPath(path string) Format {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".php":
		return FormatPHP
	case ".yaml", ".yml":
		return FormatYAML
	}
	return FormatUnknown
}

// Located describes a resolved config file. Path is empty when no file
// exists at any of the lookup paths.
type Located struct {
	Path   string
	Format Format
	// Shadowed is a legacy ~/.expose config that also exists but is ignored
	// because a config in UserDir() won. Empty when there is none.
	Shadowed string
}

// ErrNoConfig is returned by Locate when no config file exists in any of
// the documented locations. Callers should fall back to compiled-in defaults.
var ErrNoConfig = errors.New("config: no file found")

// Locate implements the lookup order in docs/client-config.md §2.
//
//  1. $EXPOSE_CONFIG_FILE — explicit path; extension decides format.
//  2. ./.expose.{yaml,yml,php} in the current working directory.
//  3. config.{yaml,yml,php} in UserDir() (~/.config/expose by default).
//  4. ~/.expose/config.{yaml,yml,php}, the legacy PHP-client location.
//
// YAML wins over PHP at the same directory level.
func Locate() (Located, error) {
	if explicit := os.Getenv("EXPOSE_CONFIG_FILE"); explicit != "" {
		f := FormatFromPath(explicit)
		if f == FormatUnknown {
			return Located{}, fmt.Errorf("config: EXPOSE_CONFIG_FILE %q: unsupported extension (use .yaml, .yml, or .php)", explicit)
		}
		if _, err := os.Stat(explicit); err != nil {
			return Located{}, err
		}
		return Located{Path: explicit, Format: f}, nil
	}

	if loc, ok := probe(".", ".expose"); ok {
		return loc, nil
	}

	legacy := LegacyDir()
	if dir := UserDir(); dir != "" {
		if loc, ok := probe(dir, "config"); ok {
			if legacy != "" && legacy != dir {
				if old, ok := probe(legacy, "config"); ok {
					loc.Shadowed = old.Path
				}
			}
			return loc, nil
		}
	}

	if legacy != "" {
		if loc, ok := probe(legacy, "config"); ok {
			return loc, nil
		}
	}

	return Located{}, ErrNoConfig
}

// UserDir is the default per-user config directory, where new configs are
// created: $XDG_CONFIG_HOME/expose when set, otherwise %APPDATA%\expose on
// Windows and ~/.config/expose elsewhere. Empty if no home can be found.
func UserDir() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && filepath.IsAbs(x) {
		return filepath.Join(x, "expose")
	}
	if runtime.GOOS == "windows" {
		if d, err := os.UserConfigDir(); err == nil && d != "" {
			return filepath.Join(d, "expose")
		}
	}
	if home := homeDir(); home != "" {
		return filepath.Join(home, ".config", "expose")
	}
	return ""
}

// LegacyDir is ~/.expose, the PHP client's config directory. It is still
// read (after UserDir) but no longer chosen for new configs. Empty if no
// home can be found.
func LegacyDir() string {
	if home := homeDir(); home != "" {
		return filepath.Join(home, ".expose")
	}
	return ""
}

// probe looks for `<base>.{yaml,yml,php}` in dir, first match wins.
func probe(dir, base string) (Located, bool) {
	for _, ext := range []string{".yaml", ".yml", ".php"} {
		p := filepath.Join(dir, base+ext)
		if _, err := os.Stat(p); err == nil {
			return Located{Path: p, Format: FormatFromPath(p)}, true
		}
	}
	return Located{}, false
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if runtime.GOOS == "windows" {
		return os.Getenv("USERPROFILE")
	}
	return os.Getenv("HOME")
}
