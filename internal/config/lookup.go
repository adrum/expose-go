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
}

// ErrNoConfig is returned by Locate when no config file exists in any of
// the documented locations. Callers should fall back to compiled-in defaults.
var ErrNoConfig = errors.New("config: no file found")

// Locate implements the lookup order in docs/client-config.md §2.
//
//  1. $EXPOSE_CONFIG_FILE — explicit path; extension decides format.
//  2. ./.expose.{yaml,yml,php} in the current working directory.
//  3. ~/.expose/config.{yaml,yml,php} in the user home directory.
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

	if home := homeDir(); home != "" {
		dir := filepath.Join(home, ".expose")
		if loc, ok := probe(dir, "config"); ok {
			return loc, nil
		}
	}

	return Located{}, ErrNoConfig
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
