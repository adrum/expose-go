// Package config loads and persists expose client configuration files.
//
// The shape, lookup order, and read/write rules are specified in
// docs/client-config.md. This package implements:
//
//   - Lookup order (§2)
//   - YAML reading and writing (§3 + §5.1)
//   - PHP tier-1 literal reading and literal-regen writing (§4.1 + §5.2)
//
// Tier-2 PHP expression evaluation (env(), concat, etc.) and the AST-preserve
// PHP writer are not yet implemented; the PHP reader returns a precise
// file:line error for any expression outside the tier-1 grammar.
package config

import "fmt"

// Config is the in-memory representation of an expose client config file.
// Field order mirrors docs/client-config.md §3.
type Config struct {
	Servers           map[string]ServerSpec `yaml:"servers"`
	ServerEndpoint    string                `yaml:"server_endpoint"`
	DefaultServer     string                `yaml:"default_server"`
	DNS               DNSSetting            `yaml:"dns"`
	AuthToken         string                `yaml:"auth_token"`
	DefaultDomain     *string               `yaml:"default_domain"`
	DefaultTLD        string                `yaml:"default_tld"`
	DefaultHTTPS      bool                  `yaml:"default_https"`
	MaxLoggedRequests int                   `yaml:"max_logged_requests"`
	MemoryLimit       string                `yaml:"memory_limit"`
	SkipBodyLog       SkipBodyLog           `yaml:"skip_body_log"`
	PlatformURL       string                `yaml:"platform_url"`
	RequestPlugins    []PluginRef           `yaml:"request_plugins"`
}

// ServerSpec describes a single named expose-server.
//
// AuthToken and DefaultDomain are optional per-server overrides. When the
// server is selected (via -server <name> or default_server) and a field is
// set, it wins over the top-level auth_token / default_domain. Left empty,
// the top-level values apply, so configs without them behave as before.
type ServerSpec struct {
	Host          string  `yaml:"host"`
	Port          int     `yaml:"port"`
	AuthToken     string  `yaml:"auth_token,omitempty"`
	DefaultDomain *string `yaml:"default_domain,omitempty"`
}

// DNSSetting is either a literal address (e.g. "127.0.0.1") or the sentinel
// "use the system resolver" (true). It serializes as string-or-bool to match
// the PHP and YAML representations.
type DNSSetting struct {
	UseSystem bool
	Address   string
}

// SkipBodyLog controls which response bodies the inspector keeps in memory.
type SkipBodyLog struct {
	Status      []string `yaml:"status"`
	ContentType []string `yaml:"content_type"`
	Extension   []string `yaml:"extension"`
	Size        string   `yaml:"size"`
}

// PluginRef is a reference to a request-plugin.
//
// For built-in plugins (PaddleBilling, GitHub, MagicLogin), ID holds the
// short identifier. For plugins introduced by a newer PHP client that this
// build does not recognize, Unknown holds the original fully-qualified PHP
// class name so the config round-trips without data loss. The runtime
// should log and skip plugins where Unknown is non-empty.
type PluginRef struct {
	ID      string
	Unknown string
}

// Built-in request plugins, mapped between the YAML short id (left) and the
// fully-qualified PHP class name produced by `\Some\Ns\Class::class` (right).
var pluginPHPNames = map[string]string{
	"PaddleBilling": `\Expose\Client\Logger\Plugins\PaddleBillingPlugin`,
	"GitHub":        `\Expose\Client\Logger\Plugins\GitHubPlugin`,
	"MagicLogin":    `\Expose\Client\Logger\Plugins\MagicLoginPlugin`,
}

func pluginIDFromPHPName(phpName string) (string, bool) {
	for id, fq := range pluginPHPNames {
		if fq == phpName {
			return id, true
		}
	}
	return "", false
}

func pluginPHPNameFromID(id string) (string, bool) {
	fq, ok := pluginPHPNames[id]
	return fq, ok
}

// resolvePluginString maps a string from either a PHP `::class` value or a
// YAML short id into a PluginRef. Unknown values pass through verbatim.
func resolvePluginString(s string) PluginRef {
	if id, ok := pluginIDFromPHPName(s); ok {
		return PluginRef{ID: id}
	}
	if _, ok := pluginPHPNameFromID(s); ok {
		return PluginRef{ID: s}
	}
	return PluginRef{Unknown: s}
}

// String returns a human-readable rendering of a PluginRef.
func (p PluginRef) String() string {
	if p.Unknown != "" {
		return fmt.Sprintf("plugin(unknown=%q)", p.Unknown)
	}
	return p.ID
}
