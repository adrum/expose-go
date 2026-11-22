package config

import (
	"fmt"
	"sort"
	"strings"
)

// EncodePHP renders a Config as a tier-1 literal PHP config file.
//
// This is the "fast path" writer described in docs/client-config.md §5.2.
// It does not preserve user-added comments, whitespace, or tier-2 expressions
// — the file is regenerated from scratch with a single canonical layout.
// Use YAML if comment preservation matters.
func EncodePHP(cfg Config) []byte {
	var b strings.Builder
	const ind = "    "
	b.WriteString("<?php\n\nreturn [\n")

	// servers
	b.WriteString(ind + "'servers' => [\n")
	for _, name := range sortedKeys(cfg.Servers) {
		s := cfg.Servers[name]
		fmt.Fprintf(&b, "%s%s'%s' => [\n", ind, ind, phpEscapeSingle(name))
		fmt.Fprintf(&b, "%s%s%s'host' => '%s',\n", ind, ind, ind, phpEscapeSingle(s.Host))
		fmt.Fprintf(&b, "%s%s%s'port' => %d,\n", ind, ind, ind, s.Port)
		if s.AuthToken != "" {
			fmt.Fprintf(&b, "%s%s%s'auth_token' => '%s',\n", ind, ind, ind, phpEscapeSingle(s.AuthToken))
		}
		if s.DefaultDomain != nil {
			fmt.Fprintf(&b, "%s%s%s'default_domain' => '%s',\n", ind, ind, ind, phpEscapeSingle(*s.DefaultDomain))
		}
		fmt.Fprintf(&b, "%s%s],\n", ind, ind)
	}
	b.WriteString(ind + "],\n")

	fmt.Fprintf(&b, "%s'server_endpoint' => '%s',\n", ind, phpEscapeSingle(cfg.ServerEndpoint))
	fmt.Fprintf(&b, "%s'default_server' => '%s',\n", ind, phpEscapeSingle(cfg.DefaultServer))

	if cfg.DNS.UseSystem {
		fmt.Fprintf(&b, "%s'dns' => true,\n", ind)
	} else {
		fmt.Fprintf(&b, "%s'dns' => '%s',\n", ind, phpEscapeSingle(cfg.DNS.Address))
	}

	fmt.Fprintf(&b, "%s'auth_token' => '%s',\n", ind, phpEscapeSingle(cfg.AuthToken))
	if cfg.DefaultDomain == nil {
		fmt.Fprintf(&b, "%s'default_domain' => null,\n", ind)
	} else {
		fmt.Fprintf(&b, "%s'default_domain' => '%s',\n", ind, phpEscapeSingle(*cfg.DefaultDomain))
	}
	fmt.Fprintf(&b, "%s'default_tld' => '%s',\n", ind, phpEscapeSingle(cfg.DefaultTLD))
	fmt.Fprintf(&b, "%s'default_https' => %s,\n", ind, phpBool(cfg.DefaultHTTPS))
	fmt.Fprintf(&b, "%s'max_logged_requests' => %d,\n", ind, cfg.MaxLoggedRequests)
	fmt.Fprintf(&b, "%s'memory_limit' => '%s',\n", ind, phpEscapeSingle(cfg.MemoryLimit))

	// skip_body_log
	b.WriteString(ind + "'skip_body_log' => [\n")
	writePHPStringList(&b, ind+ind, "status", cfg.SkipBodyLog.Status)
	writePHPStringList(&b, ind+ind, "content_type", cfg.SkipBodyLog.ContentType)
	writePHPStringList(&b, ind+ind, "extension", cfg.SkipBodyLog.Extension)
	fmt.Fprintf(&b, "%s%s'size' => '%s',\n", ind, ind, phpEscapeSingle(cfg.SkipBodyLog.Size))
	b.WriteString(ind + "],\n")

	fmt.Fprintf(&b, "%s'platform_url' => '%s',\n", ind, phpEscapeSingle(cfg.PlatformURL))

	// request_plugins
	b.WriteString(ind + "'request_plugins' => [\n")
	for _, p := range cfg.RequestPlugins {
		if p.Unknown != "" {
			fmt.Fprintf(&b, "%s%s'%s',\n", ind, ind, phpEscapeSingle(p.Unknown))
			continue
		}
		if fq, ok := pluginPHPNameFromID(p.ID); ok {
			fmt.Fprintf(&b, "%s%s%s::class,\n", ind, ind, fq)
			continue
		}
		fmt.Fprintf(&b, "%s%s'%s',\n", ind, ind, phpEscapeSingle(p.ID))
	}
	b.WriteString(ind + "],\n")

	b.WriteString("];\n")
	return []byte(b.String())
}

func writePHPStringList(b *strings.Builder, ind, key string, items []string) {
	if len(items) == 0 {
		fmt.Fprintf(b, "%s'%s' => [],\n", ind, key)
		return
	}
	fmt.Fprintf(b, "%s'%s' => [\n", ind, key)
	for _, s := range items {
		fmt.Fprintf(b, "%s    '%s',\n", ind, phpEscapeSingle(s))
	}
	fmt.Fprintf(b, "%s],\n", ind)
}

// phpEscapeSingle escapes a string for inclusion inside a PHP single-quoted
// literal. Only backslash and single quote require escaping.
func phpEscapeSingle(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func phpBool(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
