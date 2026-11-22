package config

import (
	"errors"
	"fmt"
	"strconv"
)

// decodePHP parses a tier-1 PHP literal config file. The supported grammar
// is specified in docs/client-config.md §4.1: array literals, scalars,
// `::class` constant fetch, and PHP block/line comments. Anything outside
// the grammar produces a precise file:line error so the caller (or a future
// tier-2 evaluator) can recover.
func decodePHP(data []byte, path string) (Config, error) {
	raw, err := parsePHPConfigMode(data, path, true)
	if err != nil {
		return Config{}, err
	}
	m, err := asMap(raw, "<top level>")
	if err != nil {
		return Config{}, fmt.Errorf("config: %s: expected top-level associative array, got %T", path, raw)
	}
	return phpMapToConfig(m)
}

// phpMapToConfig converts the raw any-tree produced by the PHP parser into a
// typed Config, starting from compiled-in defaults so missing keys retain
// their defaults.
func phpMapToConfig(raw map[string]any) (Config, error) {
	cfg := Default()
	var errs []error
	check := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	if v, ok := raw["servers"]; ok {
		m, err := asMap(v, "servers")
		if err != nil {
			check(err)
		} else {
			cfg.Servers = make(map[string]ServerSpec, len(m))
			for k, sv := range m {
				sm, err := asMap(sv, "servers."+k)
				if err != nil {
					check(err)
					continue
				}
				spec := ServerSpec{}
				if h, ok := sm["host"]; ok {
					s, err := asString(h, "servers."+k+".host")
					check(err)
					spec.Host = s
				}
				if p, ok := sm["port"]; ok {
					n, err := asInt(p, "servers."+k+".port")
					check(err)
					spec.Port = n
				}
				if t, ok := sm["auth_token"]; ok {
					s, err := asString(t, "servers."+k+".auth_token")
					check(err)
					spec.AuthToken = s
				}
				if d, ok := sm["default_domain"]; ok && d != nil {
					s, err := asString(d, "servers."+k+".default_domain")
					check(err)
					if err == nil {
						spec.DefaultDomain = &s
					}
				}
				cfg.Servers[k] = spec
			}
		}
	}
	if v, ok := raw["server_endpoint"]; ok {
		s, err := asString(v, "server_endpoint")
		check(err)
		cfg.ServerEndpoint = s
	}
	if v, ok := raw["default_server"]; ok {
		s, err := asString(v, "default_server")
		check(err)
		cfg.DefaultServer = s
	}
	if v, ok := raw["dns"]; ok {
		switch t := v.(type) {
		case bool:
			cfg.DNS = DNSSetting{UseSystem: t}
		case string:
			cfg.DNS = DNSSetting{Address: t}
		default:
			check(fmt.Errorf("config: key %q must be string or bool, got %T", "dns", v))
		}
	}
	if v, ok := raw["auth_token"]; ok {
		s, err := asString(v, "auth_token")
		check(err)
		cfg.AuthToken = s
	}
	if v, ok := raw["default_domain"]; ok {
		if v == nil {
			cfg.DefaultDomain = nil
		} else {
			s, err := asString(v, "default_domain")
			check(err)
			cfg.DefaultDomain = &s
		}
	}
	if v, ok := raw["default_tld"]; ok {
		s, err := asString(v, "default_tld")
		check(err)
		cfg.DefaultTLD = s
	}
	if v, ok := raw["default_https"]; ok {
		b, err := asBool(v, "default_https")
		check(err)
		cfg.DefaultHTTPS = b
	}
	if v, ok := raw["max_logged_requests"]; ok {
		n, err := asInt(v, "max_logged_requests")
		check(err)
		cfg.MaxLoggedRequests = n
	}
	if v, ok := raw["memory_limit"]; ok {
		s, err := asString(v, "memory_limit")
		check(err)
		cfg.MemoryLimit = s
	}
	if v, ok := raw["skip_body_log"]; ok {
		m, err := asMap(v, "skip_body_log")
		if err != nil {
			check(err)
		} else {
			sbl := SkipBodyLog{}
			if x, ok := m["status"]; ok {
				ss, err := asStringList(x, "skip_body_log.status")
				check(err)
				sbl.Status = ss
			}
			if x, ok := m["content_type"]; ok {
				ss, err := asStringList(x, "skip_body_log.content_type")
				check(err)
				sbl.ContentType = ss
			}
			if x, ok := m["extension"]; ok {
				ss, err := asStringList(x, "skip_body_log.extension")
				check(err)
				sbl.Extension = ss
			}
			if x, ok := m["size"]; ok {
				s, err := asString(x, "skip_body_log.size")
				check(err)
				sbl.Size = s
			}
			cfg.SkipBodyLog = sbl
		}
	}
	if v, ok := raw["platform_url"]; ok {
		s, err := asString(v, "platform_url")
		check(err)
		cfg.PlatformURL = s
	}
	if v, ok := raw["request_plugins"]; ok {
		list, err := asList(v, "request_plugins")
		if err != nil {
			check(err)
		} else {
			cfg.RequestPlugins = make([]PluginRef, 0, len(list))
			for i, item := range list {
				s, err := asString(item, fmt.Sprintf("request_plugins[%d]", i))
				if err != nil {
					check(err)
					continue
				}
				cfg.RequestPlugins = append(cfg.RequestPlugins, resolvePluginString(s))
			}
		}
	}

	if len(errs) > 0 {
		return cfg, errors.Join(errs...)
	}
	return cfg, nil
}

func asString(v any, key string) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("config: key %q must be string, got %T", key, v)
	}
	return s, nil
}

func asBool(v any, key string) (bool, error) {
	b, ok := v.(bool)
	if !ok {
		return false, fmt.Errorf("config: key %q must be bool, got %T", key, v)
	}
	return b, nil
}

func asInt(v any, key string) (int, error) {
	switch n := v.(type) {
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case float64:
		return int(n), nil
	}
	return 0, fmt.Errorf("config: key %q must be int, got %T", key, v)
}

func asMap(v any, key string) (map[string]any, error) {
	// PHP has one array type: an empty `[]` parses as a list but is equally
	// valid as an empty map.
	if l, ok := v.([]any); ok && len(l) == 0 {
		return map[string]any{}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("config: key %q must be map, got %T", key, v)
	}
	return m, nil
}

func asList(v any, key string) ([]any, error) {
	l, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("config: key %q must be list, got %T", key, v)
	}
	return l, nil
}

func asStringList(v any, key string) ([]string, error) {
	l, err := asList(v, key)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(l))
	for i, item := range l {
		s, err := asString(item, fmt.Sprintf("%s[%d]", key, i))
		if err != nil {
			return nil, err
		}
		out[i] = s
	}
	return out, nil
}

// formatInt64 is a small helper exposed for the parser when it needs to use
// integer keys as PHP map indices. Kept in this file to avoid an import in
// the parser proper.
func formatInt64(n int64) string { return strconv.FormatInt(n, 10) }
