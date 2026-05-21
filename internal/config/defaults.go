package config

import _ "embed"

//go:embed defaults/expose.php
var defaultPHPFile []byte

// Default returns a fresh Config populated with the values documented in
// docs/client-config.md §3. Mutating the returned value does not affect
// subsequent calls.
func Default() Config {
	return Config{
		Servers: map[string]ServerSpec{
			"main": {Host: "sharedwithexpose.com", Port: 443},
		},
		ServerEndpoint:    "https://expose.dev/api/servers",
		DefaultServer:     "main",
		DNS:               DNSSetting{Address: "127.0.0.1"},
		AuthToken:         "",
		DefaultDomain:     nil,
		DefaultTLD:        "test",
		DefaultHTTPS:      false,
		MaxLoggedRequests: 100,
		MemoryLimit:       "128M",
		SkipBodyLog: SkipBodyLog{
			Status:      []string{},
			ContentType: []string{},
			Extension:   []string{".js.map", ".css.map"},
			Size:        "1MB",
		},
		PlatformURL: "https://expose.dev",
		RequestPlugins: []PluginRef{
			{ID: "PaddleBilling"},
			{ID: "GitHub"},
			{ID: "MagicLogin"},
		},
	}
}

// DefaultPHPSource returns the canonical default config as PHP source, as
// shipped by the upstream PHP client. Used when writing a fresh PHP config.
func DefaultPHPSource() []byte { return defaultPHPFile }
