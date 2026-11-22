package config

import (
	"bytes"
	"fmt"

	"gopkg.in/yaml.v3"
)

// decodeYAML decodes a YAML config file, starting from compiled-in defaults
// so that missing keys retain their default values.
//
// A servers key present in the file replaces the default servers map
// instead of merging into it (yaml.v3 adds to a non-nil map), so servers
// removed from the file — including the default "main" — stay removed.
func decodeYAML(data []byte) (Config, error) {
	cfg := Default()
	var probe struct {
		Servers *yaml.Node `yaml:"servers"`
	}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return Config{}, fmt.Errorf("config: yaml parse: %w", err)
	}
	if probe.Servers != nil {
		cfg.Servers = map[string]ServerSpec{}
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: yaml parse: %w", err)
	}
	return cfg, nil
}

// EncodeYAML serializes cfg to YAML.
func EncodeYAML(cfg Config) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	_ = enc.Close()
	return buf.Bytes(), nil
}

// MarshalYAML serializes DNSSetting as either a bool (true → system resolver)
// or a string (address).
func (d DNSSetting) MarshalYAML() (any, error) {
	if d.UseSystem {
		return true, nil
	}
	return d.Address, nil
}

// UnmarshalYAML accepts either a bool or a string for the dns key.
func (d *DNSSetting) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("config: dns must be a scalar (string or bool)")
	}
	switch node.Tag {
	case "!!bool":
		var b bool
		if err := node.Decode(&b); err != nil {
			return err
		}
		*d = DNSSetting{UseSystem: b}
		return nil
	case "!!str":
		var s string
		if err := node.Decode(&s); err != nil {
			return err
		}
		*d = DNSSetting{Address: s}
		return nil
	}
	return fmt.Errorf("config: dns: unsupported scalar tag %q", node.Tag)
}

// MarshalYAML emits a PluginRef as its identifier string (or the unknown FQ
// name for plugins introduced by newer clients).
func (p PluginRef) MarshalYAML() (any, error) {
	if p.Unknown != "" {
		return p.Unknown, nil
	}
	return p.ID, nil
}

// UnmarshalYAML accepts either a short id or a fully-qualified PHP class name.
func (p *PluginRef) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	*p = resolvePluginString(s)
	return nil
}
