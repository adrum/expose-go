package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestYAMLRoundTripDefaults(t *testing.T) {
	cfg := Default()
	out, err := EncodeYAML(cfg)
	if err != nil {
		t.Fatalf("EncodeYAML: %v", err)
	}
	got, err := decodeYAML(out)
	if err != nil {
		t.Fatalf("decodeYAML: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(cfg, got) {
		t.Fatalf("round-trip mismatch:\n got %#v\nwant %#v\n--- yaml ---\n%s", got, cfg, out)
	}
}

func TestYAMLDNSAsBool(t *testing.T) {
	cfg := Default()
	cfg.DNS = DNSSetting{UseSystem: true}
	out, err := EncodeYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "dns: true") {
		t.Fatalf("expected `dns: true`, got\n%s", out)
	}
	got, err := decodeYAML(out)
	if err != nil {
		t.Fatal(err)
	}
	if !got.DNS.UseSystem {
		t.Fatalf("DNS.UseSystem lost on round-trip: %+v", got.DNS)
	}
}

func TestYAMLDNSAsString(t *testing.T) {
	in := []byte(`dns: 8.8.8.8` + "\n")
	cfg, err := decodeYAML(in)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DNS.UseSystem || cfg.DNS.Address != "8.8.8.8" {
		t.Fatalf("DNS = %+v", cfg.DNS)
	}
}

func TestYAMLDefaultDomainNull(t *testing.T) {
	cfg, err := decodeYAML([]byte("default_domain: null\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultDomain != nil {
		t.Fatalf("expected nil, got %v", *cfg.DefaultDomain)
	}
}

func TestYAMLPluginIdentifiers(t *testing.T) {
	in := []byte(`request_plugins:
  - GitHub
  - \Expose\Client\Logger\Plugins\PaddleBillingPlugin
  - \Some\Custom\Plugin
`)
	cfg, err := decodeYAML(in)
	if err != nil {
		t.Fatal(err)
	}
	want := []PluginRef{
		{ID: "GitHub"},
		{ID: "PaddleBilling"},
		{Unknown: `\Some\Custom\Plugin`},
	}
	if !reflect.DeepEqual(cfg.RequestPlugins, want) {
		t.Fatalf("plugins = %#v, want %#v", cfg.RequestPlugins, want)
	}
}

func TestYAMLMissingKeysKeepDefaults(t *testing.T) {
	// Empty document; everything should be defaults.
	cfg, err := decodeYAML([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("decoding {} did not yield defaults:\n got %#v\nwant %#v", cfg, Default())
	}
}

func TestYAMLMalformedReturnsError(t *testing.T) {
	if _, err := decodeYAML([]byte(":\n  - not valid: yaml: ::: ")); err == nil {
		t.Fatal("expected parse error")
	}
}

func TestYAMLPerServerOverridesRoundTrip(t *testing.T) {
	src := []byte(`servers:
  self:
    host: tunnel.example.com
    port: 443
    auth_token: self-tok
    default_domain: share.example.com
  plain:
    host: other.example
    port: 8080
`)
	cfg, err := decodeYAML(src)
	if err != nil {
		t.Fatal(err)
	}
	self := cfg.Servers["self"]
	if self.AuthToken != "self-tok" || self.DefaultDomain == nil || *self.DefaultDomain != "share.example.com" {
		t.Fatalf("self = %#v", self)
	}
	out, err := EncodeYAML(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "auth_token:") != 2 {
		t.Fatalf("plain server should not emit auth_token:\n%s", out)
	}
	back, err := decodeYAML(out)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Servers, cfg.Servers) {
		t.Fatalf("servers did not round-trip:\n got %#v\nwant %#v", back.Servers, cfg.Servers)
	}
}

func TestYAMLServersReplaceDefaults(t *testing.T) {
	cfg, err := decodeYAML([]byte("servers:\n  self:\n    host: self.example\n    port: 443\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Servers["main"]; ok || len(cfg.Servers) != 1 {
		t.Fatalf("servers = %#v, want only self", cfg.Servers)
	}
	cfg, err = decodeYAML([]byte("servers: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 0 {
		t.Fatalf("servers = %#v, want empty", cfg.Servers)
	}
	cfg, err = decodeYAML([]byte("auth_token: x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Servers["main"]; !ok {
		t.Fatal("missing servers key should keep the default main server")
	}
}
