package config

import (
	"reflect"
	"strings"
	"testing"
)

// TestDecodeEmbeddedDefaultPHP locks down the canonical upstream PHP config
// so any regression in the parser surfaces here as the most-likely-to-fail
// input we ship against.
func TestDecodeEmbeddedDefaultPHP(t *testing.T) {
	cfg, err := decodePHP(defaultPHPFile, "defaults/expose.php")
	if err != nil {
		t.Fatalf("decodePHP: %v", err)
	}
	want := Default()
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("decoded config != defaults:\n got %#v\nwant %#v", cfg, want)
	}
}

func TestPHPParserBareKeywords(t *testing.T) {
	src := []byte(`<?php return ['t' => true, 'f' => false, 'n' => null];`)
	v, err := parsePHPConfig(src, "x.php")
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["t"] != true || m["f"] != false || m["n"] != nil {
		t.Fatalf("got %#v", m)
	}
}

func TestPHPParserArrayFormsAreEquivalent(t *testing.T) {
	a, err := parsePHPConfig([]byte(`<?php return [1, 2, 3];`), "x.php")
	if err != nil {
		t.Fatal(err)
	}
	b, err := parsePHPConfig([]byte(`<?php return array(1, 2, 3);`), "x.php")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("[] and array() differ: %v vs %v", a, b)
	}
}

func TestPHPParserClassConst(t *testing.T) {
	src := []byte(`<?php return [\Foo\Bar::class, \Baz::class];`)
	v, err := parsePHPConfig(src, "x.php")
	if err != nil {
		t.Fatal(err)
	}
	list := v.([]any)
	if list[0] != `\Foo\Bar` || list[1] != `\Baz` {
		t.Fatalf("got %v", list)
	}
}

func TestPHPParserStringEscapes(t *testing.T) {
	src := []byte(`<?php return ["a\nb", 'c\'d', "e\\f"];`)
	v, err := parsePHPConfig(src, "x.php")
	if err != nil {
		t.Fatal(err)
	}
	list := v.([]any)
	if list[0] != "a\nb" || list[1] != "c'd" || list[2] != `e\f` {
		t.Fatalf("got %#v", list)
	}
}

func TestPHPParserNumbers(t *testing.T) {
	src := []byte(`<?php return [42, -7, 3.14, 0xff];`)
	v, err := parsePHPConfig(src, "x.php")
	if err != nil {
		t.Fatal(err)
	}
	list := v.([]any)
	if list[0].(int64) != 42 || list[1].(int64) != -7 || list[2].(float64) != 3.14 || list[3].(int64) != 255 {
		t.Fatalf("got %#v", list)
	}
}

func TestPHPParserSkipsComments(t *testing.T) {
	src := []byte(`<?php
        // comment
        # another
        /* block
           comment */
        return ['ok' => true];`)
	v, err := parsePHPConfig(src, "x.php")
	if err != nil {
		t.Fatal(err)
	}
	if v.(map[string]any)["ok"] != true {
		t.Fatalf("got %v", v)
	}
}

func TestPHPParserRejectsTier2Expressions(t *testing.T) {
	cases := []string{
		`<?php return ['a' => env('FOO')];`,
		`<?php return ['a' => 'x' . 'y'];`,
		`<?php return ['a' => $_SERVER['HOME']];`,
		`<?php return ['a' => implode(',', ['x'])];`,
	}
	for _, src := range cases {
		if _, err := parsePHPConfig([]byte(src), "x.php"); err == nil {
			t.Errorf("expected parse error for tier-2 expression: %s", src)
		} else if !strings.Contains(err.Error(), ":") {
			t.Errorf("error missing file:line: %v", err)
		}
	}
}

func TestPHPParserRejectsUnterminatedString(t *testing.T) {
	if _, err := parsePHPConfig([]byte(`<?php return ['a' => "oops];`), "x.php"); err == nil {
		t.Fatal("expected error")
	}
}

func TestPHPParserAcceptsTrailingComma(t *testing.T) {
	v, err := parsePHPConfig([]byte(`<?php return ['a' => 1, 'b' => 2,];`), "x.php")
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	if m["a"].(int64) != 1 || m["b"].(int64) != 2 {
		t.Fatalf("got %#v", m)
	}
}

func TestEncodePHPRoundTripsThroughParser(t *testing.T) {
	cfg := Default()
	dom := "example.test"
	cfg.DefaultDomain = &dom
	cfg.AuthToken = "tok-1"
	cfg.DNS = DNSSetting{UseSystem: true}
	cfg.RequestPlugins = append(cfg.RequestPlugins, PluginRef{Unknown: `\Some\Custom\Plugin`})

	out := EncodePHP(cfg)
	got, err := decodePHP(out, "encoded.php")
	if err != nil {
		t.Fatalf("re-parse: %v\n--- output ---\n%s", err, out)
	}
	if !reflect.DeepEqual(cfg, got) {
		t.Fatalf("round-trip mismatch:\n got %#v\nwant %#v\n--- encoded ---\n%s", got, cfg, out)
	}
}

func TestPhpEscapeSingle(t *testing.T) {
	cases := map[string]string{
		"plain":      "plain",
		`it's`:       `it\'s`,
		`a\b`:        `a\\b`,
		`back\'both`: `back\\\'both`,
	}
	for in, want := range cases {
		if got := phpEscapeSingle(in); got != want {
			t.Errorf("phpEscapeSingle(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPHPPerServerOverridesRoundTrip(t *testing.T) {
	src := []byte(`<?php return [
    'servers' => [
        'self' => ['host' => 'tunnel.example.com', 'port' => 443, 'auth_token' => 'self-tok', 'default_domain' => 'share.example.com'],
        'plain' => ['host' => 'other.example', 'port' => 8080, 'default_domain' => null],
    ],
    'auth_token' => 'top-tok',
];`)
	cfg, err := decodePHP(src, "x.php")
	if err != nil {
		t.Fatal(err)
	}
	self := cfg.Servers["self"]
	if self.AuthToken != "self-tok" || self.DefaultDomain == nil || *self.DefaultDomain != "share.example.com" {
		t.Fatalf("self = %#v", self)
	}
	plain := cfg.Servers["plain"]
	if plain.AuthToken != "" || plain.DefaultDomain != nil {
		t.Fatalf("plain = %#v", plain)
	}

	out := EncodePHP(cfg)
	if strings.Count(string(out), "'auth_token'") != 2 {
		t.Fatalf("expected top-level + one per-server auth_token:\n%s", out)
	}
	back, err := decodePHP(out, "x.php")
	if err != nil {
		t.Fatalf("re-decode: %v\n%s", err, out)
	}
	if !reflect.DeepEqual(back.Servers, cfg.Servers) {
		t.Fatalf("servers did not round-trip:\n got %#v\nwant %#v", back.Servers, cfg.Servers)
	}
}

func TestPHPEncodeOmitsEmptyPerServerFields(t *testing.T) {
	out := string(EncodePHP(Default()))
	if strings.Count(out, "'auth_token'") != 1 || strings.Count(out, "'default_domain'") != 1 {
		t.Fatalf("default config gained per-server keys:\n%s", out)
	}
}

func TestPHPEmptyServersArray(t *testing.T) {
	cfg, err := decodePHP([]byte(`<?php return ['servers' => []];`), "x.php")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 0 {
		t.Fatalf("servers = %#v, want empty", cfg.Servers)
	}
}

func TestPHPEmptyTopLevelArray(t *testing.T) {
	cfg, err := decodePHP([]byte(`<?php return [];`), "x.php")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("empty config should decode to defaults, got %#v", cfg)
	}
}
