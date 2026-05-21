package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFormatFromPath(t *testing.T) {
	cases := map[string]Format{
		"/tmp/x.yaml":      FormatYAML,
		"/tmp/x.yml":       FormatYAML,
		"/tmp/x.YAML":      FormatYAML,
		"/tmp/x.php":       FormatPHP,
		"/tmp/x.PHP":       FormatPHP,
		"/tmp/x.txt":       FormatUnknown,
		"/tmp/.expose.yml": FormatYAML,
	}
	for path, want := range cases {
		if got := FormatFromPath(path); got != want {
			t.Errorf("FormatFromPath(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestLocateExplicitEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "explicit.yaml")
	if err := os.WriteFile(path, []byte("default_tld: dev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSE_CONFIG_FILE", path)
	loc, err := Locate()
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if loc.Path != path || loc.Format != FormatYAML {
		t.Fatalf("Locate = %+v", loc)
	}
}

func TestLocateExplicitEnvUnsupportedExt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "weird.txt")
	_ = os.WriteFile(path, []byte("x"), 0o644)
	t.Setenv("EXPOSE_CONFIG_FILE", path)
	if _, err := Locate(); err == nil {
		t.Fatal("expected error for unsupported extension")
	}
}

func TestLocatePrefersYAMLOverPHP(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".expose.yaml"), []byte("default_tld: a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".expose.php"), []byte("<?php return [];"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Switch cwd to dir for the duration of the test.
	old, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSE_CONFIG_FILE", "")

	loc, err := Locate()
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if loc.Format != FormatYAML {
		t.Fatalf("expected YAML to win, got %+v", loc)
	}
}

func TestLocateFallsThroughToHome(t *testing.T) {
	cwd := t.TempDir()
	home := t.TempDir()
	old, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(old) })
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Setenv("EXPOSE_CONFIG_FILE", "")
	t.Setenv("HOME", home)

	if err := os.MkdirAll(filepath.Join(home, ".expose"), 0o755); err != nil {
		t.Fatal(err)
	}
	homeConfig := filepath.Join(home, ".expose", "config.yml")
	if err := os.WriteFile(homeConfig, []byte("default_tld: home\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	loc, err := Locate()
	if err != nil {
		t.Fatalf("Locate: %v", err)
	}
	if loc.Path != homeConfig {
		t.Fatalf("Locate.Path = %q, want %q", loc.Path, homeConfig)
	}
}

func TestLocateReturnsErrNoConfig(t *testing.T) {
	cwd := t.TempDir()
	home := t.TempDir()
	old, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(old) })
	_ = os.Chdir(cwd)
	t.Setenv("EXPOSE_CONFIG_FILE", "")
	t.Setenv("HOME", home)

	if _, err := Locate(); err != ErrNoConfig {
		t.Fatalf("expected ErrNoConfig, got %v", err)
	}
}
