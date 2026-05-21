package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadFileYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("default_tld: dev\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path, FormatUnknown) // infer
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultTLD != "dev" {
		t.Fatalf("DefaultTLD = %q", cfg.DefaultTLD)
	}
	if cfg.DefaultServer != "main" { // came from defaults
		t.Fatalf("defaults not applied for unspecified keys: %+v", cfg)
	}
}

func TestLoadFallsBackToDefaultsWhenNothingFound(t *testing.T) {
	cwd := t.TempDir()
	home := t.TempDir()
	old, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(old) })
	_ = os.Chdir(cwd)
	t.Setenv("EXPOSE_CONFIG_FILE", "")
	t.Setenv("HOME", home)

	cfg, loc, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loc.Path != "" {
		t.Fatalf("expected empty Located, got %+v", loc)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatal("expected defaults")
	}
}

func TestSaveYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "config.yaml")
	if err := Save(path, Default()); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := LoadFile(path, FormatYAML)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, Default()) {
		t.Fatalf("saved YAML did not round-trip")
	}
}

func TestSavePHP(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.php")
	cfg := Default()
	dom := "x.example"
	cfg.DefaultDomain = &dom
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	got, err := LoadFile(path, FormatPHP)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, cfg) {
		t.Fatalf("saved PHP did not round-trip:\n got %#v\nwant %#v", got, cfg)
	}
}

func TestSaveRejectsUnknownFormat(t *testing.T) {
	if err := Save(filepath.Join(t.TempDir(), "config.txt"), Default()); err == nil {
		t.Fatal("expected error for unknown extension")
	}
}
