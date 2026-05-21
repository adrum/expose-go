package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Load resolves the active config file via Locate and decodes it. When no
// file exists, it returns the compiled-in defaults and an empty Located —
// callers can detect this case via loc.Path == "".
func Load() (Config, Located, error) {
	loc, err := Locate()
	if err != nil {
		if errors.Is(err, ErrNoConfig) {
			return Default(), Located{}, nil
		}
		return Config{}, Located{}, err
	}
	cfg, err := LoadFile(loc.Path, loc.Format)
	if err != nil {
		return Config{}, loc, err
	}
	return cfg, loc, nil
}

// LoadFile decodes a single config file at the given path. If format is
// FormatUnknown it is inferred from the file extension.
func LoadFile(path string, format Format) (Config, error) {
	if format == FormatUnknown {
		format = FormatFromPath(path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	switch format {
	case FormatYAML:
		return decodeYAML(data)
	case FormatPHP:
		return decodePHP(data, path)
	}
	return Config{}, fmt.Errorf("config: unknown format for %q", path)
}

// Save writes cfg to path using the format implied by the path's extension.
func Save(path string, cfg Config) error {
	return SaveFormat(path, cfg, FormatFromPath(path))
}

// SaveFormat writes cfg to path in the given format.
func SaveFormat(path string, cfg Config, format Format) error {
	var (
		data []byte
		err  error
	)
	switch format {
	case FormatYAML:
		data, err = EncodeYAML(cfg)
	case FormatPHP:
		data = EncodePHP(cfg)
	default:
		return fmt.Errorf("config: cannot save %q: unknown format", path)
	}
	if err != nil {
		return err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
