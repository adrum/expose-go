package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/adrum/expose-go/internal/config"
)

// loadOrDefault returns the active config and the path the next save should
// land at. Three cases:
//   - A config file exists → load it; save back to the same path.
//   - $EXPOSE_CONFIG_FILE points at a missing file → defaults; save there.
//   - No file anywhere → defaults; save to config.UserDir()/config.yaml
//     (~/.config/expose/config.yaml by default).
func loadOrDefault() (config.Config, config.Located, string, error) {
	cfg, loc, err := loadConfig()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if explicit := os.Getenv("EXPOSE_CONFIG_FILE"); explicit != "" {
				if config.FormatFromPath(explicit) == config.FormatUnknown {
					return config.Config{}, config.Located{}, "",
						fmt.Errorf("EXPOSE_CONFIG_FILE=%q has unsupported extension; use .yaml, .yml, or .php", explicit)
				}
				return config.Default(), config.Located{}, explicit, nil
			}
		}
		return config.Config{}, config.Located{}, "", err
	}
	if loc.Path != "" {
		return cfg, loc, loc.Path, nil
	}
	dir := config.UserDir()
	if dir == "" {
		return cfg, loc, "", errors.New("cannot determine home directory; set EXPOSE_CONFIG_FILE")
	}
	return cfg, loc, filepath.Join(dir, "config.yaml"), nil
}

// loadConfig wraps config.Load, noting on stderr when a legacy ~/.expose
// config is being ignored in favor of one in the newer config directory.
func loadConfig() (config.Config, config.Located, error) {
	cfg, loc, err := config.Load()
	if loc.Shadowed != "" {
		fmt.Fprintf(os.Stderr, "expose: note: using %s; ignoring %s\n", loc.Path, loc.Shadowed)
	}
	return cfg, loc, err
}

// saveTo persists cfg to the given path, honoring the path's extension to
// pick the writer. The path's directory is created if missing.
func saveTo(path string, cfg config.Config) error {
	if err := config.Save(path, cfg); err != nil {
		return fmt.Errorf("save %s: %w", path, err)
	}
	return nil
}

func runToken(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: expose token <new-token>")
	}
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	cfg.AuthToken = args[0]
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Println("wrote auth_token to", path)
	return nil
}

func runDefaultServer(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: expose default-server [<name>]")
	}
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		cfg.DefaultServer = ""
		if err := saveTo(path, cfg); err != nil {
			return err
		}
		fmt.Println("cleared default_server in", path)
		return nil
	}
	name := args[0]
	if _, ok := cfg.Servers[name]; !ok {
		return fmt.Errorf("server %q is not in the servers map; add it first with `expose servers add %s <host> <port>`", name, name)
	}
	cfg.DefaultServer = name
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("set default_server=%s in %s\n", name, path)
	return nil
}

func runDefaultDomain(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: expose default-domain [<domain>]")
	}
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		cfg.DefaultDomain = nil
		if err := saveTo(path, cfg); err != nil {
			return err
		}
		fmt.Println("cleared default_domain in", path)
		return nil
	}
	dom := args[0]
	cfg.DefaultDomain = &dom
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("set default_domain=%s in %s\n", dom, path)
	return nil
}

// runDNS sets the DNS server used to resolve the local host: an address
// (host or host:port), "system" for the system resolver, or no argument to
// reset to the default (127.0.0.1).
func runDNS(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: expose dns [<address> | system]")
	}
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	var msg string
	switch {
	case len(args) == 0:
		cfg.DNS = config.Default().DNS
		msg = "reset dns to " + dnsString(cfg.DNS)
	case args[0] == "system":
		cfg.DNS = config.DNSSetting{UseSystem: true}
		msg = "set dns to the system resolver"
	case strings.TrimSpace(args[0]) == "":
		return errors.New("dns address must not be empty; use `expose dns` to reset it")
	default:
		cfg.DNS = config.DNSSetting{Address: strings.TrimSpace(args[0])}
		msg = "set dns=" + cfg.DNS.Address
	}
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("%s in %s\n", msg, path)
	return nil
}

// dnsString renders a DNSSetting as the CLI accepts it: "system" or the address.
func dnsString(d config.DNSSetting) string {
	if d.UseSystem {
		return "system"
	}
	return d.Address
}

func runServers(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: expose servers <add|rm|rename|list|token|domain> ...")
	}
	switch args[0] {
	case "add":
		return runServersAdd(args[1:])
	case "rm", "remove", "delete":
		return runServersRm(args[1:])
	case "list", "ls":
		return runServersList(args[1:])
	case "rename", "mv":
		return runServersRename(args[1:])
	case "token":
		return runServersToken(args[1:])
	case "domain":
		return runServersDomain(args[1:])
	default:
		return fmt.Errorf("unknown `servers` subcommand %q", args[0])
	}
}

// parseInterspersed parses fs from args, allowing flags before, between, or
// after positionals (the stdlib stops at the first positional). It returns
// the positionals in order.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func runServersAdd(args []string) error {
	const usage = "usage: expose servers add <name> <host> <port> [--token <token>] [--domain <domain>]"
	fs := flag.NewFlagSet("servers add", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	token := fs.String("token", "", "auth token used when this server is selected")
	domain := fs.String("domain", "", "default domain used when this server is selected")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return errors.New(usage)
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	name, host, portStr := pos[0], pos[1], pos[2]
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return fmt.Errorf("port must be 1-65535, got %q", portStr)
	}
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	if cfg.Servers == nil {
		cfg.Servers = map[string]config.ServerSpec{}
	}
	// Re-adding an existing server updates host/port but keeps its token and
	// domain unless new ones are given.
	spec := cfg.Servers[name]
	spec.Host, spec.Port = host, port
	if set["token"] {
		spec.AuthToken = *token
	}
	if set["domain"] {
		if *domain == "" {
			spec.DefaultDomain = nil
		} else {
			d := *domain
			spec.DefaultDomain = &d
		}
	}
	cfg.Servers[name] = spec
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("added server %s=%s:%d in %s\n", name, host, port, path)
	return nil
}

func runServersRm(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: expose servers rm <name>")
	}
	name := args[0]
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	if _, ok := cfg.Servers[name]; !ok {
		return fmt.Errorf("no server named %q", name)
	}
	delete(cfg.Servers, name)
	if cfg.DefaultServer == name {
		cfg.DefaultServer = ""
		fmt.Println("note: cleared default_server because it referenced the removed server")
	}
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("removed server %s from %s\n", name, path)
	return nil
}

// runServersRename renames a server, keeping its host, port, token and
// domain, and moves default_server along with it.
func runServersRename(args []string) error {
	if len(args) != 2 {
		return errors.New("usage: expose servers rename <old> <new>")
	}
	oldName, newName := args[0], args[1]
	if strings.TrimSpace(newName) == "" {
		return errors.New("new server name must not be empty")
	}
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	spec, ok := cfg.Servers[oldName]
	if !ok {
		return fmt.Errorf("no server named %q", oldName)
	}
	if oldName == newName {
		return fmt.Errorf("server is already named %q", newName)
	}
	if _, exists := cfg.Servers[newName]; exists {
		return fmt.Errorf("a server named %q already exists; remove it first with `expose servers rm %s`", newName, newName)
	}
	delete(cfg.Servers, oldName)
	cfg.Servers[newName] = spec
	if cfg.DefaultServer == oldName {
		cfg.DefaultServer = newName
	}
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("renamed server %s to %s in %s\n", oldName, newName, path)
	return nil
}

// runServersToken sets (or, with no token, clears) a server's own auth_token.
func runServersToken(args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: expose servers token <name> [<token>]")
	}
	return updateServer(args[0], func(spec *config.ServerSpec) string {
		if len(args) == 1 {
			spec.AuthToken = ""
			return "cleared auth_token for server " + args[0]
		}
		spec.AuthToken = args[1]
		return "set auth_token for server " + args[0]
	})
}

// runServersDomain sets (or, with no domain, clears) a server's own
// default_domain.
func runServersDomain(args []string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: expose servers domain <name> [<domain>]")
	}
	return updateServer(args[0], func(spec *config.ServerSpec) string {
		if len(args) == 1 {
			spec.DefaultDomain = nil
			return "cleared default_domain for server " + args[0]
		}
		d := args[1]
		spec.DefaultDomain = &d
		return fmt.Sprintf("set default_domain=%s for server %s", d, args[0])
	})
}

// updateServer applies mutate to an existing named server and saves.
func updateServer(name string, mutate func(*config.ServerSpec) string) error {
	cfg, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	spec, ok := cfg.Servers[name]
	if !ok {
		return fmt.Errorf("no server named %q; add it first with `expose servers add %s <host> <port>`", name, name)
	}
	msg := mutate(&spec)
	cfg.Servers[name] = spec
	if err := saveTo(path, cfg); err != nil {
		return err
	}
	fmt.Printf("%s in %s\n", msg, path)
	return nil
}

// serverListEntry is one element of `expose servers list --json`. It never
// carries the token itself, only whether the server has its own.
type serverListEntry struct {
	Name          string  `json:"name"`
	Host          string  `json:"host"`
	Port          int     `json:"port"`
	Default       bool    `json:"default"`
	HasToken      bool    `json:"has_token"`
	DefaultDomain *string `json:"default_domain"`
}

// serverListEntries returns the configured servers sorted by name; an empty
// (non-nil) slice when there are none, so it marshals as [].
func serverListEntries(cfg config.Config) []serverListEntry {
	entries := make([]serverListEntry, 0, len(cfg.Servers))
	for _, name := range sortedKeys(cfg.Servers) {
		s := cfg.Servers[name]
		entries = append(entries, serverListEntry{
			Name:          name,
			Host:          s.Host,
			Port:          s.Port,
			Default:       name == cfg.DefaultServer,
			HasToken:      s.AuthToken != "",
			DefaultDomain: s.DefaultDomain,
		})
	}
	return entries
}

func runServersList(args []string) error {
	fs := flag.NewFlagSet("servers list", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "print servers as a JSON array")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: expose servers list [--json]")
	}
	cfg, _, _, err := loadOrDefault()
	if err != nil {
		return err
	}
	if *asJSON {
		out, err := json.Marshal(serverListEntries(cfg))
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	if len(cfg.Servers) == 0 {
		fmt.Println("(no servers configured)")
		return nil
	}
	for _, name := range sortedKeys(cfg.Servers) {
		s := cfg.Servers[name]
		marker := "  "
		if name == cfg.DefaultServer {
			marker = "* "
		}
		fmt.Printf("%s%s  %s:%d\n", marker, name, s.Host, s.Port)
	}
	return nil
}

// runConfig dispatches `expose config`: no arguments prints the resolved
// config as YAML; `path` prints the active config file.
func runConfig(args []string) error {
	if len(args) > 0 && args[0] == "path" {
		return runConfigPath(args[1:])
	}
	return runConfigShow(args)
}

// runConfigPath prints the config file in use, or where one would be
// created if none exists yet.
func runConfigPath(args []string) error {
	if len(args) != 0 {
		return errors.New("usage: expose config path")
	}
	_, _, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	fmt.Println(path)
	return nil
}

// configSummary is `expose config --json`: the settings the client uses at
// runtime, with tokens reduced to has_token flags.
type configSummary struct {
	Path          string            `json:"path"`
	Exists        bool              `json:"exists"`
	ShadowedPath  string            `json:"shadowed_path,omitempty"`
	HasToken      bool              `json:"has_token"`
	DefaultServer string            `json:"default_server"`
	DefaultDomain *string           `json:"default_domain"`
	DNS           string            `json:"dns"`
	Servers       []serverListEntry `json:"servers"`
}

func runConfigShow(args []string) error {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	asJSON := fs.Bool("json", false, "print a JSON summary of runtime settings (tokens redacted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: expose config [path | --json]")
	}
	cfg, loc, path, err := loadOrDefault()
	if err != nil {
		return err
	}
	if *asJSON {
		out, err := json.Marshal(configSummary{
			Path:          path,
			Exists:        loc.Path != "",
			ShadowedPath:  loc.Shadowed,
			HasToken:      cfg.AuthToken != "",
			DefaultServer: cfg.DefaultServer,
			DefaultDomain: cfg.DefaultDomain,
			DNS:           dnsString(cfg.DNS),
			Servers:       serverListEntries(cfg),
		})
		if err != nil {
			return err
		}
		fmt.Println(string(out))
		return nil
	}
	src := loc.Path
	if src == "" {
		src = "(compiled-in defaults)"
	}
	out, err := config.EncodeYAML(cfg)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "# source: %s\n", src)
	os.Stdout.Write(out)
	return nil
}

// runMigrateConfig converts the active config to YAML without touching the
// original:
//   - A config in the legacy ~/.expose directory (PHP or YAML) is written to
//     config.UserDir()/config.yaml, which takes precedence from then on.
//     Nothing else in ~/.expose (expose.db, plugins/) is read or moved.
//   - Any other PHP config gets a YAML sibling, which wins at the same
//     directory level per docs/client-config.md §2.
func runMigrateConfig(args []string) error {
	fs := flag.NewFlagSet("migrate-config", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	force := fs.Bool("force", false, "overwrite an existing YAML file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, loc, _, err := loadOrDefault()
	if err != nil {
		return err
	}
	if loc.Path == "" {
		return errors.New("no config file found to migrate; nothing to do")
	}
	yamlPath, fromLegacy := migrateTarget(loc)
	if yamlPath == "" {
		return errors.New("already YAML; nothing to migrate")
	}
	if _, statErr := os.Stat(yamlPath); statErr == nil && !*force {
		return fmt.Errorf("%s already exists; pass -force to overwrite", yamlPath)
	}
	if err := config.SaveFormat(yamlPath, cfg, config.FormatYAML); err != nil {
		return err
	}
	if fromLegacy {
		fmt.Printf("wrote %s (preserving %s and the rest of %s; the new file wins on next run)\n",
			yamlPath, loc.Path, filepath.Dir(loc.Path))
		return nil
	}
	fmt.Printf("wrote %s (preserving %s; YAML will win on next run)\n", yamlPath, loc.Path)
	return nil
}

// migrateTarget picks where migrate-config writes. fromLegacy reports that
// the source lives in ~/.expose and the target is the new config directory.
// An empty path means there is nothing to do (already YAML outside ~/.expose).
func migrateTarget(loc config.Located) (path string, fromLegacy bool) {
	legacy, user := config.LegacyDir(), config.UserDir()
	if legacy != "" && user != "" && legacy != user && filepath.Dir(loc.Path) == legacy {
		return filepath.Join(user, "config.yaml"), true
	}
	if loc.Format == config.FormatYAML {
		return "", false
	}
	return loc.Path[:len(loc.Path)-len(filepath.Ext(loc.Path))] + ".yaml", false
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// warnAboutConfigLoad turns a config.Load failure into a single, readable
// stderr line. Three shapes:
//   - loc.Path empty + ErrNotExist: $EXPOSE_CONFIG_FILE points at a file
//     that doesn't exist yet — say so and move on.
//   - loc.Path set + ErrNotExist: shouldn't happen via the normal lookup
//     (Locate's stat would have caught it earlier) but handle defensively.
//   - anything else: the file existed but couldn't be parsed.
func warnAboutConfigLoad(loc config.Located, err error) {
	if errors.Is(err, os.ErrNotExist) {
		if explicit := os.Getenv("EXPOSE_CONFIG_FILE"); explicit != "" {
			fmt.Fprintf(os.Stderr, "expose: warning: EXPOSE_CONFIG_FILE=%q does not exist; using defaults\n", explicit)
			return
		}
		// Not reachable for the normal lookup path, but degrade gracefully.
		return
	}
	if loc.Path == "" {
		fmt.Fprintf(os.Stderr, "expose: warning: ignoring config: %v\n", err)
		return
	}
	fmt.Fprintf(os.Stderr, "expose: warning: ignoring %s: %v\n", loc.Path, err)
}
