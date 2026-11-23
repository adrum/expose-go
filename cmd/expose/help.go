package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// The help catalog is the single source for root usage, per-command help,
// the full manual (`expose help --all`) and the machine-readable catalog
// (`expose help --json`). It is compiled into the binary, so the docs ship
// with every build and tools like Butler can discover commands by running
// the CLI instead of parsing text.

// flagDoc describes one flag.
type flagDoc struct {
	Name       string `json:"name"`
	Type       string `json:"type"` // string | int | bool
	Default    string `json:"default,omitempty"`
	Usage      string `json:"usage"`
	Repeatable bool   `json:"repeatable,omitempty"`
}

// commandDoc describes one command or subcommand.
type commandDoc struct {
	Name          string       `json:"name"`
	Usage         string       `json:"usage"`
	Summary       string       `json:"summary"`
	Description   string       `json:"description,omitempty"`
	Flags         []flagDoc    `json:"flags,omitempty"`
	MutatesConfig bool         `json:"mutates_config"`
	JSONOutput    string       `json:"json_output,omitempty"` // shape printed by --json, when supported
	Subcommands   []commandDoc `json:"subcommands,omitempty"`
}

const serverEntryJSON = `{"name","host","port","default","has_token","default_domain"}`

const configLookupText = `Config files are looked up in this order; the first match wins, and at
each location YAML is preferred over PHP:
  1. $EXPOSE_CONFIG_FILE (extension picks the format)
  2. ./.expose.{yaml,yml,php} in the current directory
  3. ${XDG_CONFIG_HOME:-~/.config}/expose/config.{yaml,yml,php}
     (%APPDATA%\expose on Windows)
  4. ~/.expose/config.{yaml,yml,php} (the PHP client's location)
New configs are created at (3). Edits go back to whichever file was found.

When a named server is selected (-server <name> or default_server), its
own auth_token and default_domain take precedence over the top-level ones.
Flags (-token/-auth, -domain) override both.`

// catalog returns the documented commands in display order.
func catalog() []commandDoc {
	shareFS, _ := newShareFlagSet()
	sharePortFS, _ := newSharePortFlagSet()
	return []commandDoc{
		{
			Name:    "share",
			Usage:   "expose share [flags] <local-host>",
			Summary: "open a tunnel to a local site (the default when no subcommand matches)",
			Description: `Shares <local-host> (a site name, host, host:port or URL) through an
expose-server. "expose <local-host>" without "share" does the same.`,
			Flags: flagDocs(shareFS),
		},
		{
			Name:    "share-port",
			Usage:   "expose share-port [flags] <local-port>",
			Summary: "expose a raw TCP port through the server's TCP range",
			Flags:   flagDocs(sharePortFS),
		},
		{
			Name:          "token",
			Usage:         "expose token <token>",
			Summary:       "save the top-level auth token",
			Description:   `Used for any server that has no token of its own (see "expose servers token").`,
			MutatesConfig: true,
		},
		{
			Name:    "default-server",
			Usage:   "expose default-server [<name>]",
			Summary: "set (or, with no name, clear) the default server",
			Description: `default_server is the configured server used when "expose share" runs
without -server. The name must already exist (see "expose servers add").`,
			MutatesConfig: true,
		},
		{
			Name:    "default-domain",
			Usage:   "expose default-domain [<domain>]",
			Summary: "set (or, with no domain, clear) the default custom domain",
			Description: `The custom public domain requested when sharing. It is not used when
-server is passed explicitly; a server's own domain (see "expose servers
domain") is.`,
			MutatesConfig: true,
		},
		{
			Name:    "dns",
			Usage:   "expose dns [<address> | system]",
			Summary: "set the DNS server for local hosts (no argument resets to 127.0.0.1)",
			Description: `Resolves the local host you share through <address>, given as host or
host:port (e.g. 127.0.0.1 for Valet/Herd, 127.0.0.1:65053 for Butler).
"system" uses the system resolver. The share flag -dns overrides it for
one run.`,
			MutatesConfig: true,
		},
		{
			Name:    "servers",
			Usage:   "expose servers <subcommand>",
			Summary: "manage named expose-servers",
			Description: `A server's own token and domain take precedence over the top-level ones
whenever that server is selected (via -server <name> or default_server).`,
			Subcommands: []commandDoc{
				{
					Name:    "servers add",
					Usage:   "expose servers add <name> <host> <port> [--token <token>] [--domain <domain>]",
					Summary: "add or update a server",
					Description: `Re-adding an existing server keeps its token and domain unless new ones
are given; --token "" or --domain "" clears them. Flags may appear
anywhere in the arguments.`,
					Flags: []flagDoc{
						{Name: "token", Type: "string", Usage: "auth token used when this server is selected"},
						{Name: "domain", Type: "string", Usage: "default domain used when this server is selected"},
					},
					MutatesConfig: true,
				},
				{
					Name:          "servers rm",
					Usage:         "expose servers rm <name>",
					Summary:       "remove a server (clears default_server if it pointed there)",
					MutatesConfig: true,
				},
				{
					Name:    "servers rename",
					Usage:   "expose servers rename <old> <new>",
					Summary: "rename a server, keeping its host, port, token and domain",
					Description: `default_server follows the rename when it pointed at <old>. Fails if
<old> doesn't exist or <new> already does.`,
					MutatesConfig: true,
				},
				{
					Name:    "servers list",
					Usage:   "expose servers list [--json]",
					Summary: `list servers; "*" marks the default`,
					Flags: []flagDoc{
						{Name: "json", Type: "bool", Default: "false", Usage: "print a JSON array; tokens are never printed"},
					},
					JSONOutput: "[" + serverEntryJSON + ", ...]",
				},
				{
					Name:          "servers token",
					Usage:         "expose servers token <name> [<token>]",
					Summary:       "set (or, with no token, clear) a server's own auth token",
					MutatesConfig: true,
				},
				{
					Name:          "servers domain",
					Usage:         "expose servers domain <name> [<domain>]",
					Summary:       "set (or, with no domain, clear) a server's own default domain",
					MutatesConfig: true,
				},
			},
		},
		{
			Name:    "config",
			Usage:   "expose config [--json]",
			Summary: "print the resolved config (--json: summary with tokens redacted)",
			Description: `Prints the resolved config as YAML; the source file goes to stderr.
--json prints the settings the client uses at runtime, never tokens.`,
			Flags: []flagDoc{
				{Name: "json", Type: "bool", Default: "false", Usage: "print a JSON summary; tokens are never printed"},
			},
			JSONOutput: `{"path","exists","shadowed_path"(only when set),"has_token","default_server","default_domain","dns","servers":[` + serverEntryJSON + `, ...]}`,
			Subcommands: []commandDoc{
				{
					Name:    "config path",
					Usage:   "expose config path",
					Summary: "print the config file in use, or where a new one would be created",
				},
			},
		},
		{
			Name:    "migrate-config",
			Usage:   "expose migrate-config [-force]",
			Summary: "convert the config to YAML, keeping the original",
			Description: `A config in ~/.expose (PHP or YAML) is written to
~/.config/expose/config.yaml, which takes precedence from then on;
expose.db and plugins/ stay where they are. A PHP config elsewhere gets a
config.yaml next to it. Nothing is deleted.`,
			Flags: []flagDoc{
				{Name: "force", Type: "bool", Default: "false", Usage: "overwrite an existing target file"},
			},
			MutatesConfig: true,
		},
		{
			Name:    "version",
			Usage:   "expose version",
			Summary: "print the client version",
		},
		{
			Name:    "help",
			Usage:   "expose help [<command> | --all | --json]",
			Summary: "show help for a command, the full manual (--all) or a JSON catalog (--json)",
			Description: `"expose <command> --help" is the same as "expose help <command>".
--json prints {"name","version","commands":[...]} describing every command,
its flags, whether it changes the config file, and any --json output shape.`,
		},
	}
}

// flagDocs lists the flags defined on fs, in name order.
func flagDocs(fs *flag.FlagSet) []flagDoc {
	var out []flagDoc
	fs.VisitAll(func(f *flag.Flag) {
		d := flagDoc{Name: f.Name, Usage: f.Usage, Default: f.DefValue}
		switch v := f.Value.(type) {
		case *stringSlice:
			d.Type, d.Repeatable, d.Default = "string", true, ""
		case interface{ IsBoolFlag() bool }:
			if v.IsBoolFlag() {
				d.Type = "bool"
			}
		}
		if d.Type == "" {
			if _, err := fmt.Sscan(f.DefValue, new(int)); err == nil && f.DefValue != "" {
				d.Type = "int"
			} else {
				d.Type = "string"
			}
		}
		out = append(out, d)
	})
	return out
}

// findCommand looks up a command or subcommand by its space-joined name.
func findCommand(name string) (commandDoc, bool) {
	var walk func([]commandDoc) (commandDoc, bool)
	walk = func(cmds []commandDoc) (commandDoc, bool) {
		for _, c := range cmds {
			if c.Name == name {
				return c, true
			}
			if sub, ok := walk(c.Subcommands); ok {
				return sub, true
			}
		}
		return commandDoc{}, false
	}
	return walk(catalog())
}

// isHelpArg reports whether a is one of the help flags.
func isHelpArg(a string) bool {
	switch a {
	case "-h", "-help", "--help":
		return true
	}
	return false
}

// wantsHelp reports whether args (after the command name) ask for help, so
// a mutator never mistakes "--help" for a value and writes it to config.
func wantsHelp(args []string) bool {
	for _, a := range args {
		if isHelpArg(a) {
			return true
		}
	}
	return false
}

// helpTopic names the most specific documented command in args, e.g.
// ["servers","add","x"] → "servers add", ["servers"] → "servers".
func helpTopic(args []string) string {
	if len(args) >= 2 {
		if _, ok := findCommand(args[0] + " " + args[1]); ok {
			return args[0] + " " + args[1]
		}
	}
	return args[0]
}

// runHelp handles `expose help [<command...> | --all | --json]`.
func runHelp(args []string) error {
	if len(args) == 0 {
		printRootUsage(os.Stdout)
		return nil
	}
	switch args[0] {
	case "--all", "-all":
		printManual(os.Stdout)
		return nil
	case "--json", "-json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false) // keep <local-host> readable
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Name     string       `json:"name"`
			Version  string       `json:"version"`
			Commands []commandDoc `json:"commands"`
		}{"expose", Version, catalog()})
	}
	return printCommandHelp(helpTopic(args))
}

// printCommandHelp prints help for one command (or subcommand) to stdout.
func printCommandHelp(name string) error {
	c, ok := findCommand(name)
	if !ok {
		return fmt.Errorf("no help for %q; run `expose help` for the command list", name)
	}
	writeCommand(os.Stdout, c)
	return nil
}

func writeCommand(w io.Writer, c commandDoc) {
	fmt.Fprintf(w, "usage: %s\n\n%s\n", c.Usage, c.Summary)
	if c.Description != "" {
		fmt.Fprintf(w, "\n%s\n", c.Description)
	}
	if len(c.Flags) > 0 {
		fmt.Fprintln(w, "\nflags:")
		for _, f := range c.Flags {
			arg := ""
			if f.Type != "bool" {
				arg = " <" + f.Type + ">"
			}
			extra := ""
			if f.Repeatable {
				extra = " (repeatable)"
			} else if f.Default != "" && f.Default != "false" && f.Default != "0" {
				extra = " (default " + f.Default + ")"
			}
			fmt.Fprintf(w, "  -%s%s\n      %s%s\n", f.Name, arg, f.Usage, extra)
		}
	}
	if c.JSONOutput != "" {
		fmt.Fprintf(w, "\n--json output:\n  %s\n", c.JSONOutput)
	}
	if len(c.Subcommands) > 0 {
		fmt.Fprintln(w, "\nsubcommands:")
		for _, s := range c.Subcommands {
			fmt.Fprintf(w, "  %s\n      %s\n", s.Usage, s.Summary)
		}
	}
}

// printRootUsage prints the one-line-per-command overview.
func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	for _, c := range catalog() {
		if len(c.Subcommands) == 0 || c.Name == "config" {
			fmt.Fprintf(w, "  %s\n      %s\n", c.Usage, c.Summary)
		}
		for _, s := range c.Subcommands {
			fmt.Fprintf(w, "  %s\n      %s\n", s.Usage, s.Summary)
		}
	}
	fmt.Fprintln(w, "\nRun \"expose help <command>\" for details, or \"expose help --all\" for the full manual.")
}

// printManual prints every command's full help plus the config overview.
func printManual(w io.Writer) {
	fmt.Fprintf(w, "EXPOSE %s\n\nexpose shares local sites through an expose-server.\n\n%s\n", Version, configLookupText)
	var walk func([]commandDoc)
	walk = func(cmds []commandDoc) {
		for _, c := range cmds {
			fmt.Fprintf(w, "\n%s\n%s\n", strings.ToUpper(c.Name), strings.Repeat("=", len(c.Name)))
			writeCommand(w, c)
			walk(c.Subcommands)
		}
	}
	walk(catalog())
}
