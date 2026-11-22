package main

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// commandHelp is the long-form help for each config subcommand, shown by
// `expose help <command>` and `expose <command> -h|--help`. share and
// share-port print their own flag-driven help instead.
var commandHelp = map[string]string{
	"token": `usage: expose token <token>

Saves the top-level auth_token, used for any server that has no token of
its own (see "expose servers token").`,

	"default-server": `usage: expose default-server [<name>]

Sets default_server, the configured server used when "expose share" runs
without -server. With no name, clears it. The name must already exist
(see "expose servers add").`,

	"default-domain": `usage: expose default-domain [<domain>]

Sets the top-level default_domain, the custom public domain requested when
sharing. With no domain, clears it. It is not used when -server is passed
explicitly; a server's own domain (see "expose servers domain") is.`,

	"dns": `usage: expose dns [<address> | system]

Sets the DNS server used to resolve the local host you share, as host or
host:port (e.g. 127.0.0.1 for Valet/Herd, 127.0.0.1:65053 for Butler).
"system" uses the system resolver. With no argument, resets to 127.0.0.1.
The share flag -dns overrides it for one run.`,

	"servers": `usage: expose servers <subcommand>

Manages the named expose-servers in config. A server's own token and domain
take precedence over the top-level ones whenever that server is selected
(via -server <name> or default_server).

subcommands:
  add <name> <host> <port> [--token <token>] [--domain <domain>]
        add or update a server; re-adding keeps its token and domain
        unless new ones are given (--token "" / --domain "" clears them)
  rm <name>
        remove a server (clears default_server if it pointed there)
  list [--json]
        list servers; "*" marks the default. --json prints
        [{"name","host","port","default","has_token","default_domain"}]
        and never prints tokens
  token <name> [<token>]
        set or, with no token, clear a server's own auth_token
  domain <name> [<domain>]
        set or, with no domain, clear a server's own default_domain`,

	"config": `usage: expose config [--json]
       expose config path

Prints the resolved config as YAML (the source file goes to stderr).
--json prints a summary of the settings the client uses: path, exists,
shadowed_path, has_token, default_server, default_domain, dns and servers.
Tokens are never printed in JSON.
"path" prints the config file in use, or where a new one would be created.

Lookup order: $EXPOSE_CONFIG_FILE, ./.expose.{yaml,yml,php},
${XDG_CONFIG_HOME:-~/.config}/expose/config.* (%APPDATA%\expose on
Windows), then ~/.expose/config.*. New configs are created in the
~/.config/expose location.`,

	"migrate-config": `usage: expose migrate-config [-force]

Converts the active config to YAML without deleting anything. A config in
~/.expose (PHP or YAML) is written to ~/.config/expose/config.yaml, which
takes precedence from then on; expose.db and plugins/ stay where they are.
A PHP config elsewhere gets a config.yaml next to it. -force overwrites an
existing target.`,

	"version": `usage: expose version

Prints the client version.`,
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

// runHelp handles `expose help [<command>]`.
func runHelp(args []string) error {
	if len(args) == 0 {
		printRootUsage(os.Stdout)
		return nil
	}
	return printCommandHelp(args[0])
}

// printCommandHelp prints help for one command to stdout.
func printCommandHelp(cmd string) error {
	switch cmd {
	case "share":
		return runShare([]string{"-h"})
	case "share-port":
		return runSharePort([]string{"-h"})
	}
	text, ok := commandHelp[cmd]
	if !ok {
		return fmt.Errorf("no help for %q; run `expose help` for the command list", cmd)
	}
	fmt.Println(strings.TrimSpace(text))
	return nil
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  expose share [flags] <local-host>     open a tunnel (default when no subcommand matches)
  expose share-port [flags] <local-port> expose a raw TCP port through the server's TCP range
  expose token <new-token>              persist a new auth token
  expose default-server [<name>]        set (or clear) the default server
  expose default-domain [<domain>]      set (or clear) the default custom domain
  expose dns [<address> | system]       set the DNS server for local hosts (no arg resets to 127.0.0.1)
  expose servers add <name> <host> <port> [--token <token>] [--domain <domain>]
  expose servers rm  <name>
  expose servers list [--json]
  expose servers token  <name> [<token>]   set (or clear) a server's own auth token
  expose servers domain <name> [<domain>]  set (or clear) a server's own default domain
  expose config [--json]                print the resolved config (--json: summary, tokens redacted)
  expose config path                    print the config file in use (or where a new one would go)
  expose migrate-config                 convert to YAML (alongside a PHP config, or from
                                        ~/.expose into ~/.config/expose; originals kept)
  expose version
  expose help [<command>]               show help for a command (or: expose <command> --help)`)
}
