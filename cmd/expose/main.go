// Command expose is the tunnel client — it opens a control connection to an
// expose-server and forwards traffic to a local upstream.
//
// See docs/protocol.md and docs/client-config.md for the wire and config
// contracts this binary must satisfy.
package main

import "fmt"

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	fmt.Printf("expose %s\n", Version)
}
