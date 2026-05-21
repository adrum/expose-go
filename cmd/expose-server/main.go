// Command expose-server is the tunnel server — it accepts control-channel
// WebSocket connections from expose clients and proxies public HTTP/TCP
// traffic through them to the clients' local upstreams.
//
// See docs/protocol.md for the wire contract this binary must satisfy.
package main

import "fmt"

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	fmt.Printf("expose-server %s\n", Version)
}
