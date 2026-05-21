// Command expose-server is the tunnel server — it accepts control-channel
// WebSocket connections from expose clients and proxies public HTTP/TCP
// traffic through them to the clients' local upstreams.
//
// At the moment HTTP tunnelling and the admin dashboard surface are wired
// up; TCP port sharing and auth-token validation are pending. See
// docs/protocol.md.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/adrum/expose-go/internal/admin"
	"github.com/adrum/expose-go/internal/server"
)

// Version is injected at build time via -ldflags "-X main.Version=...".
var Version = "dev"

func main() {
	var (
		addr     = flag.String("addr", ":8080", "address to listen on")
		hostname = flag.String("hostname", "localhost", "public hostname for tunnels")
	)
	flag.Parse()

	registry := server.NewRegistry()
	logger := log.New(os.Stderr, "[expose-server] ", log.LstdFlags)

	mux := http.NewServeMux()
	admin.Mount(mux, admin.NewFakeDataSource(*hostname))
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname:       *hostname,
		WelcomeMessage: "Thank you for using expose.",
		Registry:       registry,
		Logger:         logger,
	}))
	// Public-traffic catch-all. Must be registered last so the more specific
	// admin and control routes win.
	mux.Handle("/", server.TunnelHandler(server.TunnelOptions{
		Registry: registry,
		Hostname: *hostname,
		Logger:   logger,
	}))

	fmt.Printf("expose-server %s — dashboard at http://%s\n", Version, *addr)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		log.Fatal(err)
	}
}
