// Command expose-server is the tunnel server — it accepts control-channel
// WebSocket connections from expose clients and proxies public HTTP/TCP
// traffic through them to the clients' local upstreams.
//
// At the moment, only the admin dashboard surface is wired up. The
// protocol/tunneling pieces come later; see docs/protocol.md.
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

	mux := http.NewServeMux()
	admin.Mount(mux, admin.NewFakeDataSource(*hostname))
	mux.Handle("GET /expose/control", server.ControlHandler(server.ControlOptions{
		Hostname:       *hostname,
		WelcomeMessage: "Thank you for using expose.",
		Logger:         log.New(os.Stderr, "[control] ", log.LstdFlags),
	}))

	fmt.Printf("expose-server %s — dashboard at http://%s\n", Version, *addr)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		log.Fatal(err)
	}
}
