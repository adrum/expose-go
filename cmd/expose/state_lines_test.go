package main

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/client"
	"github.com/adrum/expose-go/internal/protocol"
)

// TestTunnelStateLines pins the exact wording of the tunnel state lines.
// Butler parses them (after any log prefix) to show tunnel status, so a
// change here breaks it: coordinate one with Butler first.
func TestTunnelStateLines(t *testing.T) {
	var buf bytes.Buffer
	logger := log.New(&buf, "", 0)
	retry := tunnelRetry(logger, "tunnel", func(info protocol.Authenticated) string {
		return "https://" + publicHostOf(info)
	})
	info := protocol.Authenticated{Subdomain: "abc", ServerHost: "example.com"}

	for _, c := range []client.StateChange{
		{State: client.StateConnected, Info: info},
		{State: client.StateLost, Err: errors.New("client: peer closed connection")},
		{State: client.StateReconnecting, Delay: 4 * time.Second, Attempt: 2},
		{State: client.StateRestored, Info: info},
		{State: client.StateStopped, Err: errors.New("client: fatal: authenticationFailed")},
		{State: client.StateStopped},
	} {
		retry.OnState(c)
	}

	want := []string{
		"tunnel connected: https://abc.example.com",
		"tunnel lost: client: peer closed connection",
		"tunnel reconnecting in 4s (attempt 2)",
		"tunnel restored: https://abc.example.com",
		"tunnel stopped: client: fatal: authenticationFailed",
		"tunnel stopped",
	}
	got := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("state lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
