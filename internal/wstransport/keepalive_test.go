package wstransport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/adrum/expose-go/internal/protocol"
)

// startPeer runs a WebSocket server. When answer is true it reads (and so
// auto-answers pings) until the connection closes; otherwise it never reads,
// so pings go unanswered like a hung peer.
func startPeer(t *testing.T, answer bool) string {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		if answer {
			for {
				if _, _, err := c.Read(context.Background()); err != nil {
					return
				}
			}
		}
		<-done
	}))
	t.Cleanup(func() { close(done); srv.Close() })
	return "ws" + strings.TrimPrefix(srv.URL, "http")
}

// readUntilError reads w in the background (as a control loop would) and
// reports the first read error.
func readUntilError(w *CoderConn) <-chan error {
	errc := make(chan error, 1)
	go func() {
		for {
			if _, _, err := w.ReadFrame(context.Background()); err != nil {
				errc <- err
				return
			}
		}
	}()
	return errc
}

func TestKeepaliveKeepsResponsivePeer(t *testing.T) {
	w, _, err := Dial(context.Background(), startPeer(t, true), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.c.CloseNow()
	readErr := readUntilError(w)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Keepalive(ctx, 20*time.Millisecond, 2)

	select {
	case err := <-readErr:
		t.Fatalf("connection dropped despite pongs: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := w.WriteFrame(context.Background(), protocol.FrameText, []byte("{}")); err != nil {
		t.Fatalf("write after keepalive: %v", err)
	}
}

func TestKeepaliveDropsUnresponsivePeer(t *testing.T) {
	w, _, err := Dial(context.Background(), startPeer(t, false), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.c.CloseNow()
	readErr := readUntilError(w)
	go w.Keepalive(context.Background(), 20*time.Millisecond, 2)

	select {
	case <-readErr:
	case <-time.After(2 * time.Second):
		t.Fatal("reader still blocked; keepalive did not drop the dead peer")
	}
}

func TestKeepaliveDisabledAndStopsOnCancel(t *testing.T) {
	w, _, err := Dial(context.Background(), startPeer(t, false), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer w.c.CloseNow()
	done := make(chan struct{})
	go func() { w.Keepalive(context.Background(), 0, 3); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Keepalive with interval 0 should return immediately")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { w.Keepalive(ctx, time.Hour, 3); close(done) }()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Keepalive did not stop on cancel")
	}
}
