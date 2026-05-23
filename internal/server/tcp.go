package server

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"time"

	"github.com/adrum/expose-go/internal/protocol"
)

// defaultTCPPortRange is the [min, max] tunneled-TCP range when the
// operator did not set one explicitly. Matches the PHP default of
// 50000-60000 (docs/protocol.md §5.2).
var defaultTCPPortRange = [2]int{50000, 60000}

// runTCPSession handles a control connection authenticated as type=tcp.
// It allocates a server-side TCP port from the configured range, sends an
// authenticated reply with both the client's requested local port and the
// allocated shared_port, then runs an accept loop that emits createTcpProxy
// for every inbound public connection. The accept loop lives as long as
// the control connection; the deferred listener.Close tears it down on exit.
func runTCPSession(ctx context.Context, conn *protocol.Conn, env protocol.Envelope, opts ControlOptions, user *User, clientID string) error {
	var req protocol.AuthenticateTCP
	if err := protocol.DecodeAs(env, &req); err != nil {
		return fmt.Errorf("decode authenticate(tcp): %w", err)
	}

	low, high := opts.TCPPortRange[0], opts.TCPPortRange[1]
	if low == 0 && high == 0 {
		low, high = defaultTCPPortRange[0], defaultTCPPortRange[1]
	}
	listener, sharedPort, err := allocateTCPPort(low, high)
	if err != nil {
		return fail(ctx, conn, "no_free_tcp_port_available")
	}
	defer listener.Close()

	reply := protocol.Authenticated{
		Message:    opts.WelcomeMessage,
		User:       protocol.AuthenticatedUser{ID: user.ID, CanShareTCPPorts: boolToInt(user.CanShareTCPPorts)},
		ClientID:   clientID,
		Port:       req.Port,
		SharedPort: sharedPort,
	}
	if err := conn.SendEvent(ctx, protocol.EventAuthenticated, reply); err != nil {
		return fmt.Errorf("send authenticated: %w", err)
	}
	opts.log().Info("control: tcp session up",
		"shared_port", sharedPort,
		"local_port", req.Port,
		"user_id", user.ID,
		"client_id", clientID)

	loopCtx, cancelLoop := context.WithCancel(ctx)
	defer cancelLoop()

	// Optional max-length timer — identical shape to the HTTP path.
	if opts.MaximumConnectionLength > 0 {
		minutes := int((opts.MaximumConnectionLength + time.Minute - 1) / time.Minute)
		if minutes < 1 {
			minutes = 1
		}
		if err := conn.SendEvent(ctx, protocol.EventSetMaximumConnectionLength, protocol.SetMaximumConnectionLength{
			Length: minutes,
		}); err != nil {
			return fmt.Errorf("send setMaximumConnectionLength: %w", err)
		}
		timer := time.AfterFunc(opts.MaximumConnectionLength, func() {
			_ = conn.SendEvent(context.Background(), protocol.EventCloseWithoutReconnect, protocol.Message{
				Message: "maximum connection length reached",
			})
			cancelLoop()
		})
		defer timer.Stop()
	}

	// Accept loop runs in its own goroutine so we can read steady-state
	// events from the control conn (or detect close) in the main routine.
	go acceptTCPLoop(loopCtx, listener, conn, opts, req.Port, clientID)

	for {
		evt, err := conn.ReadEvent(loopCtx)
		if err != nil {
			if isExpectedCloseErr(err) {
				return nil
			}
			return fmt.Errorf("tcp steady-state read: %w", err)
		}
		opts.log().Debug("control: ignoring unexpected steady-state event (tcp session)", "event", evt.Event)
	}
}

// acceptTCPLoop accepts connections on listener until ctx is done or the
// listener is closed. For each accepted connection it builds a Pending
// keyed by a fresh tcp_request_id, emits createTcpProxy on the control
// conn, and waits in handleTCPConnection for the proxy WS to take over.
func acceptTCPLoop(ctx context.Context, listener net.Listener, control *protocol.Conn, opts ControlOptions, localPort int, clientID string) {
	// Cancel-driven accept teardown: a parent ctx.Done closes the listener,
	// which makes Accept return net.ErrClosed. Without this the goroutine
	// would survive after the session ended.
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		publicConn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			opts.log().Error("tcp: accept on listener", "err", err)
			continue
		}
		go handleTCPConnection(ctx, control, opts, localPort, clientID, publicConn)
	}
}

func handleTCPConnection(ctx context.Context, control *protocol.Conn, opts ControlOptions, localPort int, clientID string, publicConn net.Conn) {
	defer publicConn.Close()

	tcpRequestID, err := newRequestID()
	if err != nil {
		opts.log().Error("tcp: id generation", "err", err)
		return
	}

	// TCP shares the Pending shape with HTTP — same reader/writer/closer,
	// just no header frame. runProxyConnection handles the nil-header case.
	pending := newPending(tcpRequestID, "", clientID, nil, publicConn, publicConn, publicConn)
	if err := opts.Registry.AddPending(pending); err != nil {
		opts.log().Error("tcp: register pending", "err", err)
		return
	}
	defer opts.Registry.DropPending(tcpRequestID)

	if err := control.SendEvent(ctx, protocol.EventCreateTCPProxy, protocol.CreateTCPProxy{
		Port:         localPort,
		TCPRequestID: tcpRequestID,
		ClientID:     clientID,
	}); err != nil {
		opts.log().Error("tcp: send createTcpProxy", "err", err)
		return
	}

	// Bound wait: if the client never attaches a proxy WS we drop the
	// connection rather than hold the public socket indefinitely.
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := pending.WaitReady(waitCtx); err != nil {
		opts.log().Warn("tcp: proxy never attached", "tcp_request_id", tcpRequestID, "err", err)
		return
	}
	<-pending.Done()
}

// allocateTCPPort returns a listener bound to a free port in [low, high].
// The scan starts at a random offset to avoid two simultaneous TCP
// sessions both probing from `low` and serializing on the same OS dance.
func allocateTCPPort(low, high int) (net.Listener, int, error) {
	if low <= 0 || high < low {
		return nil, 0, errors.New("tcp port range is empty or invalid")
	}
	span := high - low + 1
	start := rand.Intn(span)
	for i := 0; i < span; i++ {
		port := low + ((start + i) % span)
		l, err := net.Listen("tcp", ":"+strconv.Itoa(port))
		if err == nil {
			return l, port, nil
		}
	}
	return nil, 0, errors.New("no free port in range")
}
