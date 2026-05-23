package client

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/wstransport"
)

// handleTCPProxy opens a fresh proxy WS for one inbound TCP connection
// announced by createTcpProxy, dials the local target port, and runs a
// bidirectional byte pipe. Closing either side closes the other via the
// deferred Close calls.
func (s *Session) handleTCPProxy(ctx context.Context, cp protocol.CreateTCPProxy) error {
	transport, _, err := wstransport.Dial(ctx, s.ctrlURL, http.Header{"X-Expose-Control": []string{"enabled"}})
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	proxy := protocol.NewConn(transport)
	defer proxy.Close()

	if err := proxy.SendEvent(ctx, protocol.EventRegisterTCPProxy, protocol.RegisterTCPProxy{
		TCPRequestID: cp.TCPRequestID,
		ClientID:     cp.ClientID,
	}); err != nil {
		return fmt.Errorf("send registerTcpProxy: %w", err)
	}
	proxy.BindTCPRequest(cp.TCPRequestID)

	localAddr := "127.0.0.1:" + strconv.Itoa(s.opts.LocalPort)
	dialer := net.Dialer{}
	upstream, err := dialer.DialContext(ctx, "tcp", localAddr)
	if err != nil {
		// TCP tunnels have no HTTP error path — closing the proxy WS is
		// the only signal we can send to the public caller. The server's
		// proxy→public goroutine will see EOF and close the public socket.
		return fmt.Errorf("dial local %s: %w", localAddr, err)
	}
	defer upstream.Close()

	errs := make(chan error, 2)

	// proxy → upstream
	go func() {
		for {
			kind, data, err := proxy.ReadFrame(ctx)
			if err != nil {
				errs <- err
				return
			}
			if kind != protocol.FrameBinary {
				continue
			}
			if _, err := upstream.Write(data); err != nil {
				errs <- err
				return
			}
		}
	}()

	// upstream → proxy
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := upstream.Read(buf)
			if n > 0 {
				frame := make([]byte, n)
				copy(frame, buf[:n])
				if werr := proxy.SendBinary(ctx, frame); werr != nil {
					errs <- werr
					return
				}
			}
			if err != nil {
				errs <- err
				return
			}
		}
	}()

	<-errs
	return nil
}
