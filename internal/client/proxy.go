package client

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/wstransport"
)

// upstreamClient is the http.Client used to forward incoming tunnel requests
// to the local upstream. CheckRedirect returns ErrUseLastResponse so the
// upstream's 3xx is forwarded verbatim instead of followed; Timeout is zero
// so long-running upstream responses (SSE, large downloads) are not cut off.
var upstreamClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// handleProxy opens a fresh proxy WS, registers it against the given
// request_id, replays the streamed request against the local upstream, and
// writes the response back. The server sends the request as one or more
// binary frames (headers in the first, body chunks in subsequent ones); we
// concatenate them through an io.Pipe so http.ReadRequest sees a normal
// stream and parsed.Body lazily reads body bytes as they arrive.
// Closing the WS signals end-of-response to the server (docs/protocol.md §7.2).
func (s *Session) handleProxy(ctx context.Context, cp protocol.CreateProxy) error {
	transport, _, err := wstransport.Dial(ctx, s.ctrlURL, http.Header{"X-Expose-Control": []string{"enabled"}})
	if err != nil {
		return fmt.Errorf("dial proxy: %w", err)
	}
	proxy := protocol.NewConn(transport)
	defer proxy.Close()

	if err := proxy.SendEvent(ctx, protocol.EventRegisterProxy, protocol.RegisterProxy{
		RequestID: cp.RequestID,
		ClientID:  cp.ClientID,
	}); err != nil {
		return fmt.Errorf("send registerProxy: %w", err)
	}
	proxy.BindRequest(cp.RequestID)

	// Feed incoming request frames into a pipe so http.ReadRequest can
	// stream-parse them. The goroutine runs until the request body is
	// fully consumed by the upstream call (we close the reader to unblock
	// any pending pw.Write) or the ctx is cancelled.
	readCtx, cancelRead := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	defer func() {
		cancelRead()
		_ = pr.Close()
	}()
	go func() {
		defer pw.Close()
		for {
			kind, data, err := proxy.ReadFrame(readCtx)
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			if kind != protocol.FrameBinary {
				// Stray text frame on a bound proxy WS — ignore.
				continue
			}
			if _, err := pw.Write(data); err != nil {
				return
			}
		}
	}()

	parsed, err := http.ReadRequest(bufio.NewReader(pr))
	if err != nil {
		return s.writeErrorResponse(ctx, proxy, http.StatusBadGateway, "expose: parse request: "+err.Error())
	}

	// Re-target the parsed request at the local upstream. The original Host
	// header is preserved so the upstream sees the apparent vhost; the
	// transport-level destination is the local listener.
	parsed.RequestURI = ""
	parsed.URL.Scheme = "http"
	parsed.URL.Host = s.opts.Upstream

	resp, err := upstreamClient.Do(parsed.WithContext(ctx))
	if err != nil {
		// docs/protocol.md §12 item 6: the PHP client silently swallows
		// upstream errors. We deliberately diverge from bug-compat here and
		// synthesize a 502 so the public caller does not hang.
		return s.writeErrorResponse(ctx, proxy, http.StatusBadGateway, "expose: upstream: "+err.Error())
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	if err := resp.Write(&buf); err != nil {
		return fmt.Errorf("serialize response: %w", err)
	}
	if err := proxy.SendBinary(ctx, buf.Bytes()); err != nil {
		return fmt.Errorf("send response: %w", err)
	}
	return nil
}

// writeErrorResponse synthesizes a minimal HTTP/1.1 response and ships it
// over the proxy WS. Used when the upstream fails or the inbound request
// could not be parsed.
func (s *Session) writeErrorResponse(ctx context.Context, proxy *protocol.Conn, status int, body string) error {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Error"
	}
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s",
		status, statusText, len(body), body,
	)
	if err := proxy.SendBinary(ctx, []byte(resp)); err != nil {
		return fmt.Errorf("send error response: %w", err)
	}
	return nil
}
