package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/wstransport"
)

// upstreamClient is the http.Client used to forward non-upgrade tunnel
// requests to the local upstream. CheckRedirect returns ErrUseLastResponse
// so the upstream's 3xx flows back to the public caller verbatim instead
// of being followed; Timeout is zero so SSE / long downloads are not cut
// off mid-stream.
var upstreamClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	// Only https:// upstreams (UpstreamHTTPS — local dev servers with a
	// self-signed cert, e.g. Vite) exercise TLS here; http:// forwards
	// ignore TLSClientConfig entirely, so skip-verify is safe globally.
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}

// dialer returns the net.Dialer used to reach the local upstream. When
// opts.DNSServer is set it resolves names through that DNS server (e.g. the
// loopback resolver Butler/Herd/Valet run for *.test hosts) instead of the
// system resolver, mirroring the PHP client's --dns.
func (s *Session) dialer() *net.Dialer {
	return &net.Dialer{Resolver: NewResolver(s.opts.DNSServer)}
}

// NewResolver returns a *net.Resolver that routes DNS lookups through server,
// or nil (the system resolver) when server is empty. server may be a bare host
// (port defaults to 53) or a host:port — Butler passes its embedded resolver as
// 127.0.0.1:65053, so the port must be honored verbatim rather than forced.
//
// This matters because expose ships as a static (CGO_ENABLED=0) binary: the
// pure Go resolver reads only /etc/resolv.conf and ignores macOS
// /etc/resolver/<tld>, so it can't resolve <site>.test on its own. Routing
// lookups through the dev environment's DNS is what makes the loopback origin
// resolvable.
func NewResolver(server string) *net.Resolver {
	if server == "" {
		return nil
	}
	addr := dnsServerAddr(server)
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
}

// dnsServerAddr normalizes a DNS server spec to host:port, defaulting to the
// standard port 53 only when the spec carries no port.
func dnsServerAddr(spec string) string {
	if _, _, err := net.SplitHostPort(spec); err == nil {
		return spec // already host:port (e.g. 127.0.0.1:65053)
	}
	return net.JoinHostPort(spec, "53")
}

// httpClient returns the http.Client used to forward non-upgrade requests to
// the upstream. Without a custom DNS server it reuses the shared package
// client; with one it builds a client whose transport dials through the
// configured resolver. Built once per session.
func (s *Session) httpClient() *http.Client {
	if s.opts.DNSServer == "" {
		return upstreamClient
	}
	s.clientOnce.Do(func() {
		s.client = &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				DialContext:     s.dialer().DialContext,
			},
		}
	})
	return s.client
}

// handleProxy opens a fresh proxy WS, registers it against the request_id
// from a createProxy event, and forwards the public request to the local
// upstream. Two modes:
//
//   - WebSocket upgrade requests (`Upgrade: websocket`) get raw byte
//     forwarding — the upstream's 101 Switching Protocols response and
//     post-upgrade frames flow as opaque proxy frames in both directions
//     (docs/protocol.md §8).
//
//   - Everything else goes through http.Client.Do so we can rewrite
//     response headers per docs/protocol.md §7.5 — Location URLs pointing
//     at the local upstream become public tunnel URLs, and optionally
//     Access-Control-Allow-Origin is injected when PreventCORS is on.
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

	// The first frame is the serialized request headers (the server emits
	// serializeRequestHeaders as a single binary frame).
	kind, headerBytes, err := proxy.ReadFrame(ctx)
	if err != nil {
		return fmt.Errorf("read request headers: %w", err)
	}
	if kind != protocol.FrameBinary {
		return fmt.Errorf("expected binary request frame, got %v", kind)
	}

	// Keep the reader: whatever ReadRequest didn't consume is the START OF THE
	// BODY, and it has to be prepended to the frames that follow.
	//
	// The two server implementations frame the request differently. The Go
	// server sends headers alone and streams the body as later binary frames.
	// The PHP server serializes the whole PSR-7 request — headers AND body —
	// into the first frame (Message::toString in TunnelMessageController), then
	// sends only what arrives on the socket afterwards, which for a
	// Content-Length request is nothing. Discarding the remainder here meant
	// every POST with a body hung against the PHP server: the upstream waited
	// for Content-Length bytes that were already thrown away. GETs were fine,
	// so tunnels looked healthy right up until a webhook.
	//
	// Draining is safe and cheap — the source is a bytes.Reader, so this never
	// blocks — and it needs no protocol negotiation: against the Go server the
	// remainder is empty and this is a no-op.
	br := bufio.NewReader(bytes.NewReader(headerBytes))
	parsed, err := http.ReadRequest(br)
	if err != nil {
		return s.writeErrorResponse(ctx, proxy, http.StatusBadGateway, "expose: parse request: "+err.Error())
	}
	inlineBody, _ := io.ReadAll(br)

	if isWebSocketUpgrade(parsed) {
		return s.handleUpgrade(ctx, proxy, headerBytes)
	}
	return s.handleHTTPRequest(ctx, proxy, parsed, inlineBody)
}

// handleUpgrade forwards a WebSocket upgrade end-to-end via raw bytes.
// After writing the original request headers to the upstream, both
// directions are pure byte pipes — the 101 response and subsequent WS
// frames travel through the proxy WS as opaque bytes.
func (s *Session) handleUpgrade(ctx context.Context, proxy *protocol.Conn, headerBytes []byte) error {
	var upstream net.Conn
	var err error
	if s.opts.UpstreamHTTPS {
		// Vite serves HMR over wss:// from a TLS dev server — dial TLS,
		// skipping verification of its self-signed cert. SNI uses the
		// upstream host so the dev server selects the right cert.
		td := &tls.Dialer{NetDialer: s.dialer(), Config: &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         hostOnly(s.opts.Upstream),
		}}
		upstream, err = td.DialContext(ctx, "tcp", s.opts.Upstream)
	} else {
		upstream, err = s.dialer().DialContext(ctx, "tcp", s.opts.Upstream)
	}
	if err != nil {
		return s.writeErrorResponse(ctx, proxy, http.StatusBadGateway, "expose: dial upstream: "+err.Error())
	}
	defer upstream.Close()

	if _, err := upstream.Write(headerBytes); err != nil {
		return fmt.Errorf("write headers to upstream: %w", err)
	}

	errs := make(chan error, 2)

	// proxy → upstream: forward subsequent proxy frames (request body and
	// post-upgrade WS frames) as raw bytes.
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

	// upstream → proxy: forward raw bytes (101 + headers initially, then
	// WS frames) as binary proxy frames.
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

// handleHTTPRequest forwards a regular HTTP request via http.Client.Do so
// we get full HTTP semantics — including correct chunked-transfer encoding
// on either side and response header parsing for the §7.5 rewrites.
//
// When a Recorder is configured, this function also tees both request body
// and response body into capped buffers and reports the captured exchange
// on completion. Tees happen in the streaming pipeline so capture does not
// buffer the entire body in memory beyond the cap.
func (s *Session) handleHTTPRequest(ctx context.Context, proxy *protocol.Conn, parsed *http.Request, inlineBody []byte) error {
	requestHeaderBytes := serializeRequestForCapture(parsed)
	started := time.Now()

	// Feed subsequent proxy frames into a pipe so parsed.Body can read the
	// request body as it streams.
	bodyR, bodyW := io.Pipe()
	bodyCtx, cancelBody := context.WithCancel(ctx)
	defer cancelBody()
	go func() {
		defer bodyW.Close()
		for {
			kind, data, err := proxy.ReadFrame(bodyCtx)
			if err != nil {
				_ = bodyW.CloseWithError(err)
				return
			}
			if kind != protocol.FrameBinary {
				continue
			}
			if _, err := bodyW.Write(data); err != nil {
				return
			}
		}
	}()
	// Body bytes that rode along in the header frame come first, then the
	// streamed frames. MultiReader keeps this a single source, so chunked
	// decoding and the Content-Length limit still see one continuous body.
	var bodySrc io.Reader = bodyR
	if len(inlineBody) > 0 {
		bodySrc = io.MultiReader(bytes.NewReader(inlineBody), bodyR)
	}
	setRequestBody(parsed, bodySrc)

	// Tee the request body into a capped sink if we have a recorder.
	var reqCap, respCap *cappedSink
	if s.opts.Recorder != nil {
		reqCap = newCappedSink(recordedBodyMax)
		parsed.Body = io.NopCloser(io.TeeReader(parsed.Body, reqCap))
	}

	// Client-side access control (basic auth / magic auth). When a request is
	// not authorized the origin is never contacted; we send the synthetic
	// challenge or login form straight back to the visitor.
	if authResp := s.authResponse(parsed); authResp != nil {
		return s.deliverResponse(ctx, proxy, parsed, started, requestHeaderBytes, reqCap, authResp)
	}

	parsed.RequestURI = ""
	parsed.URL.Scheme = "http"
	if s.opts.UpstreamHTTPS {
		parsed.URL.Scheme = "https"
	}
	parsed.URL.Host = s.opts.Upstream

	// When the origin is a routable name (a dev environment that demuxes on
	// Host/SNI — e.g. a secured Butler/Herd/Valet site at access.test), forward
	// the origin host as the Host header so the site's router matches, instead
	// of leaking the public tunnel host. Bare-IP / localhost upstreams keep the
	// public Host, which local apps commonly rely on for absolute URLs.
	if isRoutableName(hostOnly(s.opts.Upstream)) {
		parsed.Host = originHostHeader(s.opts.Upstream, s.opts.UpstreamHTTPS)
	}

	// Standard reverse-proxy forwarded headers: the request reached the public
	// edge over HTTPS on the public host, even though we forward it to the
	// local site over plain HTTP. Without X-Forwarded-Proto a server/app that
	// force-redirects HTTP→HTTPS sends the browser straight back to the public
	// URL — an infinite tunnel redirect loop.
	proto := s.opts.PublicScheme
	if proto == "" {
		proto = "https"
	}
	parsed.Header.Set("X-Forwarded-Proto", proto)
	if ph := s.publicHost(); ph != "" {
		parsed.Header.Set("X-Forwarded-Host", ph)
	}

	// To rewrite text bodies we need them uncompressed, so ask the upstream
	// for identity encoding. (Localhost, so the bandwidth cost is nil.)
	if s.opts.RewriteBody {
		parsed.Header.Del("Accept-Encoding")
	}

	resp, err := s.httpClient().Do(parsed.WithContext(ctx))
	if err != nil {
		// Record the synthetic 502 so the operator can see the failure
		// in the inspector alongside successful traffic.
		body := "expose: upstream: " + err.Error()
		synthetic := []byte(fmt.Sprintf(
			"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			len(body), body,
		))
		if s.opts.Recorder != nil {
			respCap = newCappedSink(recordedBodyMax)
			respCap.Write(synthetic)
			s.recordExchange(ctx, parsed, started, requestHeaderBytes, reqCap, http.StatusBadGateway, respCap)
		}
		return s.writeErrorResponse(ctx, proxy, http.StatusBadGateway, body)
	}
	defer resp.Body.Close()

	s.rewriteResponseHeaders(resp)

	// Body rewriting: for text responses (HTML/CSS/JS/JSON), swap the upstream
	// host (and any explicit Rewrites pairs) for the public tunnel URL so a
	// local app's absolute asset URLs resolve over the tunnel. We must buffer
	// the whole body to do this, then send it with a corrected Content-Length.
	if s.opts.RewriteBody && isRewritableContentType(resp.Header.Get("Content-Type")) && !bodyless(parsed.Method, resp.StatusCode) {
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxRewriteBody+1))
		if rerr == nil && len(body) <= maxRewriteBody {
			body = s.rewriteBody(body)
			resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
			resp.Header.Del("Transfer-Encoding")
			var hdr bytes.Buffer
			fmt.Fprintf(&hdr, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
			if err := resp.Header.Write(&hdr); err != nil {
				return fmt.Errorf("write response headers: %w", err)
			}
			hdr.WriteString("\r\n")
			if err := proxy.SendBinary(ctx, hdr.Bytes()); err != nil {
				return fmt.Errorf("send response headers: %w", err)
			}
			// Send the body in bounded frames, not one giant message. A single
			// multi-hundred-KB frame is delivered truncated by some hops between
			// here and the browser, which then sees fewer bytes than
			// Content-Length and fails with ERR_HTTP2_PROTOCOL_ERROR. The
			// streaming path already chunks; match it here.
			if err := sendInChunks(ctx, proxy, body); err != nil {
				return err
			}
			if s.opts.Recorder != nil {
				respCap = newCappedSink(recordedBodyMax)
				respCap.Write(hdr.Bytes())
				respCap.Write(body)
			}
			s.recordExchange(ctx, parsed, started, requestHeaderBytes, reqCap, resp.StatusCode, respCap)
			return nil
		}
		// Too large or read error → fall through to streaming with whatever's
		// already buffered prepended.
		resp.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(body), resp.Body), resp.Body}
	}

	// Send status + headers as one frame. The server hijacks one public
	// connection per tunneled request and closes it afterward, so tell the
	// visitor not to reuse it; otherwise a follow-up request sent on the
	// pooled connection fails with EOF (and non-idempotent ones aren't
	// retried).
	resp.Header.Set("Connection", "close")
	var hdr bytes.Buffer
	fmt.Fprintf(&hdr, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	if err := resp.Header.Write(&hdr); err != nil {
		return fmt.Errorf("write response headers: %w", err)
	}
	hdr.WriteString("\r\n")
	if err := proxy.SendBinary(ctx, hdr.Bytes()); err != nil {
		return fmt.Errorf("send response headers: %w", err)
	}

	if s.opts.Recorder != nil {
		respCap = newCappedSink(recordedBodyMax)
		respCap.Write(hdr.Bytes())
	}

	// Stream the body — resp.Body handles Content-Length, chunked, and
	// close-delimited bodies correctly. We send the decoded bytes; the
	// server side writes them straight to the public conn, which is fine
	// because the response headers carry Content-Length / Transfer-Encoding
	// that the public client will use to delimit.
	buf := make([]byte, 64*1024)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			frame := make([]byte, n)
			copy(frame, buf[:n])
			if werr := proxy.SendBinary(ctx, frame); werr != nil {
				s.recordExchange(ctx, parsed, started, requestHeaderBytes, reqCap, resp.StatusCode, respCap)
				return werr
			}
			if respCap != nil {
				respCap.Write(frame)
			}
		}
		if err == io.EOF {
			s.recordExchange(ctx, parsed, started, requestHeaderBytes, reqCap, resp.StatusCode, respCap)
			return nil
		}
		if err != nil {
			s.recordExchange(ctx, parsed, started, requestHeaderBytes, reqCap, resp.StatusCode, respCap)
			return err
		}
	}
}

// proxyFrameSize bounds a single data frame sent over the proxy WS. A
// fully-buffered body is split into frames of this size to mirror the streaming
// path; one multi-hundred-KB message is not reliably delivered end-to-end.
const proxyFrameSize = 64 * 1024

// sendInChunks writes data over the proxy WS in proxyFrameSize frames.
func sendInChunks(ctx context.Context, proxy *protocol.Conn, data []byte) error {
	for len(data) > 0 {
		n := len(data)
		if n > proxyFrameSize {
			n = proxyFrameSize
		}
		if err := proxy.SendBinary(ctx, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// deliverResponse serializes a fully-buffered synthetic response (from the
// auth gate), sends it over the proxy WS with a correct Content-Length, and
// records the exchange. Used when the client answers a request itself instead
// of forwarding it to the upstream.
func (s *Session) deliverResponse(ctx context.Context, proxy *protocol.Conn, parsed *http.Request, started time.Time, requestHeaderBytes []byte, reqCap *cappedSink, resp *http.Response) error {
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Set("Connection", "close")

	statusText := resp.Status
	if statusText == "" {
		statusText = strconv.Itoa(resp.StatusCode) + " " + http.StatusText(resp.StatusCode)
	}
	var hdr bytes.Buffer
	fmt.Fprintf(&hdr, "HTTP/1.1 %s\r\n", statusText)
	if err := resp.Header.Write(&hdr); err != nil {
		return fmt.Errorf("write response headers: %w", err)
	}
	hdr.WriteString("\r\n")
	if err := proxy.SendBinary(ctx, hdr.Bytes()); err != nil {
		return fmt.Errorf("send response headers: %w", err)
	}
	if err := sendInChunks(ctx, proxy, body); err != nil {
		return err
	}
	if s.opts.Recorder != nil {
		respCap := newCappedSink(recordedBodyMax)
		respCap.Write(hdr.Bytes())
		respCap.Write(body)
		s.recordExchange(ctx, parsed, started, requestHeaderBytes, reqCap, resp.StatusCode, respCap)
	}
	return nil
}

const recordedBodyMax = 1 << 20 // 1 MiB, matches docs/protocol.md §11

// recordExchange ships one captured request/response pair to the configured
// Recorder. The function is best-effort: a recorder failure does not
// propagate into the tunnel path.
func (s *Session) recordExchange(ctx context.Context, parsed *http.Request, started time.Time, reqHeaders []byte, reqBody *cappedSink, status int, respCap *cappedSink) {
	if s.opts.Recorder == nil {
		return
	}
	var requestBytes []byte
	if reqBody != nil {
		requestBytes = append(reqHeaders, reqBody.Bytes()...)
	} else {
		requestBytes = reqHeaders
	}
	var responseBytes []byte
	if respCap != nil {
		responseBytes = respCap.Bytes()
	}
	truncated := false
	if reqBody != nil && reqBody.Truncated() {
		truncated = true
	}
	if respCap != nil && respCap.Truncated() {
		truncated = true
	}
	_ = s.opts.Recorder.Record(ctx, RecordedExchange{
		RequestID:  parsed.Header.Get("X-Expose-Request-ID"),
		Subdomain:  s.info.Subdomain,
		Method:     parsed.Method,
		URI:        parsed.URL.RequestURI(),
		Host:       parsed.Host,
		StartedAt:  started,
		Duration:   time.Since(started),
		Request:    requestBytes,
		StatusCode: status,
		Response:   responseBytes,
		Truncated:  truncated,
	})
}

// serializeRequestForCapture re-emits the request line + headers so the
// captured Request bytes are the on-the-wire form, not the parsed form.
// We pull from parsed.Header / parsed.Host rather than the original frame
// because parsed may have been mutated (e.g. for upstream targeting).
func serializeRequestForCapture(r *http.Request) []byte {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&buf, "Host: %s\r\n", r.Host)
	for k, vs := range r.Header {
		if strings.EqualFold(k, "Host") {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
		}
	}
	buf.WriteString("\r\n")
	return buf.Bytes()
}

// cappedSink is a write-only buffer that stops accepting bytes after max
// is reached, reporting that fact via Truncated.
type cappedSink struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func newCappedSink(max int) *cappedSink {
	return &cappedSink{max: max}
}

func (c *cappedSink) Write(p []byte) (int, error) {
	if c.buf.Len() >= c.max {
		c.truncated = true
		return len(p), nil
	}
	space := c.max - c.buf.Len()
	if space >= len(p) {
		c.buf.Write(p)
		return len(p), nil
	}
	c.buf.Write(p[:space])
	c.truncated = true
	return len(p), nil
}

func (c *cappedSink) Bytes() []byte   { return c.buf.Bytes() }
func (c *cappedSink) Truncated() bool { return c.truncated }

// setRequestBody wires parsed.Body to read from src in a way that respects
// the inbound request's framing. http.Client.Do then re-frames it on the
// way to the upstream.
func setRequestBody(parsed *http.Request, src io.Reader) {
	switch {
	case parsed.ContentLength > 0:
		parsed.Body = io.NopCloser(io.LimitReader(src, parsed.ContentLength))
	case parsed.ContentLength == 0 && !hasChunkedTE(parsed):
		parsed.Body = http.NoBody
	default:
		// Chunked or unknown length. The bytes coming through src are
		// chunked-encoded; decode them so Client.Do can re-encode for the
		// upstream connection.
		parsed.Body = io.NopCloser(httputil.NewChunkedReader(src))
		// Tell Client.Do to chunk on the wire. Without this it might send
		// no body — for HTTP/1.1 a request with no Content-Length and no
		// Transfer-Encoding has an empty body by spec, and the http
		// package treats ContentLength=-1 without TransferEncoding as a
		// hint to compute the length by buffering, not to chunk.
		parsed.TransferEncoding = []string{"chunked"}
		parsed.ContentLength = -1
	}
}

func hasChunkedTE(r *http.Request) bool {
	for _, te := range r.TransferEncoding {
		if strings.EqualFold(te, "chunked") {
			return true
		}
	}
	return false
}

// isWebSocketUpgrade reports whether r is an HTTP/1.1 upgrade request for
// the WebSocket protocol. Both Connection: Upgrade and Upgrade: websocket
// must be present per RFC 6455 §4.2.1.
func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return false
	}
	for _, tok := range strings.Split(r.Header.Get("Connection"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
			return true
		}
	}
	return false
}

// rewriteResponseHeaders applies the docs/protocol.md §7.5 rewrites:
// Location URLs pointing at the local upstream are rewritten to the
// public tunnel URL, and CORS headers are injected per the session's
// PreventCORS / CORSOrigins settings.
func (s *Session) rewriteResponseHeaders(resp *http.Response) {
	// Strip hop-by-hop headers. The client emits the raw response the server
	// relays verbatim to the public HTTP/2 edge, and HTTP/2 forbids
	// connection-specific headers (Connection, Keep-Alive, Transfer-Encoding,
	// Upgrade, …): a browser rejects a response carrying them with
	// ERR_HTTP2_PROTOCOL_ERROR. The Vite dev server sends Connection:
	// keep-alive, so without this every proxied asset is at risk.
	stripHopByHopHeaders(resp.Header)

	if loc := resp.Header.Get("Location"); loc != "" {
		if rewritten := s.rewriteLocation(loc); rewritten != "" {
			resp.Header.Set("Location", rewritten)
		}
	}
	// URL-bearing headers carry absolute upstream/Vite-origin URLs too — most
	// notably Link: rel=preload, which the browser fetches directly. Run them
	// through the same URL rewrites as the body so a preload of the Vite dev
	// origin (https://<site>.test:5173/…) is redirected to the Vite tunnel.
	if s.opts.RewriteBody {
		for _, h := range []string{"Link", "Content-Location", "Refresh"} {
			vals := resp.Header.Values(h)
			if len(vals) == 0 {
				continue
			}
			changed := false
			out := make([]string, len(vals))
			for i, v := range vals {
				out[i] = s.rewriteURLs(v)
				if out[i] != v {
					changed = true
				}
			}
			if changed {
				resp.Header.Del(h)
				for _, v := range out {
					resp.Header.Add(h, v)
				}
			}
		}
	}
	s.applyCORS(resp)
}

// applyCORS injects Access-Control-Allow-Origin. A configured CORSOrigins
// allow-list takes precedence: when the request's Origin is allowed, that exact
// Origin is reflected (with Vary: Origin) so credentialed requests work — the
// "*" wildcard is rejected by browsers when credentials are used. With no
// allow-list, PreventCORS falls back to the blanket "*".
func (s *Session) applyCORS(resp *http.Response) {
	if len(s.opts.CORSOrigins) > 0 {
		origin := ""
		if resp.Request != nil {
			origin = resp.Request.Header.Get("Origin")
		}
		if origin != "" && originAllowed(origin, s.opts.CORSOrigins) {
			resp.Header.Set("Access-Control-Allow-Origin", origin)
			resp.Header.Add("Vary", "Origin")
		}
		return
	}
	if s.opts.PreventCORS {
		resp.Header.Set("Access-Control-Allow-Origin", "*")
	}
}

// originAllowed reports whether origin is in the allow-list. A "*" entry
// matches any origin; other entries match case-insensitively.
func originAllowed(origin string, allowed []string) bool {
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}

// rewriteLocation rewrites a Location header value pointing at the local
// upstream into the public tunnel URL. Returns "" if the value is not an
// absolute URL or if it does not point at the local upstream — relative
// Locations and references to other hosts are left untouched.
func (s *Session) rewriteLocation(loc string) string {
	u, err := url.Parse(loc)
	if err != nil || !u.IsAbs() {
		return ""
	}
	if !isLocalUpstreamHost(u.Host, s.opts.Upstream) {
		return ""
	}
	scheme := s.opts.PublicScheme
	if scheme == "" {
		scheme = "https"
	}
	u.Scheme = scheme
	u.Host = s.publicHost()
	return u.String()
}

func (s *Session) publicHost() string {
	if s.info.ServerHost == "" {
		return s.info.Subdomain
	}
	return s.info.Subdomain + "." + s.info.ServerHost
}

// maxRewriteBody caps the body size we buffer to rewrite. Larger responses
// stream through untouched (a built JS bundle over this is unusual; assets
// referencing the local host are in the HTML head and small CSS/JS).
const maxRewriteBody = 16 << 20 // 16 MiB

// bodyless reports whether the response carries no body, so it must not be read
// or have its Content-Length recomputed: a HEAD request, or a 1xx/204/304
// status. Reading the (empty) body and setting Content-Length from it would
// otherwise emit Content-Length: 0 while the header should reflect the
// equivalent GET — which HTTP/2 clients reject as a protocol error.
func bodyless(method string, status int) bool {
	return method == http.MethodHead ||
		status == http.StatusNoContent ||
		status == http.StatusNotModified ||
		(status >= 100 && status < 200)
}

// hopByHopHeaders are the connection-specific response headers a proxy must not
// forward (RFC 9110 §7.6.1). HTTP/2 additionally forbids them outright, so
// leaking any into the response the server relays to the public edge triggers
// ERR_HTTP2_PROTOCOL_ERROR in browsers.
var hopByHopHeaders = []string{
	"Connection", "Proxy-Connection", "Keep-Alive",
	"Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

// stripHopByHopHeaders removes the standard hop-by-hop headers plus any header
// named in a Connection header (per RFC 9110, Connection lists further
// connection-specific field names to drop).
func stripHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, name := range strings.Split(connVal, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

// isRewritableContentType reports whether a Content-Type is text we should
// scan for absolute local URLs.
func isRewritableContentType(ct string) bool {
	ct = strings.ToLower(strings.TrimSpace(ct))
	for _, p := range []string{
		"text/html", "text/css", "application/javascript", "text/javascript",
		"application/json", "application/manifest+json", "application/ld+json",
		"text/xml", "application/xml",
	} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}

// rewriteBody rewrites absolute URLs in a text body so they resolve over the
// tunnel. Explicit Rewrites and the live Vite mapping run FIRST because they
// are full absolute URLs that include a port (e.g. a Vite dev server on the
// app's own host: https://<site>.test:5173). The host-swap below would
// otherwise rewrite just the host of those URLs and keep the :5173, producing
// https://<public>:5173 — a dead URL on the main tunnel. By replacing the full
// Vite URL first, the host-swap only touches the app's remaining (port-less)
// absolute URLs.
func (s *Session) rewriteBody(body []byte) []byte {
	return []byte(s.rewriteURLs(string(body)))
}

// rewriteURLs applies every configured URL replacement — explicit Rewrites, the
// live Vite mapping, the Vite host rewrite, and the upstream-host swap — to
// text. Shared by body rewriting and by URL-bearing response headers (Link,
// Content-Location, Refresh) so a preload pointing at the Vite dev origin is
// redirected to the Vite tunnel just like the same URL in the body.
func (s *Session) rewriteURLs(text string) string {
	for _, r := range s.opts.Rewrites {
		if i := strings.IndexByte(r, '='); i > 0 {
			text = strings.ReplaceAll(text, r[:i], r[i+1:])
		}
	}
	// Live Vite dev-server mapping (started/stopped while the tunnel stays up).
	if s.opts.ViteRewrite != nil {
		if from, to := s.opts.ViteRewrite.Get(); from != "" && to != "" {
			text = strings.ReplaceAll(text, from, to)
		}
	}

	// Vite dev-server tunnel: distinguish the Vite dev origin from the app
	// origin, which share a hostname but differ by port (https://<site>.test:5173
	// vs https://<site>.test). Vite-origin URLs and the HMR host go to this
	// tunnel; app-origin URLs (e.g. https://<site>.test/login that Laravel
	// Wayfinder bakes from APP_URL) go to the main app tunnel. Getting this
	// wrong sends app navigation to the Vite tunnel, which 404s it.
	if s.opts.ViteHostRewrite {
		vitePub := s.publicHost()
		up := s.opts.Upstream   // <site>.test:5173
		devHost := hostOnly(up) // <site>.test
		if vitePub != "" && devHost != "" {
			// 1) Vite dev origin host:port → Vite tunnel host (assets, the
			//    contiguous directSocketHost "host:5173/").
			text = strings.ReplaceAll(text, up, vitePub)
			// 2) The bare dev-port number (__HMR_PORT__ 5173) → 443/wss.
			if _, port, err := net.SplitHostPort(up); err == nil && port != "" {
				text = strings.ReplaceAll(text, port, "443")
			}
			if !strings.EqualFold(devHost, vitePub) {
				// 3) Absolute app-origin URLs (scheme://<site>.test, no dev
				//    port) → the main app tunnel. Falls back to the Vite host
				//    only when the main host is unknown.
				appHost := s.opts.MainHost
				if appHost == "" {
					appHost = vitePub
				}
				re := regexp.MustCompile(`(?i)(https?:)?//` + regexp.QuoteMeta(devHost) + `([/:?"'#\s\\]|$)`)
				text = re.ReplaceAllStringFunc(text, func(m string) string {
					sub := re.FindStringSubmatch(m)
					delim := sub[2]
					if sub[1] == "" { // scheme-relative //host
						return "//" + appHost + delim
					}
					return sub[1] + "//" + appHost + delim
				})
				// 4) Any remaining bare host (the __HMR_HOSTNAME__ string, not
				//    part of a URL) is the HMR target → Vite tunnel host.
				text = strings.ReplaceAll(text, devHost, vitePub)
			}
		}
		return text
	}

	// Swap the upstream host in any remaining absolute app URLs.
	localHost := hostOnly(s.opts.Upstream)
	pub := s.publicHost()
	if localHost != "" && pub != "" && !strings.EqualFold(localHost, pub) {
		scheme := s.opts.PublicScheme
		if scheme == "" {
			scheme = "https"
		}
		// Match http(s)://host or scheme-relative //host, case-insensitively,
		// bounded by a URL delimiter so we don't clip a longer hostname.
		re := regexp.MustCompile(`(?i)(https?:)?//` + regexp.QuoteMeta(localHost) + `([/:?"'#\s\\]|$)`)
		text = re.ReplaceAllStringFunc(text, func(m string) string {
			sub := re.FindStringSubmatch(m)
			delim := sub[2]
			if sub[1] == "" { // scheme-relative //host
				return "//" + pub + delim
			}
			return scheme + "://" + pub + delim
		})
	}
	return text
}

// hostOnly returns the host part of a host:port (or the input unchanged).
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// isRoutableName reports whether host is a DNS name a dev environment would
// route on (as opposed to a bare loopback address). Empty, "localhost", and IP
// literals are not — those are ordinary local upstreams.
func isRoutableName(host string) bool {
	if host == "" || host == "localhost" {
		return false
	}
	return net.ParseIP(host) == nil
}

// originHostHeader returns the Host header to send to a named origin: the host
// alone when the port is the scheme default (443 for https, 80 for http), or
// host:port otherwise. This matches what a browser hitting the site directly
// would send, so the origin's Host router sees the value it expects.
func originHostHeader(upstream string, https bool) string {
	host, port, err := net.SplitHostPort(upstream)
	if err != nil {
		return upstream
	}
	if (https && port == "443") || (!https && port == "80") {
		return host
	}
	return upstream
}

// isLocalUpstreamHost reports whether host (from a URL) points at the
// configured local upstream. Matches the literal upstream value as well
// as localhost / 127.0.0.1 on the same port — covering the common cases
// where the upstream redirects to its own loopback address.
func isLocalUpstreamHost(host, upstream string) bool {
	if host == upstream {
		return true
	}
	upHost, upPort, _ := net.SplitHostPort(upstream)
	locHost, locPort, lerr := net.SplitHostPort(host)
	if lerr != nil {
		locHost = host
		locPort = ""
	}
	if upPort != "" && locPort != "" && upPort != locPort {
		return false
	}
	return locHost == "localhost" || locHost == "127.0.0.1" || locHost == upHost
}

// writeErrorResponse synthesizes a minimal HTTP/1.1 response and ships it
// over the proxy WS. Used when the upstream cannot be dialed at all.
func (s *Session) writeErrorResponse(ctx context.Context, proxy *protocol.Conn, status int, body string) error {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Error"
	}
	resp := fmt.Sprintf(
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, statusText, len(body), body,
	)
	if err := proxy.SendBinary(ctx, []byte(resp)); err != nil {
		return fmt.Errorf("send error response: %w", err)
	}
	return nil
}
