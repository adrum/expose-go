package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/adrum/expose-go/internal/protocol"
	"github.com/adrum/expose-go/internal/ratelimit"
)

// TunnelOptions configures the public-traffic catch-all.
type TunnelOptions struct {
	// Registry is the shared in-memory registry. Required.
	Registry *Registry

	// Hostname is the base hostname; the subdomain is everything before the
	// first dot of the request's Host header that is not equal to Hostname.
	// When Hostname is empty the first label of Host is taken verbatim.
	Hostname string

	// ProxyReadyTimeout bounds how long the tunnel waits for the client's
	// proxy WS to attach after createProxy is sent. Zero defaults to 30s.
	ProxyReadyTimeout time.Duration

	// RequestLimiter, when non-nil, gates public requests per subdomain.
	// Requests beyond the configured rate are served a 429 — the upstream
	// is shielded from request floods.
	RequestLimiter *ratelimit.Limiter

	// Logger receives structured diagnostic messages. nil disables logging.
	Logger *slog.Logger
}

func (o *TunnelOptions) log() *slog.Logger {
	if o.Logger == nil {
		return discardLogger
	}
	return o.Logger
}

// TunnelHandler returns the HTTP catch-all that forwards public requests
// through to the appropriate client tunnel.
//
// The handler hijacks the public connection (docs/protocol.md §8 mandates
// raw byte transport so WebSocket upgrades and other 101 Switching Protocols
// responses flow through opaquely). After hijack, the server-side proxy
// goroutine pipes bytes in both directions between the public socket and
// the proxy WS, with no further HTTP parsing.
func TunnelHandler(opts TunnelOptions) http.Handler {
	if opts.Registry == nil {
		panic("server: TunnelHandler requires a non-nil Registry")
	}
	timeout := opts.ProxyReadyTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subdomain := subdomainFromHost(r.Host, opts.Hostname)
		if subdomain == "" {
			http.NotFound(w, r)
			return
		}
		site := opts.Registry.LookupSite(subdomain)
		if site == nil {
			http.NotFound(w, r)
			return
		}

		if opts.RequestLimiter != nil && !opts.RequestLimiter.Allow(subdomain) {
			opts.log().Warn("tunnel: rate-limited", "subdomain", subdomain)
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}

		requestID, err := newRequestID()
		if err != nil {
			http.Error(w, "tunnel: id: "+err.Error(), http.StatusInternalServerError)
			return
		}
		r.Header.Set("X-Expose-Request-ID", requestID)
		r.Header.Set("X-Original-Host", r.Host)

		header := serializeRequestHeaders(r)

		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "tunnel: server does not support hijack", http.StatusInternalServerError)
			return
		}
		netConn, bufrw, err := hj.Hijack()
		if err != nil {
			opts.log().Error("tunnel: hijack failed", "err", err)
			return
		}
		// From here we own netConn. Every exit path must release it.

		pending := newPending(requestID, subdomain, site.ClientID, header, bufrw.Reader, netConn, netConn)
		if err := opts.Registry.AddPending(pending); err != nil {
			writeRawHTTPError(netConn, http.StatusInternalServerError, "tunnel: "+err.Error())
			_ = netConn.Close()
			return
		}
		// AddPending is balanced either by TakePending (proxy attaches) or
		// DropPending below (proxy never attaches).
		dropOnce := func() {
			opts.Registry.DropPending(requestID)
		}

		if err := site.Control.SendEvent(r.Context(), protocol.EventCreateProxy, protocol.CreateProxy{
			Host:      site.Host,
			Subdomain: subdomain,
			RequestID: requestID,
			ClientID:  site.ClientID,
		}); err != nil {
			dropOnce()
			writeRawHTTPError(netConn, http.StatusBadGateway, "tunnel: notify client: "+err.Error())
			_ = netConn.Close()
			return
		}

		// Wait until the proxy WS attaches or we time out.
		waitCtx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if err := pending.WaitReady(waitCtx); err != nil {
			opts.log().Warn("tunnel: proxy never attached", "request_id", requestID, "err", err)
			dropOnce()
			writeRawHTTPError(netConn, http.StatusGatewayTimeout, "tunnel: client proxy did not attach in time")
			_ = netConn.Close()
			return
		}

		// Proxy attached → it took ownership of the Pending and will close
		// netConn via Pending.MarkDone when finished. We just block until
		// it does so the HTTP server's serve goroutine does not race the
		// in-flight pipe.
		<-pending.Done()
	})
}

// serializeRequestHeaders writes the request line + header block for r in
// HTTP/1.1 wire form, ending in \r\n\r\n. The body is not included — it
// flows separately as raw bytes through the bidirectional pipe (which also
// carries any post-upgrade WebSocket frames).
//
// net/http's request parser strips Content-Length and Transfer-Encoding
// from r.Header and exposes them via the typed r.ContentLength and
// r.TransferEncoding fields. We re-emit both explicitly so the receiving
// client side has the framing information it needs to delimit the body.
func serializeRequestHeaders(r *http.Request) []byte {
	var hdr bytes.Buffer
	fmt.Fprintf(&hdr, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&hdr, "Host: %s\r\n", r.Host)
	for k, vs := range r.Header {
		// Host is emitted above; Content-Length and Transfer-Encoding are
		// re-added below from the typed fields so the wire form matches
		// what the public client sent regardless of what stays in Header.
		if strings.EqualFold(k, "Host") ||
			strings.EqualFold(k, "Content-Length") ||
			strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&hdr, "%s: %s\r\n", k, v)
		}
	}
	if len(r.TransferEncoding) > 0 {
		fmt.Fprintf(&hdr, "Transfer-Encoding: %s\r\n", strings.Join(r.TransferEncoding, ","))
	} else if r.ContentLength >= 0 {
		// ContentLength is 0 for bodyless requests and the explicit value
		// otherwise. Emitting Content-Length: 0 for a GET is fine.
		fmt.Fprintf(&hdr, "Content-Length: %d\r\n", r.ContentLength)
	}
	hdr.WriteString("\r\n")
	return hdr.Bytes()
}

// writeRawHTTPError writes a minimal HTTP/1.1 response directly to a
// hijacked connection. Used on tunnel-side failures where ResponseWriter
// is no longer available.
func writeRawHTTPError(w io.Writer, status int, body string) {
	statusText := http.StatusText(status)
	if statusText == "" {
		statusText = "Error"
	}
	fmt.Fprintf(w,
		"HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, statusText, len(body), body,
	)
}

// subdomainFromHost extracts the tunnel subdomain from the request's Host
// header. When base is set and host ends with "."+base (port-stripped), the
// portion before that suffix is returned. Otherwise the first DNS label is
// returned as a permissive fallback so the handler is usable in local dev
// without DNS gymnastics.
func subdomainFromHost(host, base string) string {
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return ""
	}
	if base != "" {
		base = strings.ToLower(base)
		lh := strings.ToLower(host)
		if lh == base {
			return ""
		}
		if strings.HasSuffix(lh, "."+base) {
			return host[:len(host)-len(base)-1]
		}
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		return host[:i]
	}
	return host
}

