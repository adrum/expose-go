package server

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/adrum/expose-go/internal/protocol"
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

	// Logger receives diagnostic messages.
	Logger *log.Logger
}

func (o *TunnelOptions) logf(format string, args ...any) {
	if o.Logger == nil {
		return
	}
	o.Logger.Printf(format, args...)
}

// TunnelHandler returns the HTTP catch-all that forwards public requests
// through to the appropriate client tunnel. It implements docs/protocol.md
// §7 with these simplifications:
//   - Request body is buffered (sent as one binary frame). Streaming uploads
//     come later.
//   - The response is parsed and copied via http.ReadResponse; chunked and
//     length-delimited bodies stream naturally, but trailers and HTTP/2
//     specifics are not yet handled.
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

		requestID, err := newRequestID()
		if err != nil {
			http.Error(w, "tunnel: id: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Inject tunnel headers (docs/protocol.md §7.5) before serializing
		// the request to wire form.
		r.Header.Set("X-Expose-Request-ID", requestID)
		r.Header.Set("X-Original-Host", r.Host)

		header, body, err := serializeRequest(r)
		if err != nil {
			http.Error(w, "tunnel: serialize: "+err.Error(), http.StatusInternalServerError)
			return
		}

		pending := newPending(requestID, subdomain, site.ClientID, header, body)
		if err := opts.Registry.AddPending(pending); err != nil {
			http.Error(w, "tunnel: register pending: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// On any exit path, ensure the pending is gone if it was never claimed.
		defer opts.Registry.DropPending(requestID)

		// Notify the client.
		if err := site.Control.SendEvent(r.Context(), protocol.EventCreateProxy, protocol.CreateProxy{
			Host:      site.Host,
			Subdomain: subdomain,
			RequestID: requestID,
			ClientID:  site.ClientID,
		}); err != nil {
			http.Error(w, "tunnel: notify client: "+err.Error(), http.StatusBadGateway)
			return
		}

		// Wait for the proxy WS to attach, bounded by timeout and request ctx.
		waitCtx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()
		if err := pending.WaitReady(waitCtx); err != nil {
			opts.logf("tunnel: proxy never attached for request_id=%s: %v", requestID, err)
			pending.FailResponse(err)
			http.Error(w, "tunnel: client proxy did not attach in time", http.StatusGatewayTimeout)
			return
		}

		// Stream the response back. http.ReadResponse parses the status line
		// + headers from the pipe; resp.Body then lazy-reads remaining bytes
		// as they arrive over the proxy WS.
		resp, err := http.ReadResponse(bufio.NewReader(pending.ResponseReader()), r)
		if err != nil {
			opts.logf("tunnel: parse response for request_id=%s: %v", requestID, err)
			http.Error(w, "tunnel: bad upstream response: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		if _, err := io.Copy(w, resp.Body); err != nil && !errors.Is(err, io.EOF) {
			opts.logf("tunnel: copy body for request_id=%s: %v", requestID, err)
		}
	})
}

// serializeRequest returns the wire-form headers of r (request line + header
// block ending in CRLFCRLF) and a body reader to stream separately.
//
// When r has a known Content-Length, the body is r.Body directly — no
// buffering — so multi-GB uploads pass through chunk-by-chunk.
//
// When the inbound request is chunked or otherwise has an unknown length
// (r.ContentLength < 0), the body is buffered to a byte slice and we
// re-emit it with an explicit Content-Length on the wire. Re-encoding
// chunked transfer on the WebSocket would also work but is more complex;
// buffering keeps the protocol path simple and chunked uploads are
// relatively rare for the workloads this is built for. A future slice can
// remove the fallback by adding chunked re-encoding here.
func serializeRequest(r *http.Request) ([]byte, io.Reader, error) {
	body := io.Reader(r.Body)
	contentLength := r.ContentLength

	if body == nil {
		body = http.NoBody
	}
	if contentLength < 0 {
		buf, err := io.ReadAll(body)
		if err != nil {
			return nil, nil, fmt.Errorf("buffer chunked request: %w", err)
		}
		body = bytes.NewReader(buf)
		contentLength = int64(len(buf))
	}

	var hdr bytes.Buffer
	fmt.Fprintf(&hdr, "%s %s HTTP/1.1\r\n", r.Method, r.URL.RequestURI())
	fmt.Fprintf(&hdr, "Host: %s\r\n", r.Host)
	for k, vs := range r.Header {
		if strings.EqualFold(k, "Host") ||
			strings.EqualFold(k, "Content-Length") ||
			strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&hdr, "%s: %s\r\n", k, v)
		}
	}
	// Always emit an explicit Content-Length so the receiver knows where
	// the request body ends. For GETs / HEADs this is zero.
	fmt.Fprintf(&hdr, "Content-Length: %d\r\n", contentLength)
	hdr.WriteString("\r\n")

	if contentLength == 0 {
		return hdr.Bytes(), nil, nil
	}
	return hdr.Bytes(), body, nil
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
		// Configured base did not match — fall through to permissive mode.
	}
	if i := strings.IndexByte(host, '.'); i > 0 {
		return host[:i]
	}
	// Allow plain "myapp" hosts (handy for tests and curl --resolve setups).
	return host
}

