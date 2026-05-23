package inspector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"time"
)

// ReplayModifiedRequest is the JSON body POSTed to /api/replay-modified.
// OriginalID picks the captured entry to base the replay on; the other
// fields override the corresponding parts of the stored request. Body, if
// supplied, is base64-encoded so binary payloads survive JSON.
type ReplayModifiedRequest struct {
	OriginalID int64             `json:"original_id"`
	Method     string            `json:"method,omitempty"`
	URI        string            `json:"uri,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	BodyBase64 string            `json:"body,omitempty"`
}

// SearchRequest is the JSON body POSTed to /api/logs/search. All filters
// are AND-combined; an empty SearchRequest returns the most recent entries.
type SearchRequest struct {
	Method       string `json:"method,omitempty"`
	URIContains  string `json:"uri_contains,omitempty"`
	StatusMin    int    `json:"status_min,omitempty"`
	StatusMax    int    `json:"status_max,omitempty"`
	Limit        int    `json:"limit,omitempty"`
}

// ReplayResult is the JSON returned by /api/replay/{id} and /api/replay-modified.
type ReplayResult struct {
	OriginalID  int64         `json:"original_id"`
	Method      string        `json:"method"`
	URI         string        `json:"uri"`
	Host        string        `json:"host"`
	Duration    time.Duration `json:"duration"`
	StatusCode  int           `json:"status_code"`
	Request     []byte        `json:"request"`
	Response    []byte        `json:"response"`
	StoredAsID  int64         `json:"stored_as_id"`
}

// replay sends the raw HTTP request bytes to the upstream dialer's
// connection, reads the response, persists a new Entry tagged as a
// replay, and returns the result.
func (i *Inspector) replay(ctx context.Context, requestBytes []byte, method, uri, host string) (*ReplayResult, error) {
	conn, err := i.upstreamDialer(ctx)
	if err != nil {
		return nil, fmt.Errorf("dial upstream: %w", err)
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	started := time.Now()
	if _, err := conn.Write(requestBytes); err != nil {
		return nil, fmt.Errorf("write request: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	truncated := false
	if len(body) > MaxBodyBytes {
		body = body[:MaxBodyBytes]
		truncated = true
	}

	var respBuf bytes.Buffer
	fmt.Fprintf(&respBuf, "HTTP/%d.%d %s\r\n", resp.ProtoMajor, resp.ProtoMinor, resp.Status)
	if err := resp.Header.Write(&respBuf); err != nil {
		return nil, fmt.Errorf("encode response headers: %w", err)
	}
	respBuf.WriteString("\r\n")
	respBuf.Write(body)

	duration := time.Since(started)
	storedID, _ := i.store.Insert(ctx, Entry{
		RequestID:  newReplayRequestID(),
		Subdomain:  "",
		Method:     method,
		URI:        uri,
		Host:       host,
		StartedAt:  started,
		Duration:   duration,
		Request:    requestBytes,
		StatusCode: resp.StatusCode,
		Response:   respBuf.Bytes(),
		Truncated:  truncated,
	})

	return &ReplayResult{
		Method:     method,
		URI:        uri,
		Host:       host,
		Duration:   duration,
		StatusCode: resp.StatusCode,
		Request:    requestBytes,
		Response:   respBuf.Bytes(),
		StoredAsID: storedID,
	}, nil
}

// buildModifiedRequest parses the stored Request bytes, applies the
// overrides from req, and reserializes to HTTP/1.1 wire form ready to
// hand to replay().
func buildModifiedRequest(entry FullEntry, req ReplayModifiedRequest) ([]byte, error) {
	parsed, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(entry.Request)))
	if err != nil {
		return nil, fmt.Errorf("parse stored request: %w", err)
	}

	if req.Method != "" {
		parsed.Method = req.Method
	}
	if req.URI != "" {
		parsed.RequestURI = req.URI
		// Re-parse URL so request-line emission picks up the new URI.
		u, perr := http.NewRequest(parsed.Method, "http://"+parsed.Host+req.URI, nil)
		if perr != nil {
			return nil, fmt.Errorf("parse new URI: %w", perr)
		}
		parsed.URL = u.URL
	}
	for k, v := range req.Headers {
		if v == "" {
			parsed.Header.Del(textproto.CanonicalMIMEHeaderKey(k))
		} else {
			parsed.Header.Set(textproto.CanonicalMIMEHeaderKey(k), v)
		}
	}

	var body []byte
	if req.BodyBase64 != "" {
		body, err = base64.StdEncoding.DecodeString(req.BodyBase64)
		if err != nil {
			return nil, fmt.Errorf("decode body: %w", err)
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", parsed.Method, parsed.URL.RequestURI())
	fmt.Fprintf(&buf, "Host: %s\r\n", parsed.Host)
	// Always emit Connection: close for replay so we can rely on EOF.
	parsed.Header.Set("Connection", "close")
	for k, vs := range parsed.Header {
		if k == "Host" {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&buf, "%s: %s\r\n", k, v)
		}
	}
	if len(body) > 0 || req.BodyBase64 != "" {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	}
	buf.WriteString("\r\n")
	if len(body) > 0 {
		buf.Write(body)
	}
	return buf.Bytes(), nil
}

// newReplayRequestID returns a synthetic request id for stored replays so
// they sort distinctly from real captures.
func newReplayRequestID() string {
	return fmt.Sprintf("replay-%d", time.Now().UnixNano())
}

