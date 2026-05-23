package inspector_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adrum/expose-go/internal/inspector"
)

// upstreamFixture starts a real HTTP server that records every request it
// receives so a test can assert "did the inspector forward what I expect."
// Returns a dialer suitable for inspector.Options.UpstreamDialer.
func upstreamFixture(t *testing.T, h http.Handler) (*httptest.Server, func(context.Context) (net.Conn, error)) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	dialer := func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}
	return srv, dialer
}

func TestReplayOriginalRequest(t *testing.T) {
	var sawHeader string
	_, dialer := upstreamFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawHeader = r.Header.Get("X-Replay-Marker")
		fmt.Fprintf(w, "echo %s %s", r.Method, r.URL.Path)
	}))

	insp, err := inspector.Start(inspector.Options{
		DBPath: ":memory:", PortTries: 50, UpstreamDialer: dialer,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	// Pre-load one entry whose Request bytes are a valid HTTP/1.1 request.
	rawReq := "GET /hello HTTP/1.1\r\n" +
		"Host: original.example.com\r\n" +
		"X-Replay-Marker: yes\r\n" +
		"Connection: close\r\n" +
		"\r\n"
	id, err := insertEntry(insp, inspector.Entry{
		RequestID: "orig", Method: "GET", URI: "/hello",
		Host: "original.example.com", StatusCode: 200,
		Request: []byte(rawReq),
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := http.Get(fmt.Sprintf("http://%s/api/replay/%d", insp.Addr(), id))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, body = %s", res.StatusCode, body)
	}
	var result inspector.ReplayResult
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.StatusCode != 200 {
		t.Errorf("StatusCode = %d", result.StatusCode)
	}
	if !bytes.Contains(result.Response, []byte("echo GET /hello")) {
		t.Errorf("response body lost: %q", result.Response)
	}
	if sawHeader != "yes" {
		t.Errorf("upstream did not see X-Replay-Marker; got %q", sawHeader)
	}
	if result.StoredAsID == 0 {
		t.Error("replay should have been stored as a new entry")
	}
}

func TestReplayModifiedChangesMethodAndBody(t *testing.T) {
	var sawMethod string
	var sawBody []byte
	_, dialer := upstreamFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawMethod = r.Method
		sawBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		fmt.Fprintf(w, "got %d bytes", len(sawBody))
	}))

	insp, err := inspector.Start(inspector.Options{
		DBPath: ":memory:", PortTries: 50, UpstreamDialer: dialer,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	rawReq := "GET /old HTTP/1.1\r\n" +
		"Host: original.example.com\r\n" +
		"\r\n"
	id, err := insertEntry(insp, inspector.Entry{
		RequestID: "orig", Method: "GET", URI: "/old",
		Host: "original.example.com", Request: []byte(rawReq),
	})
	if err != nil {
		t.Fatal(err)
	}

	body := base64.StdEncoding.EncodeToString([]byte("hello-replay"))
	req, _ := json.Marshal(inspector.ReplayModifiedRequest{
		OriginalID: id,
		Method:     "POST",
		URI:        "/new",
		Headers:    map[string]string{"Content-Type": "text/plain"},
		BodyBase64: body,
	})
	res, err := http.Post(
		fmt.Sprintf("http://%s/api/replay-modified", insp.Addr()),
		"application/json", bytes.NewReader(req),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("status = %d, body = %s", res.StatusCode, b)
	}
	var result inspector.ReplayResult
	_ = json.NewDecoder(res.Body).Decode(&result)
	if result.StatusCode != http.StatusCreated {
		t.Errorf("StatusCode = %d", result.StatusCode)
	}
	if sawMethod != "POST" {
		t.Errorf("upstream method = %q, want POST", sawMethod)
	}
	if string(sawBody) != "hello-replay" {
		t.Errorf("upstream body = %q", sawBody)
	}
}

func TestReplayDisabledWithoutDialer(t *testing.T) {
	insp, err := inspector.Start(inspector.Options{DBPath: ":memory:", PortTries: 50})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	res, err := http.Get(fmt.Sprintf("http://%s/api/replay/1", insp.Addr()))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", res.StatusCode)
	}
}

func TestSearchFiltersByMethodAndStatus(t *testing.T) {
	insp, err := inspector.Start(inspector.Options{DBPath: ":memory:", PortTries: 50})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	seed := []inspector.Entry{
		{RequestID: "1", Method: "GET", URI: "/a", StatusCode: 200},
		{RequestID: "2", Method: "POST", URI: "/a", StatusCode: 201},
		{RequestID: "3", Method: "GET", URI: "/b", StatusCode: 404},
		{RequestID: "4", Method: "GET", URI: "/x/y", StatusCode: 500},
	}
	for _, e := range seed {
		if _, err := insertEntry(insp, e); err != nil {
			t.Fatal(err)
		}
	}

	cases := []struct {
		name    string
		req     inspector.SearchRequest
		wantIDs []string
	}{
		{"method=GET", inspector.SearchRequest{Method: "GET"}, []string{"4", "3", "1"}},
		{"uri contains /a", inspector.SearchRequest{URIContains: "/a"}, []string{"2", "1"}},
		{"status >=400", inspector.SearchRequest{StatusMin: 400}, []string{"4", "3"}},
		{"GET + 4xx", inspector.SearchRequest{Method: "GET", StatusMin: 400, StatusMax: 499}, []string{"3"}},
		{"nothing matches", inspector.SearchRequest{Method: "DELETE"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body, _ := json.Marshal(c.req)
			res, err := http.Post(fmt.Sprintf("http://%s/api/logs/search", insp.Addr()),
				"application/json", bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			var out struct {
				Entries []inspector.ListEntry `json:"entries"`
			}
			_ = json.NewDecoder(res.Body).Decode(&out)
			var gotIDs []string
			for _, e := range out.Entries {
				gotIDs = append(gotIDs, e.RequestID)
			}
			if !equalStringSlices(gotIDs, c.wantIDs) {
				t.Errorf("got %v, want %v", gotIDs, c.wantIDs)
			}
		})
	}
}

// insertEntry pokes a row directly into the store via the Recorder hook.
func insertEntry(insp *inspector.Inspector, e inspector.Entry) (int64, error) {
	if err := insp.Record(context.Background(), e); err != nil {
		return 0, err
	}
	// Re-query for the assigned row id by walking the most recent list.
	url := fmt.Sprintf("http://%s/api/logs", insp.Addr())
	res, err := http.Get(url)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	var resp struct {
		Entries []inspector.ListEntry `json:"entries"`
	}
	if err := json.NewDecoder(res.Body).Decode(&resp); err != nil {
		return 0, err
	}
	if len(resp.Entries) == 0 {
		return 0, fmt.Errorf("no entries after insert")
	}
	return resp.Entries[0].ID, nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
