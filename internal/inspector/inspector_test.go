package inspector_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/inspector"
)

func newStore(t *testing.T) *inspector.Store {
	t.Helper()
	s, err := inspector.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := inspector.Open(""); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestStoreInsertGetRoundTrip(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Millisecond)
	id, err := s.Insert(ctx, inspector.Entry{
		RequestID:  "req-1",
		Subdomain:  "myapp",
		Method:     "POST",
		URI:        "/api/users",
		Host:       "myapp.example.com",
		StartedAt:  now,
		Duration:   42 * time.Millisecond,
		Request:    []byte("POST /api/users HTTP/1.1\r\n"),
		StatusCode: 201,
		Response:   []byte("HTTP/1.1 201 Created\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.RequestID != "req-1" || got.Method != "POST" || got.StatusCode != 201 {
		t.Errorf("fields wrong: %+v", got)
	}
	if string(got.Request) != "POST /api/users HTTP/1.1\r\n" {
		t.Errorf("Request bytes lost: %q", got.Request)
	}
	if !got.StartedAt.Equal(now) {
		t.Errorf("StartedAt = %v, want %v", got.StartedAt, now)
	}
	if got.Duration != 42*time.Millisecond {
		t.Errorf("Duration = %v", got.Duration)
	}
}

func TestStoreListNewestFirst(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		_, _ = s.Insert(ctx, inspector.Entry{RequestID: fmt.Sprintf("req-%d", i)})
	}
	entries, err := s.List(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 5 {
		t.Fatalf("len = %d", len(entries))
	}
	if entries[0].RequestID != "req-4" || entries[4].RequestID != "req-0" {
		t.Fatalf("order wrong: %v", entries)
	}
}

func TestStorePrunesPastMaxEntries(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for i := 0; i < inspector.MaxEntries+25; i++ {
		_, _ = s.Insert(ctx, inspector.Entry{RequestID: fmt.Sprintf("req-%d", i)})
	}
	entries, err := s.List(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != inspector.MaxEntries {
		t.Fatalf("expected cap at %d, got %d", inspector.MaxEntries, len(entries))
	}
	// Oldest 25 should be gone; newest entry survives at the top.
	if entries[0].RequestID != fmt.Sprintf("req-%d", inspector.MaxEntries+24) {
		t.Errorf("newest wrong: %v", entries[0].RequestID)
	}
}

func TestStoreClear(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	_, _ = s.Insert(ctx, inspector.Entry{RequestID: "x"})
	if err := s.Clear(ctx); err != nil {
		t.Fatal(err)
	}
	entries, _ := s.List(ctx, 0)
	if len(entries) != 0 {
		t.Fatalf("expected empty, got %d", len(entries))
	}
}

func TestHTTPListAndGet(t *testing.T) {
	insp, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:0,PortTries:50})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	if err := insp.Record(context.Background(), inspector.Entry{
		RequestID:  "r1",
		Method:     "GET",
		URI:        "/hello",
		Host:       "myapp.example.com",
		StatusCode: 200,
		Response:   []byte("HTTP/1.1 200 OK\r\n\r\nhello"),
	}); err != nil {
		t.Fatal(err)
	}

	res, err := http.Get("http://" + insp.Addr() + "/api/logs")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res.StatusCode)
	}
	var listResp struct {
		Entries []inspector.ListEntry `json:"entries"`
		Count   int                   `json:"count"`
	}
	if err := json.NewDecoder(res.Body).Decode(&listResp); err != nil {
		t.Fatal(err)
	}
	if listResp.Count != 1 || listResp.Entries[0].RequestID != "r1" {
		t.Fatalf("unexpected list: %+v", listResp)
	}

	res2, err := http.Get(fmt.Sprintf("http://%s/api/log/%d", insp.Addr(), listResp.Entries[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", res2.StatusCode)
	}
	var full inspector.FullEntry
	if err := json.NewDecoder(res2.Body).Decode(&full); err != nil {
		t.Fatal(err)
	}
	if string(full.Response) != "HTTP/1.1 200 OK\r\n\r\nhello" {
		t.Fatalf("response bytes lost: %q", full.Response)
	}
}

func TestHTTPGetUnknownIs404(t *testing.T) {
	insp, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:0,PortTries:50})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	res, err := http.Get("http://" + insp.Addr() + "/api/log/9999")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.StatusCode)
	}
}

func TestHTTPClear(t *testing.T) {
	insp, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:0,PortTries:50})
	if err != nil {
		t.Fatal(err)
	}
	defer insp.Close()

	_ = insp.Record(context.Background(), inspector.Entry{RequestID: "x"})
	res, err := http.Get("http://" + insp.Addr() + "/api/logs/clear")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatal("expected 200")
	}
	res2, err := http.Get("http://" + insp.Addr() + "/api/logs")
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	var listResp struct {
		Count int `json:"count"`
	}
	_ = json.NewDecoder(res2.Body).Decode(&listResp)
	if listResp.Count != 0 {
		t.Fatalf("expected 0 after clear, got %d", listResp.Count)
	}
}

func TestStartAutoIncrementsPort(t *testing.T) {
	// Bind a port, then try to Start the inspector on the same port; it
	// should fall through to port+1.
	first, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:0,PortTries:50})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	var firstPort int
	if _, err := fmt.Sscanf(first.Addr(), "127.0.0.1:%d", &firstPort); err != nil {
		t.Fatalf("parse first addr: %v", err)
	}

	second, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:firstPort,PortTries:5})
	if err != nil {
		t.Fatalf("second Start: %v", err)
	}
	defer second.Close()

	if first.Addr() == second.Addr() {
		t.Fatalf("ports collided: %s", first.Addr())
	}
}

func TestStartFailsWhenAllPortsBusy(t *testing.T) {
	first, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:0,PortTries:50})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	var firstPort int
	_, _ = fmt.Sscanf(first.Addr(), "127.0.0.1:%d", &firstPort)

	// portTries=1 means only attempt firstPort; it is busy.
	if _, err := inspector.Start(inspector.Options{DBPath:":memory:",Port:firstPort,PortTries:1}); err == nil {
		t.Fatal("expected error when only attempt is taken")
	} else if !errors.Is(err, err) {
		t.Errorf("error = %v", err)
	}
}
