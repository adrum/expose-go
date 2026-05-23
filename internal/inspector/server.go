package inspector

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Inspector is a running HTTP server backed by Store. Use Start to spin up
// one bound to a loopback port; the caller defers Close.
type Inspector struct {
	store          *Store
	lis            net.Listener
	server         *http.Server
	upstreamDialer UpstreamDialer
}

// UpstreamDialer returns a connection to the local upstream that replays
// can send raw HTTP request bytes to. The CLI typically wires this to
// net.Dial("tcp", opts.Upstream). When nil, /api/replay* return 503.
type UpstreamDialer func(ctx context.Context) (net.Conn, error)

// Options configures Start. Zero values are valid: DBPath ":memory:",
// no port preference (the OS picks), no upstream dialer.
type Options struct {
	DBPath         string
	Port           int
	PortTries      int
	UpstreamDialer UpstreamDialer
}

// Start opens the store at opts.DBPath and binds an HTTP server on
// 127.0.0.1:opts.Port. If the requested port is busy, ports up to
// opts.PortTries higher are tried — matching the PHP client's "default
// 4040, auto-increments if busy" behavior (docs/protocol.md §11).
func Start(opts Options) (*Inspector, error) {
	if opts.DBPath == "" {
		opts.DBPath = ":memory:"
	}
	if opts.PortTries <= 0 {
		opts.PortTries = 1
	}
	store, err := Open(opts.DBPath)
	if err != nil {
		return nil, err
	}
	lis, err := listenLoopback(opts.Port, opts.PortTries)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	insp := &Inspector{store: store, lis: lis, upstreamDialer: opts.UpstreamDialer}
	insp.server = &http.Server{
		Handler:      insp.handler(),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
	}
	go func() {
		// http.ErrServerClosed is the normal-shutdown outcome.
		if err := insp.server.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// We have no logger here; a future revision could surface
			// this via a callback. For now, drop — the inspector going
			// silent is not fatal to the tunnel.
			_ = err
		}
	}()
	return insp, nil
}

// Close stops the HTTP server and the store.
func (i *Inspector) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = i.server.Shutdown(ctx)
	return i.store.Close()
}

// Addr returns the actual bound address (after port auto-increment).
func (i *Inspector) Addr() string { return i.lis.Addr().String() }

// Record is the Recorder hook the client calls per captured exchange.
// It runs synchronously to keep tests deterministic — production volumes
// are well within SQLite's per-insert budget so a queue is overkill.
func (i *Inspector) Record(ctx context.Context, e Entry) error {
	_, err := i.store.Insert(ctx, e)
	return err
}

func (i *Inspector) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/logs", i.handleList)
	mux.HandleFunc("POST /api/logs/search", i.handleSearch)
	mux.HandleFunc("GET /api/log/{id}", i.handleGet)
	mux.HandleFunc("GET /api/logs/clear", i.handleClear)
	mux.HandleFunc("GET /api/replay/{id}", i.handleReplay)
	mux.HandleFunc("POST /api/replay-modified", i.handleReplayModified)
	mux.HandleFunc("GET /{$}", i.handleIndex)
	return mux
}

func (i *Inspector) handleList(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries, err := i.store.List(r.Context(), limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []ListEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"count":   len(entries),
	})
}

func (i *Inspector) handleGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id must be an integer")
		return
	}
	entry, err := i.store.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "no such entry")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (i *Inspector) handleClear(w http.ResponseWriter, r *http.Request) {
	if err := i.store.Clear(r.Context()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}

func (i *Inspector) handleSearch(w http.ResponseWriter, r *http.Request) {
	var req SearchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeJSONError(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	entries, err := i.store.Search(r.Context(), req)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []ListEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries,
		"count":   len(entries),
	})
}

func (i *Inspector) handleReplay(w http.ResponseWriter, r *http.Request) {
	if i.upstreamDialer == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "replay disabled: no upstream dialer configured")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "id must be an integer")
		return
	}
	entry, err := i.store.Get(r.Context(), id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "no such entry")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := i.replay(r.Context(), entry.Request, entry.Method, entry.URI, entry.Host)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (i *Inspector) handleReplayModified(w http.ResponseWriter, r *http.Request) {
	if i.upstreamDialer == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "replay disabled: no upstream dialer configured")
		return
	}
	var req ReplayModifiedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if req.OriginalID == 0 {
		writeJSONError(w, http.StatusBadRequest, "original_id required")
		return
	}
	entry, err := i.store.Get(r.Context(), req.OriginalID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeJSONError(w, http.StatusNotFound, "no such entry")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	wire, err := buildModifiedRequest(entry, req)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	method := req.Method
	if method == "" {
		method = entry.Method
	}
	uri := req.URI
	if uri == "" {
		uri = entry.URI
	}
	out, err := i.replay(r.Context(), wire, method, uri, entry.Host)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (i *Inspector) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(indexHTML)
}

//go:embed views/index.html
var indexHTML []byte

// listenLoopback binds 127.0.0.1:port with up to portTries-1 fall-throughs
// to the next port. Returns the first listener that bound.
func listenLoopback(port, portTries int) (net.Listener, error) {
	if portTries <= 0 {
		portTries = 1
	}
	var lastErr error
	for i := 0; i < portTries; i++ {
		addr := "127.0.0.1:" + strconv.Itoa(port+i)
		lis, err := net.Listen("tcp", addr)
		if err == nil {
			return lis, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("inspector: bind: %w", lastErr)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
