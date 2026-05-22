package server

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/adrum/expose-go/internal/protocol"
)

// Site is an active tunnel: one authenticated control WS, serving one subdomain.
type Site struct {
	Subdomain  string
	Host       string // local upstream host as reported by the client (display only)
	ServerHost string
	ClientID   string
	UserID     int // 0 for the AnonymousUser
	Control    *protocol.Conn
}

// Pending is a public HTTP request waiting for the client's proxy WS to
// attach and stream a response. Created by the tunnel handler and consumed
// by the proxy-WS dispatcher.
type Pending struct {
	RequestID    string
	Subdomain    string
	ClientID     string
	RequestBytes []byte // serialized HTTP/1.1 request (headers + buffered body)

	ready     chan struct{}
	pr        *io.PipeReader
	pw        *io.PipeWriter
	closeOnce sync.Once
}

func newPending(requestID, subdomain, clientID string, reqBytes []byte) *Pending {
	pr, pw := io.Pipe()
	return &Pending{
		RequestID:    requestID,
		Subdomain:    subdomain,
		ClientID:     clientID,
		RequestBytes: reqBytes,
		ready:        make(chan struct{}),
		pr:           pr,
		pw:           pw,
	}
}

// MarkReady signals that the proxy WS has attached and the request is in flight.
func (p *Pending) MarkReady() { close(p.ready) }

// WaitReady blocks until MarkReady is called or ctx is cancelled.
func (p *Pending) WaitReady(ctx context.Context) error {
	select {
	case <-p.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// WriteResponseChunk appends a chunk of the proxy's response stream.
func (p *Pending) WriteResponseChunk(b []byte) error {
	_, err := p.pw.Write(b)
	return err
}

// CloseResponse marks the response stream as complete (proxy WS closed).
func (p *Pending) CloseResponse() {
	p.closeOnce.Do(func() { _ = p.pw.Close() })
}

// FailResponse closes the pipe with an error so the public handler unblocks
// and can surface a 502.
func (p *Pending) FailResponse(err error) {
	p.closeOnce.Do(func() { _ = p.pw.CloseWithError(err) })
}

// ResponseReader returns the read side of the response pipe. The reader
// produces raw HTTP/1.1 response bytes streamed from the proxy WS.
func (p *Pending) ResponseReader() io.Reader { return p.pr }

// Registry tracks active sites and pending requests. Safe for concurrent use.
type Registry struct {
	mu        sync.Mutex
	sites     map[string]*Site    // subdomain -> site
	pending   map[string]*Pending // request_id -> pending
	userCount map[int]int         // user_id -> number of active sites
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		sites:     make(map[string]*Site),
		pending:   make(map[string]*Pending),
		userCount: make(map[int]int),
	}
}

// ErrSubdomainTaken is returned by AddSite when another control connection
// already owns the requested subdomain.
var ErrSubdomainTaken = errors.New("server: subdomain already in use")

// AddSite registers a site. Returns ErrSubdomainTaken if the subdomain is
// already claimed by another active connection.
func (r *Registry) AddSite(s *Site) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.sites[s.Subdomain]; exists {
		return ErrSubdomainTaken
	}
	r.sites[s.Subdomain] = s
	r.userCount[s.UserID]++
	return nil
}

// RemoveSite removes the site for subdomain only if the stored entry matches
// the given client_id (so a stale defer from a replaced connection cannot
// evict the live one).
func (r *Registry) RemoveSite(subdomain, clientID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s, ok := r.sites[subdomain]; ok && s.ClientID == clientID {
		delete(r.sites, subdomain)
		if r.userCount[s.UserID] > 0 {
			r.userCount[s.UserID]--
		}
		if r.userCount[s.UserID] == 0 {
			delete(r.userCount, s.UserID)
		}
	}
}

// CountForUser returns the number of currently active sites owned by userID.
func (r *Registry) CountForUser(userID int) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.userCount[userID]
}

// LookupSite returns the active site for subdomain, or nil.
func (r *Registry) LookupSite(subdomain string) *Site {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.sites[subdomain]
}

// AddPending registers a pending request. Returns an error if the request_id
// is already in use (should be impossible with a sane id generator).
func (r *Registry) AddPending(p *Pending) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.pending[p.RequestID]; exists {
		return errors.New("server: duplicate request_id")
	}
	r.pending[p.RequestID] = p
	return nil
}

// TakePending atomically removes and returns the pending request for id, or
// nil if there is no such pending request. Used by the proxy-WS dispatcher
// so two registerProxy events with the same id can't bind to the same Pending.
func (r *Registry) TakePending(id string) *Pending {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.pending[id]
	if !ok {
		return nil
	}
	delete(r.pending, id)
	return p
}

// DropPending removes a pending request by id without consuming it. Used by
// the public handler when it gives up (timeout, ctx done, etc).
func (r *Registry) DropPending(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pending, id)
}
