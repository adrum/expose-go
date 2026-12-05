package server

import (
	"context"
	"errors"
	"io"
	"sort"
	"sync"
	"time"

	"github.com/adrum/expose-go/internal/protocol"
)

// Site is an active tunnel: one authenticated control WS, serving one subdomain.
type Site struct {
	Subdomain   string
	Host        string // local upstream host as reported by the client (display only)
	ServerHost  string
	ClientID    string
	UserID      int // 0 for the AnonymousUser
	ConnectedAt time.Time
	Control     *protocol.Conn
}

// Pending is a public HTTP request waiting for the client's proxy WS to
// attach. Once the proxy attaches, runProxyConnection takes ownership of
// the hijacked public connection and runs a bidirectional byte pipe between
// PublicReader / PublicWriter and the proxy WS frames. This is opaque-byte
// piping per docs/protocol.md §7 / §8, so an Upgrade: websocket request
// followed by a 101 and post-upgrade frames flows through identically to a
// vanilla GET / POST.
//
// HeaderBytes carries the serialized request line + headers (ending in
// \r\n\r\n) that the server emits as the first proxy frame after attach.
type Pending struct {
	RequestID    string
	Subdomain    string
	ClientID     string
	HeaderBytes  []byte
	PublicReader io.Reader
	PublicWriter io.Writer

	publicCloser io.Closer
	ready        chan struct{}
	done         chan struct{}
	closeOnce    sync.Once
	doneOnce     sync.Once
}

// newPending wires together a pending request. publicCloser is closed by
// MarkDone so any in-flight io on the hijacked connection unblocks.
func newPending(requestID, subdomain, clientID string, header []byte, reader io.Reader, writer io.Writer, closer io.Closer) *Pending {
	return &Pending{
		RequestID:    requestID,
		Subdomain:    subdomain,
		ClientID:     clientID,
		HeaderBytes:  header,
		PublicReader: reader,
		PublicWriter: writer,
		publicCloser: closer,
		ready:        make(chan struct{}),
		done:         make(chan struct{}),
	}
}

// MarkReady signals that the proxy WS has attached and the pipe is live.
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

// Done is closed once the proxy handler exits and the hijacked conn has
// been closed. The tunnel handler blocks on this so the http.ServeHTTP
// stack frame outlives the in-flight tunnel — losing it would let Go's
// HTTP server prune the connection bookkeeping while bytes are still flowing.
func (p *Pending) Done() <-chan struct{} { return p.done }

// MarkDone closes the public connection (unblocking any pending reader or
// writer) and signals Done. Safe to call multiple times.
func (p *Pending) MarkDone() {
	p.doneOnce.Do(func() {
		p.closePublic()
		close(p.done)
	})
}

// closePublic releases the underlying hijacked connection.
func (p *Pending) closePublic() {
	p.closeOnce.Do(func() {
		if p.publicCloser != nil {
			_ = p.publicCloser.Close()
		}
	})
}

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

// ReplaceSite registers s in place of old, only while old is still the site
// registered for its subdomain. The user's site count is unchanged: one
// session takes over from another. old's own deferred RemoveSite is then a
// no-op, since the stored client_id no longer matches it.
func (r *Registry) ReplaceSite(old, s *Site) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sites[s.Subdomain] != old {
		return false
	}
	r.sites[s.Subdomain] = s
	return true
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

// Sites returns a snapshot of the currently active sites. The order is
// stable across calls (sorted by subdomain) so admin listings don't shuffle
// on every render.
func (r *Registry) Sites() []*Site {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*Site, 0, len(r.sites))
	for _, s := range r.sites {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subdomain < out[j].Subdomain })
	return out
}

// DisconnectSubdomain closes the control connection for the given subdomain,
// which causes the session goroutine to exit and the site to be evicted
// from the registry via the deferred RemoveSite. Returns true if a site
// was found and closed.
func (r *Registry) DisconnectSubdomain(subdomain string) bool {
	r.mu.Lock()
	site, ok := r.sites[subdomain]
	r.mu.Unlock()
	if !ok {
		return false
	}
	_ = site.Control.Close()
	return true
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
