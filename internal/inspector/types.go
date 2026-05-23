// Package inspector is the client-local request log + dashboard, modelled
// after the PHP client's inspector at docs/protocol.md §11.
//
// The client process owns it: an Inspector starts an HTTP server on a
// loopback port and a SQLite store keyed by request_id. handleProxy on the
// client side records each tunneled HTTP request through the Recorder
// interface, and operators inspect the captured traffic via the JSON API
// (or, in the future, a small HTML page on the root of the same port).
package inspector

import "time"

// MaxBodyBytes is the per-direction cap on captured body bytes (1 MiB).
// Larger bodies are truncated to this size and the entry's Truncated flag
// is set. Matches docs/protocol.md §11.
const MaxBodyBytes = 1 << 20

// MaxEntries is the ring-buffer size; older entries are pruned on insert.
const MaxEntries = 100

// Entry is one captured HTTP exchange. Request and Response are the
// wire-form bytes (headers + body) up to MaxBodyBytes each.
type Entry struct {
	RequestID  string        `json:"request_id"`
	Subdomain  string        `json:"subdomain"`
	Method     string        `json:"method"`
	URI        string        `json:"uri"`
	Host       string        `json:"host"`
	StartedAt  time.Time     `json:"started_at"`
	Duration   time.Duration `json:"duration"`
	Request    []byte        `json:"request,omitempty"`
	StatusCode int           `json:"status_code"`
	Response   []byte        `json:"response,omitempty"`
	Truncated  bool          `json:"truncated,omitempty"`
}
