package server

import (
	"errors"
	"sync"
	"time"
)

// User is the per-user state consulted at authenticate time.
//
// MaxConnections of 0 means unlimited. CooldownEndsAt being zero means no
// cooldown is active. Token is the value the client puts in ?authToken= on
// the control dial.
type User struct {
	ID                   int
	Name                 string
	Token                string
	CanSpecifySubdomains bool
	CanSpecifyDomains    bool
	CanShareTCPPorts     bool
	MaxConnections       int
	CooldownEndsAt       time.Time
}

// AnonymousUser is the placeholder user attached to connections accepted
// without token validation. It has every capability enabled so the
// permissive "validate_auth_tokens=false" path matches the PHP server's
// behavior (docs/protocol.md §4.2: "if false, anyone who can reach the
// endpoint passes auth").
var AnonymousUser = &User{
	ID:                   0,
	Name:                 "anonymous",
	CanSpecifySubdomains: true,
	CanSpecifyDomains:    true,
	CanShareTCPPorts:     true,
}

// UserStore is the lookup interface the control handler uses to resolve a
// dial-time auth token into a User. Implementations should return
// ErrUserNotFound for unknown tokens (not nil, nil) so the handler can
// distinguish "unknown user" from "store unavailable".
type UserStore interface {
	FindByToken(token string) (*User, error)
}

// ErrUserNotFound is the canonical "no such token" return from a UserStore.
var ErrUserNotFound = errors.New("server: user not found")

// MemoryUserStore is an in-memory UserStore suitable for tests and the
// initial demo binary. It is safe for concurrent use.
type MemoryUserStore struct {
	mu    sync.RWMutex
	byTok map[string]*User
}

// NewMemoryUserStore returns a store pre-populated with the given users.
// Users are indexed by their Token field; an empty Token is rejected so a
// missing dial-time token cannot accidentally match a real user.
func NewMemoryUserStore(users ...*User) *MemoryUserStore {
	s := &MemoryUserStore{byTok: make(map[string]*User, len(users))}
	for _, u := range users {
		s.Add(u)
	}
	return s
}

// Add inserts or replaces a user. Users with an empty Token are skipped.
func (s *MemoryUserStore) Add(u *User) {
	if u == nil || u.Token == "" {
		return
	}
	s.mu.Lock()
	s.byTok[u.Token] = u
	s.mu.Unlock()
}

// Remove deletes a user by token. Returns true if a user was removed.
func (s *MemoryUserStore) Remove(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byTok[token]; ok {
		delete(s.byTok, token)
		return true
	}
	return false
}

// FindByToken returns the user matching token, or ErrUserNotFound.
func (s *MemoryUserStore) FindByToken(token string) (*User, error) {
	if token == "" {
		return nil, ErrUserNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.byTok[token]
	if !ok {
		return nil, ErrUserNotFound
	}
	return u, nil
}
