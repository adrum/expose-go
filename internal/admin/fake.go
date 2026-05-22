package admin

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// FakeDataSource is an in-memory DataSource for the dashboard demo and
// tests. It will be replaced by a real store once the tunnel/server
// package exists; nothing outside this package should depend on it.
type FakeDataSource struct {
	mu       sync.Mutex
	users    []User
	sites    []Site
	hostname string
	nextID   int
}

func NewFakeDataSource(hostname string) *FakeDataSource {
	now := time.Now()
	return &FakeDataSource{
		hostname: hostname,
		nextID:   4,
		users: []User{
			{ID: 1, Name: "Default", AuthToken: "a8f4b3c2e1d09876fedcba0987654321", CanSpecifySubdomains: true, CanShareTcpPorts: true, MaxConnections: 5, CreatedAt: now.Add(-72 * time.Hour)},
			{ID: 2, Name: "Marcel", AuthToken: "11112222333344445555666677778888", CanSpecifySubdomains: true, MaxConnections: 1, CreatedAt: now.Add(-24 * time.Hour)},
			{ID: 3, Name: "Diana", AuthToken: "abcdef0123456789abcdef0123456789", MaxConnections: 1, CreatedAt: now.Add(-3 * time.Hour)},
		},
		sites: []Site{
			{ID: "midscale", Subdomain: "midscale", Host: "127.0.0.1:3000", AuthToken: "a8f4b3c2e1d09876fedcba0987654321", ConnectedAt: now.Add(-2 * time.Hour)},
			{ID: "demo", Subdomain: "demo", Host: "127.0.0.1:8000", AuthToken: "11112222333344445555666677778888", ConnectedAt: now.Add(-30 * time.Minute)},
		},
	}
}

func (f *FakeDataSource) Hostname() string { return f.hostname }

func (f *FakeDataSource) Sites(q string) []Site {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q == "" {
		out := make([]Site, len(f.sites))
		copy(out, f.sites)
		return out
	}
	q = strings.ToLower(q)
	var out []Site
	for _, s := range f.sites {
		if strings.Contains(strings.ToLower(s.Subdomain), q) || strings.Contains(strings.ToLower(s.AuthToken), q) {
			out = append(out, s)
		}
	}
	return out
}

func (f *FakeDataSource) Users(q string, page, perPage int) ([]User, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var filtered []User
	q = strings.ToLower(q)
	for _, u := range f.users {
		if q == "" || strings.Contains(strings.ToLower(u.Name), q) || strings.Contains(strings.ToLower(u.AuthToken), q) {
			filtered = append(filtered, u)
		}
	}
	total := len(filtered)
	if perPage <= 0 {
		perPage = 20
	}
	if page <= 0 {
		page = 1
	}
	start := (page - 1) * perPage
	if start >= total {
		return []User{}, total
	}
	end := start + perPage
	if end > total {
		end = total
	}
	return filtered[start:end], total
}

func (f *FakeDataSource) Settings() []Setting {
	return []Setting{
		{"Hostname", f.hostname},
		{"Validate auth tokens", "true"},
		{"Maximum connection length", "0 (unlimited)"},
		{"Connection cooldown", "0 (disabled)"},
		{"Max open connections per user", "0 (unlimited)"},
		{"Reserved subdomains", "—"},
		{"TCP port sharing", "enabled"},
		{"TCP port range", "50000–60000"},
	}
}

func (f *FakeDataSource) DisconnectSite(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, s := range f.sites {
		if s.ID == id {
			f.sites = append(f.sites[:i], f.sites[i+1:]...)
			return true
		}
	}
	return false
}

func (f *FakeDataSource) DeleteUser(id int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, u := range f.users {
		if u.ID == id {
			f.users = append(f.users[:i], f.users[i+1:]...)
			return true
		}
	}
	return false
}

func (f *FakeDataSource) GetUser(id int) (User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, u := range f.users {
		if u.ID == id {
			return u, nil
		}
	}
	return User{}, ErrNotFound
}

func (f *FakeDataSource) UpdateUser(id int, input UpdateUserInput) (User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, u := range f.users {
		if u.ID == id {
			u.Name = input.Name
			u.CanSpecifySubdomains = input.CanSpecifySubdomains
			u.CanSpecifyDomains = input.CanSpecifyDomains
			u.CanShareTcpPorts = input.CanShareTcpPorts
			u.MaxConnections = input.MaxConnections
			f.users[i] = u
			return u, nil
		}
	}
	return User{}, ErrNotFound
}

func (f *FakeDataSource) RegenerateUserToken(id int) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, u := range f.users {
		if u.ID == id {
			newTok := fmt.Sprintf("fake-rotated-%08d-%d", id, time.Now().UnixNano())
			u.AuthToken = newTok
			f.users[i] = u
			return newTok, nil
		}
	}
	return "", ErrNotFound
}

func (f *FakeDataSource) CreateUser(input CreateUserInput) (User, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := f.nextID
	if id == 0 {
		id = len(f.users) + 1
	}
	f.nextID = id + 1
	u := User{
		ID:                   id,
		Name:                 input.Name,
		AuthToken:            fmt.Sprintf("fake-%08d-token", id),
		CanSpecifySubdomains: input.CanSpecifySubdomains,
		CanSpecifyDomains:    input.CanSpecifyDomains,
		CanShareTcpPorts:     input.CanShareTcpPorts,
		MaxConnections:       input.MaxConnections,
		CreatedAt:            time.Now(),
	}
	f.users = append(f.users, u)
	return u, nil
}
