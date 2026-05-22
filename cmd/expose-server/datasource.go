package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/adrum/expose-go/internal/admin"
	"github.com/adrum/expose-go/internal/server"
	"github.com/adrum/expose-go/internal/sqlstore"
)

// adminDataSource adapts the live Registry + sqlstore.Store into the
// interface the admin dashboard speaks. Sites come from the in-memory
// Registry (only active tunnels are listed); users come from SQLite.
type adminDataSource struct {
	registry *server.Registry
	store    *sqlstore.Store
	hostname string
	settings []admin.Setting
}

func newAdminDataSource(registry *server.Registry, store *sqlstore.Store, hostname string, settings []admin.Setting) *adminDataSource {
	return &adminDataSource{registry: registry, store: store, hostname: hostname, settings: settings}
}

func (a *adminDataSource) Hostname() string { return a.hostname }

func (a *adminDataSource) Sites(query string) []admin.Site {
	live := a.registry.Sites()
	tokenByUser := map[int]string{}
	for _, u := range listAll(a.store) {
		tokenByUser[u.ID] = u.Token
	}
	q := strings.ToLower(query)
	out := make([]admin.Site, 0, len(live))
	for _, s := range live {
		ent := admin.Site{
			ID:          s.Subdomain,
			Subdomain:   s.Subdomain,
			Host:        s.Host,
			AuthToken:   tokenByUser[s.UserID],
			ConnectedAt: s.ConnectedAt,
		}
		if q != "" && !strings.Contains(strings.ToLower(ent.Subdomain), q) && !strings.Contains(strings.ToLower(ent.AuthToken), q) {
			continue
		}
		out = append(out, ent)
	}
	return out
}

func (a *adminDataSource) Users(query string, page, perPage int) ([]admin.User, int) {
	all := listAll(a.store)
	q := strings.ToLower(query)
	var filtered []admin.User
	for _, u := range all {
		entry := admin.User{
			ID:                   u.ID,
			Name:                 u.Name,
			AuthToken:            u.Token,
			CanSpecifySubdomains: u.CanSpecifySubdomains,
			CanSpecifyDomains:    u.CanSpecifyDomains,
			CanShareTcpPorts:     u.CanShareTCPPorts,
			MaxConnections:       u.MaxConnections,
			// created_at is not yet surfaced through the typed User; fill
			// with zero time which the template formats as a blank cell.
		}
		if q != "" && !strings.Contains(strings.ToLower(entry.Name), q) && !strings.Contains(strings.ToLower(entry.AuthToken), q) {
			continue
		}
		filtered = append(filtered, entry)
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
		return []admin.User{}, total
	}
	end := start + perPage
	if end > total {
		end = total
	}
	return filtered[start:end], total
}

func (a *adminDataSource) Settings() []admin.Setting { return a.settings }

func (a *adminDataSource) DisconnectSite(id string) bool {
	return a.registry.DisconnectSubdomain(id)
}

func (a *adminDataSource) DeleteUser(id int) bool {
	if a.store == nil {
		return false
	}
	ok, err := a.store.DeleteUser(int64(id))
	if err != nil {
		return false
	}
	return ok
}

func (a *adminDataSource) CreateUser(input admin.CreateUserInput) (admin.User, error) {
	if a.store == nil {
		return admin.User{}, fmt.Errorf("no user store configured")
	}
	token, err := generateToken()
	if err != nil {
		return admin.User{}, err
	}
	id, err := a.store.AddUser(&server.User{
		Name:                 input.Name,
		Token:                token,
		CanSpecifySubdomains: input.CanSpecifySubdomains,
		CanSpecifyDomains:    input.CanSpecifyDomains,
		CanShareTCPPorts:     input.CanShareTcpPorts,
		MaxConnections:       input.MaxConnections,
	})
	if err != nil {
		return admin.User{}, err
	}
	return admin.User{
		ID:                   int(id),
		Name:                 input.Name,
		AuthToken:            token,
		CanSpecifySubdomains: input.CanSpecifySubdomains,
		CanSpecifyDomains:    input.CanSpecifyDomains,
		CanShareTcpPorts:     input.CanShareTcpPorts,
		MaxConnections:       input.MaxConnections,
	}, nil
}

func (a *adminDataSource) GetUser(id int) (admin.User, error) {
	if a.store == nil {
		return admin.User{}, admin.ErrNotFound
	}
	u, err := a.store.FindByID(int64(id))
	if err != nil {
		// sqlstore surfaces server.ErrUserNotFound; the admin layer has
		// its own sentinel so it does not have to know about server's.
		return admin.User{}, admin.ErrNotFound
	}
	return admin.User{
		ID:                   u.ID,
		Name:                 u.Name,
		AuthToken:            u.Token,
		CanSpecifySubdomains: u.CanSpecifySubdomains,
		CanSpecifyDomains:    u.CanSpecifyDomains,
		CanShareTcpPorts:     u.CanShareTCPPorts,
		MaxConnections:       u.MaxConnections,
	}, nil
}

func (a *adminDataSource) UpdateUser(id int, input admin.UpdateUserInput) (admin.User, error) {
	if a.store == nil {
		return admin.User{}, admin.ErrNotFound
	}
	err := a.store.UpdateUser(int64(id), &server.User{
		Name:                 input.Name,
		CanSpecifySubdomains: input.CanSpecifySubdomains,
		CanSpecifyDomains:    input.CanSpecifyDomains,
		CanShareTCPPorts:     input.CanShareTcpPorts,
		MaxConnections:       input.MaxConnections,
	})
	if err != nil {
		return admin.User{}, err
	}
	return a.GetUser(id)
}

func (a *adminDataSource) RegenerateUserToken(id int) (string, error) {
	if a.store == nil {
		return "", admin.ErrNotFound
	}
	token, err := generateToken()
	if err != nil {
		return "", err
	}
	if err := a.store.UpdateUserToken(int64(id), token); err != nil {
		return "", err
	}
	return token, nil
}

// generateToken returns 16 random bytes as a 32-char hex string. The token
// is the operator's only credential, so the value never leaves this binary
// unless the operator copies it from the dashboard's one-shot flash.
func generateToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// listAll fetches every user once. Pagination happens in-memory above;
// the user list is expected to stay small for the demo binary, and lifting
// pagination into SQL is a follow-up if it ever grows.
func listAll(store *sqlstore.Store) []*server.User {
	if store == nil {
		return nil
	}
	us, err := store.ListUsers()
	if err != nil {
		return nil
	}
	return us
}
