package admin

import (
	"errors"
	"time"
)

// ErrNotFound is returned by DataSource methods that look up a single row.
var ErrNotFound = errors.New("admin: not found")

// These types are placeholder shapes for the admin UI. They are deliberately
// independent of the eventual tunnel/server data model — the UI will be
// wired to real data through DataSource (below) once the protocol library
// is in place.

type User struct {
	ID                   int
	Name                 string
	AuthToken            string
	CanSpecifySubdomains bool
	CanSpecifyDomains    bool
	CanShareTcpPorts     bool
	MaxConnections       int
	CreatedAt            time.Time
}

// CreateUserInput carries the form fields a CreateUser handler accepts.
// The DataSource is responsible for token generation so the admin layer
// stays free of crypto concerns.
type CreateUserInput struct {
	Name                 string
	CanSpecifySubdomains bool
	CanSpecifyDomains    bool
	CanShareTcpPorts     bool
	MaxConnections       int
}

// UpdateUserInput is the editable subset of User. The token is intentionally
// not here — rotating credentials is a separate, explicit action via
// RegenerateUserToken.
type UpdateUserInput struct {
	Name                 string
	CanSpecifySubdomains bool
	CanSpecifyDomains    bool
	CanShareTcpPorts     bool
	MaxConnections       int
}

func (u User) AuthTokenShort() string { return shortToken(u.AuthToken) }

type Site struct {
	// ID is the stable identifier used in /api/sites/{id}. For live tunnels
	// the registry uses the subdomain as the id; fake/test sources may use
	// anything unique.
	ID          string
	Subdomain   string
	Host        string
	AuthToken   string
	ConnectedAt time.Time
}

func (s Site) AuthTokenShort() string { return shortToken(s.AuthToken) }

type Setting struct {
	Label string
	Value string
}

// DataSource is what the admin package needs from the rest of the world.
// A fake implementation lives below for the standalone demo; the real
// expose-server will provide one backed by the actual stores.
type DataSource interface {
	Sites(query string) []Site
	Users(query string, page, perPage int) (users []User, total int)
	Settings() []Setting
	DisconnectSite(id string) bool
	DeleteUser(id int) bool
	// CreateUser generates a fresh auth token, persists the user, and
	// returns the populated User (including the generated token, which is
	// the only chance the operator has to copy it).
	CreateUser(input CreateUserInput) (User, error)
	// GetUser returns the user matching id, or ErrNotFound.
	GetUser(id int) (User, error)
	// UpdateUser writes the editable fields; token is not touched.
	UpdateUser(id int, input UpdateUserInput) (User, error)
	// RegenerateUserToken rotates the user's token and returns the new
	// value so the dashboard can flash it once.
	RegenerateUserToken(id int) (newToken string, err error)
	Hostname() string
}

func shortToken(t string) string {
	if len(t) <= 12 {
		return t
	}
	return t[:8] + "…" + t[len(t)-4:]
}
