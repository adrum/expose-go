package admin

import "time"

// These types are placeholder shapes for the admin UI. They are deliberately
// independent of the eventual tunnel/server data model — the UI will be
// wired to real data through DataSource (below) once the protocol library
// is in place.

type User struct {
	ID                   int
	Name                 string
	AuthToken            string
	CanSpecifySubdomains bool
	CanShareTcpPorts     bool
	MaxConnections       int
	CreatedAt            time.Time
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
	Hostname() string
}

func shortToken(t string) string {
	if len(t) <= 12 {
		return t
	}
	return t[:8] + "…" + t[len(t)-4:]
}
