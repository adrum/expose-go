package sqlstore

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/adrum/expose-go/internal/server"
)

// Rows use the PHP expose-server's users columns (see schema.go): the token
// is auth_token, cooldown_ends_at is a nullable unix time, and timestamps
// are written in PHP's date('Y-m-d H:i:s') format. When s.legacy is set the
// old expose-go columns (token, cooldown_ends_at_unix) are written too.

const userColumns = `id, name, auth_token,
		can_specify_subdomains, can_specify_domains, can_share_tcp_ports,
		max_connections, cooldown_ends_at`

// phpDateTime is PHP's date('Y-m-d H:i:s'), in local time like the PHP server.
func phpDateTime(t time.Time) string { return t.Format("2006-01-02 15:04:05") }

// FindByToken implements server.UserStore.
func (s *Store) FindByToken(token string) (*server.User, error) {
	if token == "" {
		return nil, server.ErrUserNotFound
	}
	row := s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE auth_token = ?`, token)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, server.ErrUserNotFound
	}
	return u, err
}

// AddUser inserts a new user. Token must be non-empty and unique.
//
// The PHP schema has no UNIQUE constraint on auth_token, so uniqueness is
// checked here, as the PHP server's storeUser does by looking the token up
// first.
func (s *Store) AddUser(u *server.User) (int64, error) {
	if u == nil || u.Token == "" {
		return 0, errors.New("sqlstore: AddUser requires a non-empty token")
	}
	if _, err := s.FindByToken(u.Token); err == nil {
		return 0, errors.New("sqlstore: insert user: a user with this token already exists")
	} else if !errors.Is(err, server.ErrUserNotFound) {
		return 0, fmt.Errorf("sqlstore: insert user: %w", err)
	}
	cols := `name, auth_token, can_specify_subdomains, can_specify_domains, can_share_tcp_ports,
		max_connections, cooldown_ends_at, created_at`
	vals := `?, ?, ?, ?, ?, ?, ?, ?`
	args := []any{
		u.Name, u.Token,
		boolToInt(u.CanSpecifySubdomains), boolToInt(u.CanSpecifyDomains), boolToInt(u.CanShareTCPPorts),
		u.MaxConnections, nullableUnix(u.CooldownEndsAt), phpDateTime(time.Now()),
	}
	if s.legacy {
		cols += `, token, cooldown_ends_at_unix`
		vals += `, ?, ?`
		args = append(args, u.Token, unixOrZero(u.CooldownEndsAt))
	}
	res, err := s.db.Exec(`INSERT INTO users (`+cols+`) VALUES (`+vals+`)`, args...)
	if err != nil {
		return 0, fmt.Errorf("sqlstore: insert user: %w", err)
	}
	return res.LastInsertId()
}

// DeleteUser removes a user by id. Returns true if a row was deleted.
func (s *Store) DeleteUser(id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// FindByID looks up a user by primary key.
func (s *Store) FindByID(id int64) (*server.User, error) {
	row := s.db.QueryRow(`SELECT `+userColumns+` FROM users WHERE id = ?`, id)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, server.ErrUserNotFound
	}
	return u, err
}

// UpdateUser writes name, flags, MaxConnections, and CooldownEndsAt for the
// existing user. The token is intentionally not modified — use
// UpdateUserToken so callers must opt into rotating credentials.
func (s *Store) UpdateUser(id int64, u *server.User) error {
	if u == nil {
		return errors.New("sqlstore: UpdateUser requires a non-nil user")
	}
	set := `name = ?,
		can_specify_subdomains = ?, can_specify_domains = ?, can_share_tcp_ports = ?,
		max_connections = ?, cooldown_ends_at = ?`
	args := []any{
		u.Name,
		boolToInt(u.CanSpecifySubdomains), boolToInt(u.CanSpecifyDomains), boolToInt(u.CanShareTCPPorts),
		u.MaxConnections, nullableUnix(u.CooldownEndsAt),
	}
	if s.legacy {
		set += `, cooldown_ends_at_unix = ?`
		args = append(args, unixOrZero(u.CooldownEndsAt))
	}
	res, err := s.db.Exec(`UPDATE users SET `+set+` WHERE id = ?`, append(args, id)...)
	if err != nil {
		return fmt.Errorf("sqlstore: update user %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// MySQL reports 0 affected rows when nothing changed, so confirm
		// the user really is missing before saying so.
		if _, ferr := s.FindByID(id); ferr != nil {
			return server.ErrUserNotFound
		}
	}
	return nil
}

// UpdateUserToken rotates the auth token. Existing tunnel sessions stay up
// because they are already authenticated; new connections need the new
// token.
func (s *Store) UpdateUserToken(id int64, newToken string) error {
	if newToken == "" {
		return errors.New("sqlstore: UpdateUserToken requires a non-empty token")
	}
	q := `UPDATE users SET auth_token = ? WHERE id = ?`
	args := []any{newToken, id}
	if s.legacy {
		q = `UPDATE users SET auth_token = ?, token = ? WHERE id = ?`
		args = []any{newToken, newToken, id}
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return fmt.Errorf("sqlstore: rotate token for %d: %w", id, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return server.ErrUserNotFound
	}
	return nil
}

// UpdateLastSharedAt records that the user just started sharing, as the PHP
// server does after a token passes authentication (date('Y-m-d')).
func (s *Store) UpdateLastSharedAt(id int) error {
	_, err := s.db.Exec(`UPDATE users SET last_shared_at = ? WHERE id = ?`, time.Now().Format("2006-01-02"), id)
	if err != nil {
		return fmt.Errorf("sqlstore: update last_shared_at for %d: %w", id, err)
	}
	return nil
}

// ListUsers returns all users ordered by id.
func (s *Store) ListUsers() ([]*server.User, error) {
	rows, err := s.db.Query(`SELECT ` + userColumns + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*server.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// scannable is what both *sql.Row and *sql.Rows satisfy for the columns we read.
type scannable interface {
	Scan(dst ...any) error
}

// scanUser reads userColumns. The PHP SQLite schema leaves auth_token, the
// feature flags and cooldown_ends_at nullable, so they scan through Null*
// types; a NULL flag falls back to PHP's column default of 1.
func scanUser(r scannable) (*server.User, error) {
	var (
		u                        server.User
		token                    sql.NullString
		canSubs, canDoms, canTCP sql.NullInt64
		maxConns, cooldown       sql.NullInt64
	)
	if err := r.Scan(
		&u.ID, &u.Name, &token,
		&canSubs, &canDoms, &canTCP,
		&maxConns, &cooldown,
	); err != nil {
		return nil, err
	}
	u.Token = token.String
	u.CanSpecifySubdomains = flag(canSubs)
	u.CanSpecifyDomains = flag(canDoms)
	u.CanShareTCPPorts = flag(canTCP)
	u.MaxConnections = int(maxConns.Int64)
	if cooldown.Valid && cooldown.Int64 > 0 {
		u.CooldownEndsAt = time.Unix(cooldown.Int64, 0)
	}
	return &u, nil
}

func flag(v sql.NullInt64) bool { return !v.Valid || v.Int64 != 0 }

func nullableUnix(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.Unix()
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
