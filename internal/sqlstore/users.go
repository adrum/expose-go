package sqlstore

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/adrum/expose-go/internal/server"
)

// FindByToken implements server.UserStore.
func (s *Store) FindByToken(token string) (*server.User, error) {
	if token == "" {
		return nil, server.ErrUserNotFound
	}
	const q = `SELECT id, name, token,
		can_specify_subdomains, can_specify_domains, can_share_tcp_ports,
		max_connections, cooldown_ends_at_unix
		FROM users WHERE token = ?`
	row := s.db.QueryRow(q, token)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, server.ErrUserNotFound
	}
	return u, err
}

// AddUser inserts a new user. Token must be non-empty and unique.
func (s *Store) AddUser(u *server.User) (int64, error) {
	if u == nil || u.Token == "" {
		return 0, errors.New("sqlstore: AddUser requires a non-empty token")
	}
	cooldown := int64(0)
	if !u.CooldownEndsAt.IsZero() {
		cooldown = u.CooldownEndsAt.Unix()
	}
	res, err := s.db.Exec(
		`INSERT INTO users (name, token,
			can_specify_subdomains, can_specify_domains, can_share_tcp_ports,
			max_connections, cooldown_ends_at_unix)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.Name, u.Token,
		boolToInt(u.CanSpecifySubdomains), boolToInt(u.CanSpecifyDomains), boolToInt(u.CanShareTCPPorts),
		u.MaxConnections, cooldown,
	)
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

// ListUsers returns all users ordered by id.
func (s *Store) ListUsers() ([]*server.User, error) {
	const q = `SELECT id, name, token,
		can_specify_subdomains, can_specify_domains, can_share_tcp_ports,
		max_connections, cooldown_ends_at_unix
		FROM users ORDER BY id`
	rows, err := s.db.Query(q)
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

func scanUser(r scannable) (*server.User, error) {
	var (
		u          server.User
		canSubs    int
		canDoms    int
		canTCP     int
		cooldownTs int64
	)
	if err := r.Scan(
		&u.ID, &u.Name, &u.Token,
		&canSubs, &canDoms, &canTCP,
		&u.MaxConnections, &cooldownTs,
	); err != nil {
		return nil, err
	}
	u.CanSpecifySubdomains = canSubs != 0
	u.CanSpecifyDomains = canDoms != 0
	u.CanShareTCPPorts = canTCP != 0
	if cooldownTs > 0 {
		u.CooldownEndsAt = time.Unix(cooldownTs, 0)
	}
	return &u, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
