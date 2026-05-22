// Package sqlstore is the persistent backing store for expose-server.
//
// At the moment it only stores tunnel users (consulted by the control
// handler at authenticate time), but the package is the intended home for
// any other persisted state that future slices add — domains, reserved
// subdomain reservations, audit logs, etc.
//
// The driver is pure-Go (modernc.org/sqlite) so the binary builds without
// a C toolchain. SQL is plain database/sql so swapping in Postgres or MySQL
// later is mechanical.
package sqlstore

import (
	"database/sql"
	"errors"
	"fmt"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// Store wraps a *sql.DB with the expose-server's schema applied. Use
// Open to construct one.
type Store struct {
	db *sql.DB
}

// Open opens (or creates) a SQLite database at path and runs migrations.
// Use ":memory:" for an ephemeral store (handy for tests). The empty
// string is rejected so callers cannot accidentally end up with a
// process-local in-memory DB when they meant a file.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("sqlstore: empty path; use \":memory:\" for in-memory")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: open %q: %w", path, err)
	}
	// SQLite default WAL mode produces fewer surprises under concurrent
	// readers + writers; OK to ignore the error since :memory: does not
	// support it and that's a fine path to leave alone.
	_, _ = db.Exec("PRAGMA journal_mode=WAL")
	_, _ = db.Exec("PRAGMA foreign_keys=ON")
	if err := migrate(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlstore: migrate: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the underlying DB connection pool.
func (s *Store) Close() error { return s.db.Close() }

// DB returns the underlying *sql.DB for callers that need to run their own
// statements. Tests prefer the higher-level methods on Store.
func (s *Store) DB() *sql.DB { return s.db }

// migrate applies the schema. Idempotent so callers can run it on every
// startup. New migrations append CREATE/ALTER statements at the end.
func migrate(db *sql.DB) error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id                     INTEGER PRIMARY KEY AUTOINCREMENT,
			name                   TEXT    NOT NULL DEFAULT '',
			token                  TEXT    NOT NULL UNIQUE,
			can_specify_subdomains INTEGER NOT NULL DEFAULT 0,
			can_specify_domains    INTEGER NOT NULL DEFAULT 0,
			can_share_tcp_ports    INTEGER NOT NULL DEFAULT 0,
			max_connections        INTEGER NOT NULL DEFAULT 0,
			cooldown_ends_at_unix  INTEGER NOT NULL DEFAULT 0,
			created_at_unix        INTEGER NOT NULL DEFAULT (strftime('%s','now'))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_users_token ON users(token)`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("exec %q: %w", firstLine(s), err)
		}
	}
	return nil
}

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			return s[:i]
		}
	}
	return s
}
