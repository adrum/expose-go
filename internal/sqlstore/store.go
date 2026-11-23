// Package sqlstore is the persistent backing store for expose-server.
//
// At the moment it only stores tunnel users (consulted by the control
// handler at authenticate time), but the package is the intended home for
// any other persisted state that future slices add — domains, reserved
// subdomain reservations, audit logs, etc.
//
// Two backends are supported, selected by the value passed to Open:
//   - SQLite (default): a file path, or ":memory:" for an ephemeral store.
//     The driver is pure-Go (modernc.org/sqlite) so the binary builds
//     without a C toolchain.
//   - MySQL: a DSN prefixed with "mysql://", e.g.
//     "mysql://user:pass@tcp(host:3306)/expose?parseTime=true".
//
// The schema matches the PHP expose-server's (see schema.go), so a database
// can be shared with or moved from it. The row queries in users.go are
// dialect-neutral (they use "?" placeholders, which both drivers accept);
// only the DDL applied by migrate differs between backends.
package sqlstore

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql" // registers the "mysql" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver
)

// mysqlPrefix marks an Open path as a MySQL DSN. It is stripped before the
// remainder is handed to the go-sql-driver/mysql driver, which expects a
// bare DSN with no scheme.
const mysqlPrefix = "mysql://"

// dialect identifies which SQL backend a Store is talking to so migrate can
// emit engine-specific DDL.
type dialect int

const (
	dialectSQLite dialect = iota
	dialectMySQL
)

// Store wraps a *sql.DB with the expose-server's schema applied. Use
// Open to construct one.
type Store struct {
	db      *sql.DB
	dialect dialect
	// legacy is set when the users table predates PHP compatibility (it
	// has expose-go's old token / *_unix columns); writes keep those in
	// sync so older expose-server builds can still read the table.
	legacy bool
}

// Open opens (or creates) the backing database and runs migrations.
//
// path selects the backend: a value prefixed with "mysql://" is treated as
// a MySQL DSN; anything else is a SQLite file path (or ":memory:"). The
// empty string is rejected so callers cannot accidentally end up with a
// process-local in-memory DB when they meant a file.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("sqlstore: empty path; use \":memory:\" for in-memory")
	}

	if dsn, ok := strings.CutPrefix(path, mysqlPrefix); ok {
		return openMySQL(dsn)
	}
	return openSQLite(path)
}

func openSQLite(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: open %q: %w", path, err)
	}
	// SQLite default WAL mode produces fewer surprises under concurrent
	// readers + writers; OK to ignore the error since :memory: does not
	// support it and that's a fine path to leave alone.
	_, _ = db.Exec("PRAGMA journal_mode=WAL")
	_, _ = db.Exec("PRAGMA foreign_keys=ON")
	return finishOpen(db, dialectSQLite)
}

func openMySQL(dsn string) (*Store, error) {
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlstore: open mysql: %w", err)
	}
	// MySQL closes idle server-side connections after wait_timeout; cap the
	// client-side lifetime well under that so the pool never hands out a
	// connection the server has already dropped.
	db.SetConnMaxLifetime(3 * time.Minute)
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	return finishOpen(db, dialectMySQL)
}

func finishOpen(db *sql.DB, d dialect) (*Store, error) {
	legacy, err := migrate(db, d)
	if err != nil {
		_ = db.Close()
		var foreign *foreignTableError
		if errors.As(err, &foreign) {
			return nil, err
		}
		return nil, fmt.Errorf("sqlstore: migrate: %w", err)
	}
	return &Store{db: db, dialect: d, legacy: legacy}, nil
}

// Close releases the underlying DB connection pool.
func (s *Store) Close() error { return s.db.Close() }

// DB returns the underlying *sql.DB for callers that need to run their own
// statements. Tests prefer the higher-level methods on Store.
func (s *Store) DB() *sql.DB { return s.db }

// RedactDSN masks the password in a MySQL DSN so the value is safe to print
// to logs or render on the admin settings page. The go-sql-driver DSN
// format is "user:pass@tcp(host:port)/db?params"; the password sits between
// the first ':' and the '@'. SQLite paths carry no credentials and pass
// through unchanged.
func RedactDSN(db string) string {
	dsn, ok := strings.CutPrefix(db, mysqlPrefix)
	if !ok {
		return db
	}
	at := strings.LastIndexByte(dsn, '@')
	if at < 0 {
		return db
	}
	creds := dsn[:at]
	if colon := strings.IndexByte(creds, ':'); colon >= 0 {
		creds = creds[:colon] + ":****"
	}
	return mysqlPrefix + creds + dsn[at:]
}
