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
// The row queries in users.go are dialect-neutral (they use "?"
// placeholders, which both drivers accept); only the schema DDL applied by
// migrate differs between backends.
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
	if err := migrate(db, d); err != nil {
		_ = db.Close()
		var foreign *foreignTableError
		if errors.As(err, &foreign) {
			return nil, err
		}
		return nil, fmt.Errorf("sqlstore: migrate: %w", err)
	}
	return &Store{db: db, dialect: d}, nil
}

// usersColumns are the columns users.go reads and writes.
var usersColumns = []string{
	"id", "name", "token", "can_specify_subdomains", "can_specify_domains",
	"can_share_tcp_ports", "max_connections", "cooldown_ends_at_unix", "created_at_unix",
}

// checkUsersColumns verifies the users table has the columns this package
// needs. migrate uses CREATE TABLE IF NOT EXISTS, so a users table created
// by something else (another app sharing the database, or the PHP
// expose-server, whose table has auth_token instead of token) is silently
// kept and every query against it fails later. Fail at startup instead,
// naming what is missing.
func checkUsersColumns(db *sql.DB, d dialect) error {
	q := `SELECT name FROM pragma_table_info('users')`
	if d == dialectMySQL {
		q = `SELECT COLUMN_NAME FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users'`
	}
	rows, err := db.Query(q)
	if err != nil {
		return fmt.Errorf("sqlstore: inspect users table: %w", err)
	}
	defer rows.Close()
	have := map[string]bool{}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return fmt.Errorf("sqlstore: inspect users table: %w", err)
		}
		have[strings.ToLower(n)] = true
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("sqlstore: inspect users table: %w", err)
	}
	var missing []string
	for _, c := range usersColumns {
		if !have[c] {
			missing = append(missing, c)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return &foreignTableError{fmt.Sprintf("sqlstore: the database already has a users table that expose-server didn't create "+
		"(missing columns: %s; found: %s). It was probably made by another app or the PHP expose-server. "+
		"Point -db at a database used only by expose-server",
		strings.Join(missing, ", "), strings.Join(names, ", "))}
}

// foreignTableError reports a users table expose-server didn't create.
type foreignTableError struct{ msg string }

func (e *foreignTableError) Error() string { return e.msg }

// Close releases the underlying DB connection pool.
func (s *Store) Close() error { return s.db.Close() }

// DB returns the underlying *sql.DB for callers that need to run their own
// statements. Tests prefer the higher-level methods on Store.
func (s *Store) DB() *sql.DB { return s.db }

// migrate applies the schema for the given dialect. Idempotent so callers
// can run it on every startup. New migrations append CREATE/ALTER
// statements at the end.
func migrate(db *sql.DB, d dialect) error {
	for i, stmt := range schemaStmts(d) {
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("exec %q: %w", firstLine(stmt), err)
		}
		// The first statement creates users if missing; verify the table
		// before anything (indexes, queries) relies on its columns.
		if i == 0 {
			if err := checkUsersColumns(db, d); err != nil {
				return err
			}
		}
	}
	return nil
}

// schemaStmts returns the dialect-specific DDL. The two schemas are kept
// column-for-column equivalent so users.go can stay dialect-neutral; only
// the type spellings and the auto-increment / functional-default syntax
// differ between SQLite and MySQL.
func schemaStmts(d dialect) []string {
	if d == dialectMySQL {
		// token is VARCHAR(191) so the UNIQUE index fits within MySQL's
		// utf8mb4 index-prefix limit. The UNIQUE constraint already
		// creates an index on token, so no separate idx_users_token is
		// needed (and MySQL has no CREATE INDEX IF NOT EXISTS).
		return []string{
			`CREATE TABLE IF NOT EXISTS users (
				id                     BIGINT       NOT NULL AUTO_INCREMENT PRIMARY KEY,
				name                   VARCHAR(255) NOT NULL DEFAULT '',
				token                  VARCHAR(191) NOT NULL UNIQUE,
				can_specify_subdomains TINYINT      NOT NULL DEFAULT 0,
				can_specify_domains    TINYINT      NOT NULL DEFAULT 0,
				can_share_tcp_ports    TINYINT      NOT NULL DEFAULT 0,
				max_connections        BIGINT       NOT NULL DEFAULT 0,
				cooldown_ends_at_unix  BIGINT       NOT NULL DEFAULT 0,
				created_at_unix        BIGINT       NOT NULL DEFAULT (UNIX_TIMESTAMP())
			)`,
		}
	}
	return []string{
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
}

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

func firstLine(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			return s[:i]
		}
	}
	return s
}
