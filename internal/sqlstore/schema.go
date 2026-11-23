package sqlstore

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// The schema mirrors the PHP expose-server's migrations
// (database/migrations/{sqlite,mysql}/01-11 in exposedev/expose-server), so
// one database can be served by either implementation: the same tables,
// columns, types and defaults. PHP replays its .sql files on every boot and
// ignores "duplicate column" errors; migrate gets the same end state by
// creating missing tables and adding missing columns, without relying on
// error-message matching.
//
// Two pre-existing users tables are recognized:
//   - PHP-shaped (has auth_token): used as-is; missing columns are added,
//     exactly as the PHP server would on boot.
//   - Legacy expose-go (has token, from releases up to v3.3.0): the PHP
//     columns are added and backfilled from the old ones. The old columns
//     are kept and still written, so downgrading keeps working.
//
// Any other users table belongs to something else and is never altered.

// phpTable is a CREATE TABLE IF NOT EXISTS from the PHP migrations.
type phpTable struct {
	name          string
	sqlite, mysql string
}

var phpTables = []phpTable{
	{"users", // 01
		`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name STRING NOT NULL,
    auth_token STRING,
    created_at DATETIME,
    updated_at DATETIME
)`,
		`CREATE TABLE IF NOT EXISTS users (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    auth_token VARCHAR(255) NULL,
    created_at DATETIME NULL,
    updated_at DATETIME NULL
)`},
	{"subdomains", // 04
		`CREATE TABLE IF NOT EXISTS subdomains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    subdomain STRING NOT NULL,
    created_at DATETIME,
    updated_at DATETIME
)`,
		`CREATE TABLE IF NOT EXISTS subdomains (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    subdomain VARCHAR(255) NOT NULL,
    created_at DATETIME NULL,
    updated_at DATETIME NULL
)`},
	{"statistics", // 07
		`CREATE TABLE IF NOT EXISTS statistics (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     timestamp DATE,
     shared_sites INTEGER,
     shared_ports INTEGER,
     unique_shared_sites INTEGER,
     unique_shared_ports INTEGER,
     incoming_requests INTEGER
)`,
		"CREATE TABLE IF NOT EXISTS statistics (\n" +
			"    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,\n" +
			"    `timestamp` DATE NULL,\n" +
			"    shared_sites INT NULL,\n" +
			"    shared_ports INT NULL,\n" +
			"    unique_shared_sites INT NULL,\n" +
			"    unique_shared_ports INT NULL,\n" +
			"    incoming_requests INT NULL\n" +
			")"},
	{"domains", // 08
		`CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  domain STRING NOT NULL,
  created_at DATETIME,
  updated_at DATETIME
)`,
		`CREATE TABLE IF NOT EXISTS domains (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    domain VARCHAR(255) NOT NULL,
    created_at DATETIME NULL,
    updated_at DATETIME NULL
)`},
	{"logs", // 09
		`CREATE TABLE IF NOT EXISTS logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    subdomain STRING NOT NULL,
    created_at DATETIME
)`,
		`CREATE TABLE IF NOT EXISTS logs (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    subdomain VARCHAR(255) NOT NULL,
    created_at DATETIME NULL
)`},
}

// phpColumn is an ALTER TABLE ... ADD COLUMN from the PHP migrations; the
// definitions are the text after the column name.
type phpColumn struct {
	table, name   string
	sqlite, mysql string
}

var phpColumns = []phpColumn{
	{"users", "can_specify_subdomains", "BOOLEAN DEFAULT 1", "TINYINT(1) NOT NULL DEFAULT 1"}, // 02
	{"users", "can_share_tcp_ports", "BOOLEAN DEFAULT 1", "TINYINT(1) NOT NULL DEFAULT 1"},    // 03
	{"users", "max_connections", "INTEGER NOT NULL DEFAULT 0", "INT NOT NULL DEFAULT 0"},      // 05
	{"users", "last_shared_at", "DATETIME", "DATETIME NULL"},                                  // 06
	{"users", "can_specify_domains", "BOOLEAN DEFAULT 1", "TINYINT(1) NOT NULL DEFAULT 1"},    // 08
	{"subdomains", "domain", "STRING", "VARCHAR(255) NULL"},                                   // 08
	{"users", "cooldown_ends_at", "INTEGER DEFAULT NULL", "INT NULL DEFAULT NULL"},            // 10
	{"statistics", "cooldown_count", "INTEGER DEFAULT 0", "INT NULL DEFAULT 0"},               // 11
}

// legacyUserColumns are PHP's CREATE-time users columns that a legacy
// expose-go users table lacks.
var legacyUserColumns = []phpColumn{
	{"users", "auth_token", "STRING", "VARCHAR(255) NULL"},
	{"users", "created_at", "DATETIME", "DATETIME NULL"},
	{"users", "updated_at", "DATETIME", "DATETIME NULL"},
}

// foreignTableError reports a users table expose-server didn't create.
type foreignTableError struct{ msg string }

func (e *foreignTableError) Error() string { return e.msg }

// migrate brings the database to the PHP-compatible schema. It reports
// whether the users table is a legacy expose-go one, whose token and
// *_unix columns must keep being written alongside the PHP columns.
func migrate(db *sql.DB, d dialect) (legacy bool, err error) {
	userCols, err := tableColumns(db, d, "users")
	if err != nil {
		return false, err
	}
	switch {
	case len(userCols) == 0, userCols["auth_token"]:
	case userCols["token"]:
		legacy = true
	default:
		return false, &foreignTableError{fmt.Sprintf(
			"sqlstore: the database already has a users table that expose-server didn't create "+
				"(no auth_token column; found: %s). It was probably made by another app. "+
				"Point -db at a database used only by expose-server, or one shared with the PHP expose-server",
			strings.Join(sortedKeys(userCols), ", "))}
	}

	for _, t := range phpTables {
		stmt := t.sqlite
		if d == dialectMySQL {
			stmt = t.mysql
		}
		if _, err := db.Exec(stmt); err != nil {
			return false, fmt.Errorf("create table %s: %w", t.name, err)
		}
	}

	cols := phpColumns
	if legacy {
		cols = append(append([]phpColumn{}, legacyUserColumns...), phpColumns...)
	}
	existing := map[string]map[string]bool{}
	for _, c := range cols {
		if existing[c.table] == nil {
			if existing[c.table], err = tableColumns(db, d, c.table); err != nil {
				return false, err
			}
		}
		if existing[c.table][c.name] {
			continue
		}
		def := c.sqlite
		if d == dialectMySQL {
			def = c.mysql
		}
		if _, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", c.table, c.name, def)); err != nil {
			return false, fmt.Errorf("add column %s.%s: %w", c.table, c.name, err)
		}
		existing[c.table][c.name] = true
	}

	if legacy {
		if err := backfillLegacyUsers(db, d); err != nil {
			return false, err
		}
	}
	return legacy, nil
}

// backfillLegacyUsers copies legacy expose-go values into the PHP columns
// where those are still empty. Idempotent; the legacy columns are kept in
// sync on every write, so re-running never resurrects stale values.
func backfillLegacyUsers(db *sql.DB, d dialect) error {
	fromUnix := "datetime(created_at_unix, 'unixepoch', 'localtime')"
	if d == dialectMySQL {
		fromUnix = "FROM_UNIXTIME(created_at_unix)"
	}
	stmts := []string{
		`UPDATE users SET auth_token = token WHERE auth_token IS NULL`,
		`UPDATE users SET created_at = ` + fromUnix + ` WHERE created_at IS NULL AND created_at_unix > 0`,
		`UPDATE users SET cooldown_ends_at = cooldown_ends_at_unix WHERE cooldown_ends_at IS NULL AND cooldown_ends_at_unix > 0`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			return fmt.Errorf("backfill legacy users: %w", err)
		}
	}
	return nil
}

// tableColumns returns the lowercased column names of table, or an empty
// set when the table doesn't exist.
func tableColumns(db *sql.DB, d dialect, table string) (map[string]bool, error) {
	q, args := `SELECT name FROM pragma_table_info(?)`, []any{table}
	if d == dialectMySQL {
		q = `SELECT COLUMN_NAME FROM information_schema.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`
	}
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("inspect table %s: %w", table, err)
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("inspect table %s: %w", table, err)
		}
		cols[strings.ToLower(n)] = true
	}
	return cols, rows.Err()
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
