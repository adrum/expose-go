package sqlstore_test

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adrum/expose-go/internal/server"
	"github.com/adrum/expose-go/internal/sqlstore"
	"slices"
	"time"
)

func TestRedactDSN(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"sqlite file path untouched", "/data/expose-server.db", "/data/expose-server.db"},
		{"sqlite memory untouched", ":memory:", ":memory:"},
		{
			"mysql password masked",
			"mysql://expose:s3cr3t@tcp(db:3306)/expose?parseTime=true",
			"mysql://expose:****@tcp(db:3306)/expose?parseTime=true",
		},
		{
			"mysql without password left as-is",
			"mysql://expose@tcp(db:3306)/expose",
			"mysql://expose@tcp(db:3306)/expose",
		},
		{
			"password containing @ still masked",
			"mysql://expose:p@ss:word@tcp(db:3306)/expose",
			"mysql://expose:****@tcp(db:3306)/expose",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := sqlstore.RedactDSN(tc.in); got != tc.want {
				t.Errorf("RedactDSN(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// rawDB opens a SQLite file directly, bypassing sqlstore's migrations.
func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func columnsOf(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func TestFreshDatabaseMatchesPHPSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fresh.db")
	s, err := sqlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	db := rawDB(t, path)
	// Column order is what replaying the PHP SQLite migrations 01-11 produces.
	want := map[string]string{
		"users":      "id,name,auth_token,created_at,updated_at,can_specify_subdomains,can_share_tcp_ports,max_connections,last_shared_at,can_specify_domains,cooldown_ends_at",
		"subdomains": "id,user_id,subdomain,created_at,updated_at,domain",
		"statistics": "id,timestamp,shared_sites,shared_ports,unique_shared_sites,unique_shared_ports,incoming_requests,cooldown_count",
		"domains":    "id,user_id,domain,created_at,updated_at",
		"logs":       "id,user_id,subdomain,created_at",
	}
	for table, cols := range want {
		if got := strings.Join(columnsOf(t, db, table), ","); got != cols {
			t.Errorf("%s columns:\n got %s\nwant %s", table, got, cols)
		}
	}
}

func TestUsesExistingPHPDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "php.db")
	db := rawDB(t, path)
	// A PHP expose-server database: the PHP migrations plus a row the PHP
	// server's storeUser would write (flags left NULL as SQLite allows).
	mustExec(t, db, `CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name STRING NOT NULL,
		auth_token STRING, created_at DATETIME, updated_at DATETIME)`)
	mustExec(t, db, `ALTER TABLE users ADD can_specify_subdomains BOOLEAN DEFAULT 1`)
	mustExec(t, db, `INSERT INTO users (name, auth_token, can_specify_subdomains, created_at)
		VALUES ('php-user', 'php-token', 0, '2026-01-02 03:04:05')`)

	s, err := sqlstore.Open(path)
	if err != nil {
		t.Fatalf("Open on a PHP database: %v", err)
	}
	defer s.Close()
	u, err := s.FindByToken("php-token")
	if err != nil {
		t.Fatalf("FindByToken: %v", err)
	}
	if u.Name != "php-user" || u.CanSpecifySubdomains || !u.CanShareTCPPorts || !u.CooldownEndsAt.IsZero() {
		t.Fatalf("user = %+v (missing flags should default to PHP's 1)", u)
	}
	id, err := s.AddUser(&server.User{Name: "go-user", Token: "go-token"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateLastSharedAt(int(id)); err != nil {
		t.Fatal(err)
	}
	var created, shared string
	if err := db.QueryRow(`SELECT CAST(created_at AS TEXT), CAST(last_shared_at AS TEXT) FROM users WHERE auth_token = 'go-token'`).Scan(&created, &shared); err != nil {
		t.Fatal(err)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", created); err != nil {
		t.Errorf("created_at %q is not PHP's Y-m-d H:i:s", created)
	}
	if _, err := time.Parse("2006-01-02", shared); err != nil {
		t.Errorf("last_shared_at %q is not PHP's Y-m-d", shared)
	}
	if cols := columnsOf(t, db, "users"); slices.Contains(cols, "token") {
		t.Errorf("PHP users table gained a non-PHP column: %v", cols)
	}
}

func TestMigratesLegacyGoDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db := rawDB(t, path)
	// The users table expose-go created up to v3.3.0.
	mustExec(t, db, `CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',
		token TEXT NOT NULL UNIQUE, can_specify_subdomains INTEGER NOT NULL DEFAULT 0,
		can_specify_domains INTEGER NOT NULL DEFAULT 0, can_share_tcp_ports INTEGER NOT NULL DEFAULT 0,
		max_connections INTEGER NOT NULL DEFAULT 0, cooldown_ends_at_unix INTEGER NOT NULL DEFAULT 0,
		created_at_unix INTEGER NOT NULL DEFAULT (strftime('%s','now')))`)
	cooldown := time.Now().Add(time.Hour).Unix()
	mustExec(t, db, `INSERT INTO users (name, token, can_share_tcp_ports, max_connections, cooldown_ends_at_unix, created_at_unix)
		VALUES ('old', 'old-token', 1, 3, ?, 1700000000)`, cooldown)

	s, err := sqlstore.Open(path)
	if err != nil {
		t.Fatalf("Open on a legacy database: %v", err)
	}
	u, err := s.FindByToken("old-token")
	if err != nil {
		t.Fatalf("legacy user not found by token: %v", err)
	}
	if u.Name != "old" || !u.CanShareTCPPorts || u.MaxConnections != 3 || u.CooldownEndsAt.Unix() != cooldown {
		t.Fatalf("legacy user = %+v", u)
	}
	// New writes keep the legacy columns usable by older expose-server builds.
	if _, err := s.AddUser(&server.User{Name: "new", Token: "new-token"}); err != nil {
		t.Fatalf("AddUser on legacy table: %v", err)
	}
	if err := s.UpdateUserToken(int64(u.ID), "rotated"); err != nil {
		t.Fatal(err)
	}
	u.CooldownEndsAt = time.Time{}
	if err := s.UpdateUser(int64(u.ID), u); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	var legacyToken string
	var legacyCooldown int64
	if err := db.QueryRow(`SELECT token, cooldown_ends_at_unix FROM users WHERE id = ?`, u.ID).Scan(&legacyToken, &legacyCooldown); err != nil {
		t.Fatal(err)
	}
	if legacyToken != "rotated" || legacyCooldown != 0 {
		t.Fatalf("legacy columns out of sync: token=%q cooldown=%d", legacyToken, legacyCooldown)
	}
	// Reopening must not resurrect the cleared cooldown from the old column.
	s, err = sqlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if u, err := s.FindByToken("rotated"); err != nil || !u.CooldownEndsAt.IsZero() {
		t.Fatalf("after reopen: %+v, %v", u, err)
	}
}

func TestOpenRejectsForeignUsersTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.db")
	db := rawDB(t, path)
	mustExec(t, db, `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password TEXT)`)

	_, err := sqlstore.Open(path)
	if err == nil {
		t.Fatal("expected Open to reject another app's users table")
	}
	for _, want := range []string{"auth_token", "email", "-db"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %q", err, want)
		}
	}
	if cols := strings.Join(columnsOf(t, db, "users"), ","); cols != "id,email,password" {
		t.Fatalf("foreign table was altered: %s", cols)
	}
	if got := columnsOf(t, db, "subdomains"); len(got) != 0 {
		t.Fatalf("tables were created in a foreign database: subdomains=%v", got)
	}
}

func TestOpenAcceptsOwnSchemaOnReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "own.db")
	s, err := sqlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	s, err = sqlstore.Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	_ = s.Close()
}
