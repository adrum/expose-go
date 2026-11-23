package sqlstore_test

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adrum/expose-go/internal/sqlstore"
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

func TestOpenRejectsForeignUsersTable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	// Shape of the PHP expose-server's users table.
	if _, err := db.Exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, auth_token TEXT,
		can_specify_subdomains INTEGER, created_at TEXT, updated_at TEXT)`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	_, err = sqlstore.Open(path)
	if err == nil {
		t.Fatal("expected Open to reject a users table without the expected columns")
	}
	for _, want := range []string{"token", "auth_token", "-db"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %q", err, want)
		}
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
