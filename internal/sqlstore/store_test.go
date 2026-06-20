package sqlstore_test

import (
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
