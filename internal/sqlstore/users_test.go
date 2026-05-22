package sqlstore_test

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/adrum/expose-go/internal/server"
	"github.com/adrum/expose-go/internal/sqlstore"
)

func openMem(t *testing.T) *sqlstore.Store {
	t.Helper()
	s, err := sqlstore.Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := sqlstore.Open(""); err == nil {
		t.Fatal("expected error for empty path")
	}
}

func TestUserCRUDRoundTrip(t *testing.T) {
	s := openMem(t)
	cooldown := time.Now().Add(time.Hour).Truncate(time.Second)
	id, err := s.AddUser(&server.User{
		Name:                 "alice",
		Token:                "tok-1",
		CanSpecifySubdomains: true,
		CanShareTCPPorts:     true,
		MaxConnections:       3,
		CooldownEndsAt:       cooldown,
	})
	if err != nil {
		t.Fatalf("AddUser: %v", err)
	}
	if id == 0 {
		t.Fatal("expected non-zero id")
	}

	got, err := s.FindByToken("tok-1")
	if err != nil {
		t.Fatalf("FindByToken: %v", err)
	}
	if got.Name != "alice" || got.Token != "tok-1" {
		t.Errorf("identity fields wrong: %+v", got)
	}
	if !got.CanSpecifySubdomains || got.CanSpecifyDomains || !got.CanShareTCPPorts {
		t.Errorf("flags wrong: %+v", got)
	}
	if got.MaxConnections != 3 {
		t.Errorf("MaxConnections = %d", got.MaxConnections)
	}
	if !got.CooldownEndsAt.Equal(cooldown) {
		t.Errorf("CooldownEndsAt = %v, want %v", got.CooldownEndsAt, cooldown)
	}

	list, err := s.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("ListUsers returned %d, want 1", len(list))
	}

	deleted, err := s.DeleteUser(id)
	if err != nil || !deleted {
		t.Fatalf("DeleteUser: deleted=%v err=%v", deleted, err)
	}
	if _, err := s.FindByToken("tok-1"); !errors.Is(err, server.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound after delete, got %v", err)
	}
}

func TestFindByTokenEmptyTokenReturnsNotFound(t *testing.T) {
	s := openMem(t)
	if _, err := s.FindByToken(""); !errors.Is(err, server.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound for empty token, got %v", err)
	}
}

func TestAddUserRequiresToken(t *testing.T) {
	s := openMem(t)
	if _, err := s.AddUser(&server.User{Name: "x"}); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestAddUserRejectsDuplicateToken(t *testing.T) {
	s := openMem(t)
	if _, err := s.AddUser(&server.User{Token: "dup"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddUser(&server.User{Token: "dup"}); err == nil {
		t.Fatal("expected unique-constraint violation")
	}
}

func TestSatisfiesUserStoreInterface(t *testing.T) {
	// Compile-time check that *Store implements server.UserStore.
	var _ server.UserStore = (*sqlstore.Store)(nil)
}

func TestUpdateUserChangesFieldsButNotToken(t *testing.T) {
	s := openMem(t)
	id, err := s.AddUser(&server.User{Name: "alice", Token: "before", CanSpecifySubdomains: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateUser(id, &server.User{
		Name:                 "alice-renamed",
		CanSpecifySubdomains: false,
		CanShareTCPPorts:     true,
		MaxConnections:       7,
	}); err != nil {
		t.Fatalf("UpdateUser: %v", err)
	}
	got, err := s.FindByID(id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "alice-renamed" || got.CanSpecifySubdomains || !got.CanShareTCPPorts || got.MaxConnections != 7 {
		t.Errorf("fields not updated: %+v", got)
	}
	if got.Token != "before" {
		t.Errorf("UpdateUser must not mutate token, got %q", got.Token)
	}
}

func TestUpdateUserUnknownID(t *testing.T) {
	s := openMem(t)
	if err := s.UpdateUser(999, &server.User{Name: "x"}); !errors.Is(err, server.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestUpdateUserTokenRotates(t *testing.T) {
	s := openMem(t)
	id, _ := s.AddUser(&server.User{Token: "old"})
	if err := s.UpdateUserToken(id, "new"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindByToken("old"); !errors.Is(err, server.ErrUserNotFound) {
		t.Errorf("old token still resolves: %v", err)
	}
	u, err := s.FindByToken("new")
	if err != nil {
		t.Fatalf("new token not found: %v", err)
	}
	if int64(u.ID) != id {
		t.Errorf("FindByToken returned wrong user id %d", u.ID)
	}
}

func TestUpdateUserTokenRequiresNonEmpty(t *testing.T) {
	s := openMem(t)
	id, _ := s.AddUser(&server.User{Token: "tok"})
	if err := s.UpdateUserToken(id, ""); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestFindByIDNotFound(t *testing.T) {
	s := openMem(t)
	if _, err := s.FindByID(404); !errors.Is(err, server.ErrUserNotFound) {
		t.Fatalf("expected ErrUserNotFound, got %v", err)
	}
}

func TestPersistsAcrossReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "expose.db")
	first, err := sqlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.AddUser(&server.User{Token: "persist"}); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, err := sqlstore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := second.FindByToken("persist"); err != nil {
		t.Fatalf("FindByToken across reopen: %v", err)
	}
}
