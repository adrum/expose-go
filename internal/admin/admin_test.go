package admin_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/adrum/expose-go/internal/admin"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	admin.Mount(mux, admin.NewFakeDataSource("test.local"))
	return httptest.NewServer(mux)
}

func TestRootRedirectsToSites(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/sites" {
		t.Fatalf("Location = %q, want /sites", loc)
	}
}

func TestSitesIndexRenders(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	body := getBody(t, srv.URL+"/sites", http.StatusOK)
	for _, want := range []string{"<title>Sites · expose</title>", "midscale", "demo", "Disconnect", "hx-get="} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in /sites response", want)
		}
	}
}

func TestSitesRowsFragmentFiltersByQuery(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	body := getBody(t, srv.URL+"/sites/rows?q=midscale", http.StatusOK)
	if !strings.Contains(body, "midscale") {
		t.Errorf("expected midscale in filtered response, got: %s", body)
	}
	if strings.Contains(body, "demo") {
		t.Errorf("did not expect demo in filtered response, got: %s", body)
	}
	// Fragment must not include the layout chrome.
	if strings.Contains(body, "<title>") {
		t.Errorf("fragment should not include layout, got <title> tag")
	}
}

func TestUsersIndexRendersAndPaginates(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	body := getBody(t, srv.URL+"/users", http.StatusOK)
	for _, want := range []string{"<title>Users · expose</title>", "Marcel", "Diana", "page 1 of 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in /users response", want)
		}
	}
}

func TestSettingsIndexRenders(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	body := getBody(t, srv.URL+"/settings", http.StatusOK)
	for _, want := range []string{"<title>Settings · expose</title>", "test.local", "Hostname"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in /settings response", want)
		}
	}
}

func TestDisconnectSiteRemovesIt(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/sites/midscale", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d, want 200", res.StatusCode)
	}

	body := getBody(t, srv.URL+"/sites/rows", http.StatusOK)
	if strings.Contains(body, "midscale") {
		t.Errorf("midscale should be gone after delete, body=%s", body)
	}
	if !strings.Contains(body, "demo") {
		t.Errorf("demo should still be present after deleting midscale")
	}
}

func TestDisconnectSiteUnknownIs404(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/sites/does-not-exist", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.StatusCode)
	}
}

func TestDeleteUserRemovesIt(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/users/2", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("delete status = %d, want 200", res.StatusCode)
	}

	body := getBody(t, srv.URL+"/users/rows", http.StatusOK)
	if strings.Contains(body, "Marcel") {
		t.Errorf("Marcel should be gone after delete")
	}
	if !strings.Contains(body, "Diana") {
		t.Errorf("Diana should still be present after deleting Marcel")
	}
}

func TestUsersSearchFiltersAcrossNameAndToken(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	body := getBody(t, srv.URL+"/users/rows?q=marcel", http.StatusOK)
	if !strings.Contains(body, "Marcel") {
		t.Errorf("expected Marcel in name-filtered response")
	}
	if strings.Contains(body, "Diana") {
		t.Errorf("Diana should be filtered out")
	}

	body = getBody(t, srv.URL+"/users/rows?q=1111", http.StatusOK)
	if !strings.Contains(body, "Marcel") {
		t.Errorf("expected Marcel when searching by token prefix")
	}
}

func TestCreateUserPostRedirectsWithNewToken(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{
		"name":                   {"alice"},
		"max_connections":        {"3"},
		"can_specify_subdomains": {"on"},
		"can_share_tcp_ports":    {"on"},
	}
	res, err := c.PostForm(srv.URL+"/users", form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if !strings.HasPrefix(loc, "/users?new_token=") {
		t.Fatalf("Location = %q, want /users?new_token=…", loc)
	}

	// Follow the redirect; the new token flash should be present and the
	// user should appear in the users list.
	body := getBody(t, srv.URL+loc, http.StatusOK)
	if !strings.Contains(body, "User created. Auth token") {
		t.Errorf("flash banner missing in response")
	}
	if !strings.Contains(body, "alice") {
		t.Errorf("new user not in /users list")
	}
}

func TestCreateUserMissingNameRedirectsWithError(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.PostForm(srv.URL+"/users", url.Values{"name": {""}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	loc := res.Header.Get("Location")
	if !strings.Contains(loc, "error=") {
		t.Fatalf("expected error= in redirect, got %q", loc)
	}
	body := getBody(t, srv.URL+loc, http.StatusOK)
	if !strings.Contains(body, "name is required") {
		t.Errorf("error banner missing")
	}
}

func TestEditUserPageRendersForm(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	body := getBody(t, srv.URL+"/users/1/edit", http.StatusOK)
	for _, want := range []string{"Edit user", "name=\"name\"", "Default", "Regenerate token"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in edit page", want)
		}
	}
}

func TestEditUserUnknownIs404(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/users/9999/edit")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", res.StatusCode)
	}
}

func TestUpdateUserAppliesFlags(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	form := url.Values{
		"name":                {"Diana Renamed"},
		"max_connections":     {"9"},
		"can_share_tcp_ports": {"on"},
		// can_specify_subdomains omitted ⇒ false
	}
	res, err := c.PostForm(srv.URL+"/users/3", form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", res.StatusCode)
	}
	if loc := res.Header.Get("Location"); loc != "/users" {
		t.Fatalf("Location = %q, want /users", loc)
	}

	// Edit page should reflect the change.
	body := getBody(t, srv.URL+"/users/3/edit", http.StatusOK)
	if !strings.Contains(body, "Diana Renamed") {
		t.Errorf("name not updated in render")
	}
	if !strings.Contains(body, `value="9"`) {
		t.Errorf("max_connections not updated")
	}
	if !strings.Contains(body, `name="can_share_tcp_ports" checked`) {
		t.Errorf("can_share_tcp_ports flag not set")
	}
}

func TestUpdateUserMissingNameRedirectsWithError(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.PostForm(srv.URL+"/users/1", url.Values{"name": {""}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if !strings.Contains(res.Header.Get("Location"), "error=") {
		t.Fatalf("expected error redirect, got %q", res.Header.Get("Location"))
	}
}

func TestRegenerateUserTokenIssuesNewToken(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.PostForm(srv.URL+"/users/1/regenerate-token", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d", res.StatusCode)
	}
	loc := res.Header.Get("Location")
	if !strings.HasPrefix(loc, "/users/1/edit?new_token=") {
		t.Fatalf("Location = %q", loc)
	}
	body := getBody(t, srv.URL+loc, http.StatusOK)
	if !strings.Contains(body, "New auth token") {
		t.Errorf("flash banner missing")
	}
}

func TestSignedInUserAndLogoutRenderInNavbar(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/sites", nil)
	req.Header.Set("X-Admin-User", "alice@example.com")
	req.Header.Set("X-Admin-Email", "alice@example.com")
	req.Header.Set("X-Admin-Provider", "oidc")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "alice@example.com") {
		t.Error("user chip missing from navbar")
	}
	if !strings.Contains(string(body), `href="/auth/logout"`) {
		t.Error("logout link missing for OIDC session")
	}
}

func TestBasicAuthSignedInDoesNotShowLogoutLink(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	req, _ := http.NewRequest("GET", srv.URL+"/sites", nil)
	req.Header.Set("X-Admin-User", "operator")
	req.Header.Set("X-Admin-Provider", "basic")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), "operator") {
		t.Error("user chip missing")
	}
	if strings.Contains(string(body), `href="/auth/logout"`) {
		t.Error("logout link should not appear for basic-auth sessions")
	}
}

func TestShortToken(t *testing.T) {
	// Authoritative for the format the UI displays.
	u := admin.User{AuthToken: "a8f4b3c2e1d09876fedcba0987654321"}
	if got, want := u.AuthTokenShort(), "a8f4b3c2…4321"; got != want {
		t.Errorf("AuthTokenShort = %q, want %q", got, want)
	}

	u = admin.User{AuthToken: "short"}
	if got, want := u.AuthTokenShort(), "short"; got != want {
		t.Errorf("AuthTokenShort short = %q, want %q", got, want)
	}
}

func getBody(t *testing.T, url string, wantStatus int) string {
	t.Helper()
	res, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != wantStatus {
		t.Fatalf("GET %s status = %d, want %d", url, res.StatusCode, wantStatus)
	}
	buf, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(buf)
}
