package admin_test

import (
	"net/http"
	"net/http/httptest"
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
	buf := make([]byte, 1<<20)
	n, _ := res.Body.Read(buf)
	return string(buf[:n])
}
