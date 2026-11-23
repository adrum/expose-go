// Package admin renders the expose-server admin dashboard.
//
// It uses html/template with embedded views plus HTMX + Tailwind via CDN
// for client-side interactivity. There is no Node/bundler step; the entire
// frontend is server-rendered HTML with HTMX attributes for partial
// updates. This mirrors the operational footprint of the PHP server's
// existing Blade + Vue-CDN + Tailwind-CDN dashboard while keeping the Go
// binary small.
//
// See docs/dashboard-options.md for the design rationale.
package admin

import (
	"embed"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

//go:embed views/*.tmpl.html
var viewFS embed.FS

// Mount registers the dashboard routes on the given mux.
//
// The dashboard's HTML routes serve the full pages; HTMX-specific endpoints
// (.../rows) serve fragments for partial swaps. The /api/* routes are JSON
// for any external automation that wants to drive the same data.
func Mount(mux *http.ServeMux, ds DataSource) {
	h := &handler{ds: ds, tpl: mustParseTemplates()}

	mux.HandleFunc("GET /{$}", h.redirectHome)
	mux.HandleFunc("GET /sites", h.sitesIndex)
	mux.HandleFunc("GET /sites/rows", h.sitesRows)
	mux.HandleFunc("GET /users", h.usersIndex)
	mux.HandleFunc("GET /users/rows", h.usersRows)
	mux.HandleFunc("POST /users", h.usersCreate)
	mux.HandleFunc("GET /users/{id}/edit", h.usersEdit)
	mux.HandleFunc("POST /users/{id}", h.usersUpdate)
	mux.HandleFunc("POST /users/{id}/regenerate-token", h.usersRegenerateToken)
	mux.HandleFunc("GET /settings", h.settingsIndex)

	mux.HandleFunc("DELETE /api/sites/{id}", h.apiDisconnectSite)
	mux.HandleFunc("DELETE /api/users/{id}", h.apiDeleteUser)
}

type handler struct {
	ds  DataSource
	tpl *template.Template
}

type navItem struct {
	Href, Label string
	Active      bool
}

type viewUser struct {
	Name, Email string
}

type baseData struct {
	Title      string
	Hostname   string
	Nav        []navItem
	User       *viewUser
	ShowLogout bool
}

func (h *handler) base(r *http.Request, title, active string) baseData {
	bd := baseData{
		Title:    title,
		Hostname: h.ds.Hostname(),
		Nav: []navItem{
			{"/sites", "Sites", active == "sites"},
			{"/users", "Users", active == "users"},
			{"/settings", "Settings", active == "settings"},
		},
	}
	// Identity headers are populated by the auth middleware
	// (internal/adminauth). When neither is set the dashboard renders
	// without a sign-in chip — that's the "no auth wrapper" case.
	if name := r.Header.Get("X-Admin-User"); name != "" {
		bd.User = &viewUser{
			Name:  name,
			Email: r.Header.Get("X-Admin-Email"),
		}
		// Only OIDC has a logout endpoint we can link to; Basic auth's
		// "logout" is closing the tab.
		bd.ShowLogout = r.Header.Get("X-Admin-Provider") == "oidc"
	}
	return bd
}

func (h *handler) redirectHome(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/sites", http.StatusFound)
}

type sitesData struct {
	baseData
	// Query is the search box's value (?q=), so a reload keeps the search.
	Query string
	Sites []Site
}

func (h *handler) sitesIndex(w http.ResponseWriter, r *http.Request) {
	data := sitesData{
		baseData: h.base(r, "Sites", "sites"),
		Query:    r.URL.Query().Get("q"),
		Sites:    h.ds.Sites(r.URL.Query().Get("q")),
	}
	h.render(w, "sites", data)
}

func (h *handler) sitesRows(w http.ResponseWriter, r *http.Request) {
	data := sitesData{
		baseData: h.base(r, "Sites", "sites"),
		Sites:    h.ds.Sites(r.URL.Query().Get("q")),
	}
	replaceSearchURL(w, "/sites", r.URL.Query().Get("q"))
	h.renderFragment(w, "sites-rows", data)
}

type usersData struct {
	baseData
	// Query is the search box's value (?q=), so a reload keeps the search.
	Query    string
	Users    []User
	Total    int
	Page     int
	LastPage int

	// NewToken is the freshly created user's token, surfaced via a redirect
	// flash so the operator can copy it once. The token is not echoed back
	// after the next page load.
	NewToken string
	// ErrorMsg surfaces a creation error from the redirect flash.
	ErrorMsg string
}

func (h *handler) usersIndex(w http.ResponseWriter, r *http.Request) {
	page := 1
	if p, _ := strconv.Atoi(r.URL.Query().Get("page")); p > 0 {
		page = p
	}
	const perPage = 20
	users, total := h.ds.Users(r.URL.Query().Get("q"), page, perPage)
	last := (total + perPage - 1) / perPage
	if last < 1 {
		last = 1
	}
	f := takeFlash(w, r)
	h.render(w, "users", usersData{
		baseData: h.base(r, "Users", "users"),
		Query:    r.URL.Query().Get("q"),
		Users:    users,
		Total:    total,
		Page:     page,
		LastPage: last,
		NewToken: f.NewToken,
		ErrorMsg: f.Error,
	})
}

func (h *handler) usersRows(w http.ResponseWriter, r *http.Request) {
	page := 1
	if p, _ := strconv.Atoi(r.URL.Query().Get("page")); p > 0 {
		page = p
	}
	const perPage = 20
	users, total := h.ds.Users(r.URL.Query().Get("q"), page, perPage)
	last := (total + perPage - 1) / perPage
	if last < 1 {
		last = 1
	}
	replaceSearchURL(w, "/users", r.URL.Query().Get("q"))
	h.renderFragment(w, "users-rows", usersData{
		baseData: h.base(r, "Users", "users"),
		Users:    users,
		Total:    total,
		Page:     page,
		LastPage: last,
	})
}

type settingsData struct {
	baseData
	Settings []Setting
}

func (h *handler) settingsIndex(w http.ResponseWriter, r *http.Request) {
	h.render(w, "settings", settingsData{
		baseData: h.base(r, "Settings", "settings"),
		Settings: h.ds.Settings(),
	})
}

func (h *handler) usersCreate(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		redirectWithFlash(w, r, "/users", flash{Error: err.Error()})
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		redirectWithFlash(w, r, "/users", flash{Error: "name is required"})
		return
	}
	maxConns, _ := strconv.Atoi(r.FormValue("max_connections"))
	if maxConns < 0 {
		maxConns = 0
	}
	user, err := h.ds.CreateUser(CreateUserInput{
		Name:                 name,
		CanSpecifySubdomains: r.FormValue("can_specify_subdomains") != "",
		CanSpecifyDomains:    r.FormValue("can_specify_domains") != "",
		CanShareTcpPorts:     r.FormValue("can_share_tcp_ports") != "",
		MaxConnections:       maxConns,
	})
	if err != nil {
		redirectWithFlash(w, r, "/users", flash{Error: err.Error()})
		return
	}
	redirectWithFlash(w, r, "/users", flash{NewToken: user.AuthToken})
}

type userEditData struct {
	baseData
	// Edit is the user being edited. The field is named Edit (not User) so
	// it does not shadow baseData.User, which the layout reads to render
	// the navbar's "signed in as" badge.
	Edit     User
	NewToken string
	ErrorMsg string
}

func (h *handler) usersEdit(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	user, err := h.ds.GetUser(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	f := takeFlash(w, r)
	h.render(w, "user_edit", userEditData{
		baseData: h.base(r, "Edit user · "+user.Name, "users"),
		Edit:     user,
		NewToken: f.NewToken,
		ErrorMsg: f.Error,
	})
}

func (h *handler) usersUpdate(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		redirectWithFlash(w, r, fmt.Sprintf("/users/%d/edit", id), flash{Error: err.Error()})
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		redirectWithFlash(w, r, fmt.Sprintf("/users/%d/edit", id), flash{Error: "name is required"})
		return
	}
	maxConns, _ := strconv.Atoi(r.FormValue("max_connections"))
	if maxConns < 0 {
		maxConns = 0
	}
	_, err = h.ds.UpdateUser(id, UpdateUserInput{
		Name:                 name,
		CanSpecifySubdomains: r.FormValue("can_specify_subdomains") != "",
		CanSpecifyDomains:    r.FormValue("can_specify_domains") != "",
		CanShareTcpPorts:     r.FormValue("can_share_tcp_ports") != "",
		MaxConnections:       maxConns,
	})
	if err != nil {
		redirectWithFlash(w, r, fmt.Sprintf("/users/%d/edit", id), flash{Error: err.Error()})
		return
	}
	http.Redirect(w, r, "/users", http.StatusSeeOther)
}

func (h *handler) usersRegenerateToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	token, err := h.ds.RegenerateUserToken(id)
	if err != nil {
		redirectWithFlash(w, r, fmt.Sprintf("/users/%d/edit", id), flash{Error: err.Error()})
		return
	}
	redirectWithFlash(w, r, fmt.Sprintf("/users/%d/edit", id), flash{NewToken: token})
}

func (h *handler) apiDisconnectSite(w http.ResponseWriter, r *http.Request) {
	if !h.ds.DisconnectSite(r.PathValue("id")) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// HTMX requested outerHTML swap on the row → return empty to delete it.
	w.WriteHeader(http.StatusOK)
}

func (h *handler) apiDeleteUser(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	if !h.ds.DeleteUser(id) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// render writes a full page by combining layout.tmpl.html with the named
// page template.
func (h *handler) render(w http.ResponseWriter, page string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tpl, err := h.tpl.Clone()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if _, err := tpl.ParseFS(viewFS, "views/"+page+".tmpl.html"); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := tpl.ExecuteTemplate(w, "layout.tmpl.html", data); err != nil {
		// Already wrote partial output; best we can do is log. Real impl will
		// use a structured logger.
		_, _ = io.WriteString(w, "<!-- render error: "+err.Error()+" -->")
	}
}

// renderFragment writes a single named template without the layout.
// Used for HTMX swap targets.
func (h *handler) renderFragment(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tpl, err := h.tpl.Clone()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// Parse every page-level template so any fragment is reachable.
	if _, err := tpl.ParseFS(viewFS, "views/sites.tmpl.html", "views/users.tmpl.html", "views/settings.tmpl.html"); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if err := tpl.ExecuteTemplate(w, name, data); err != nil {
		_, _ = io.WriteString(w, "<!-- render error: "+err.Error()+" -->")
	}
}

func mustParseTemplates() *template.Template {
	// Parse the layout once. Page templates are layered in per-request via
	// Clone+ParseFS so {{ template "content" }} resolves to the right page.
	tpl, err := template.ParseFS(viewFS, "views/layout.tmpl.html")
	if err != nil {
		panic(err)
	}
	return tpl
}

// replaceSearchURL tells htmx to rewrite the address bar to the page's
// search URL after a live-search request, so a reload or a copied link keeps
// the search (the box itself is filled from ?q= on page load).
func replaceSearchURL(w http.ResponseWriter, page, q string) {
	if q == "" {
		w.Header().Set("HX-Replace-Url", page)
		return
	}
	w.Header().Set("HX-Replace-Url", page+"?"+url.Values{"q": {q}}.Encode())
}
