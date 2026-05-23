// Package adminauth provides authentication middlewares for the admin
// dashboard. Two are supported today: HTTP Basic for single-operator
// installations, and OIDC for SSO. Wrapping the admin mux in either is the
// composition root's responsibility (see cmd/expose-server/main.go).
package adminauth

import (
	"crypto/subtle"
	"net/http"
)

// BasicAuth wraps h with HTTP Basic authentication. Compares are
// constant-time so the wrapper does not leak credential length via timing.
// realm is sent in the WWW-Authenticate header; the browser groups prompts
// by realm so a static value keeps re-auth from popping up between pages.
//
// On success, the wrapper rewrites the inbound request so the handler
// sees an authoritative session identity: X-Admin-User is set to the
// HTTP Basic username; X-Admin-Provider is set to "basic". Pre-existing
// X-Admin-* headers from clients are stripped — defense in depth.
func BasicAuth(h http.Handler, wantUser, wantPass, realm string) http.Handler {
	if realm == "" {
		realm = "expose-server"
	}
	wuser := []byte(wantUser)
	wpass := []byte(wantPass)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(u), wuser) == 1
		passOK := subtle.ConstantTimeCompare([]byte(p), wpass) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+realm+`"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		stripIdentityHeaders(r)
		r.Header.Set("X-Admin-User", u)
		r.Header.Set("X-Admin-Provider", "basic")
		h.ServeHTTP(w, r)
	})
}

// stripIdentityHeaders removes any client-supplied X-Admin-* headers so a
// downstream handler can trust whatever the middleware sets.
func stripIdentityHeaders(r *http.Request) {
	r.Header.Del("X-Admin-User")
	r.Header.Del("X-Admin-Email")
	r.Header.Del("X-Admin-Provider")
}
