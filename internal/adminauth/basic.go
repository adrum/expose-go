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
		h.ServeHTTP(w, r)
	})
}
