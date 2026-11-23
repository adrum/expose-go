package admin

import (
	"net/http"
	"net/url"
)

// Flash messages (a newly created token, a form error) travel from a POST
// to the page it redirects to in a short-lived cookie scoped to that page,
// instead of in the redirect's query string. The URL stays clean, so a
// reload doesn't repeat the message, and tokens never land in browser
// history or proxy access logs.

const flashCookie = "expose_flash"

// flash holds the one-shot values shown after a redirect.
type flash struct {
	NewToken string
	Error    string
}

// redirectWithFlash stores f for path and redirects there.
func redirectWithFlash(w http.ResponseWriter, r *http.Request, path string, f flash) {
	v := url.Values{}
	if f.NewToken != "" {
		v.Set("new_token", f.NewToken)
	}
	if f.Error != "" {
		v.Set("error", f.Error)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     flashCookie,
		Value:    v.Encode(),
		Path:     path,
		MaxAge:   60,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, path, http.StatusSeeOther)
}

// takeFlash returns the flash for this page, if any, and clears it so it
// shows once.
func takeFlash(w http.ResponseWriter, r *http.Request) flash {
	c, err := r.Cookie(flashCookie)
	if err != nil {
		return flash{}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     flashCookie,
		Path:     r.URL.Path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
	})
	v, err := url.ParseQuery(c.Value)
	if err != nil {
		return flash{}
	}
	return flash{NewToken: v.Get("new_token"), Error: v.Get("error")}
}

// isHTTPS reports whether the browser reached us over HTTPS, directly or
// through a TLS-terminating proxy.
func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}
