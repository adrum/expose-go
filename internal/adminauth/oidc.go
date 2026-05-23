package adminauth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookieName  = "expose_admin_session"
	callbackPath       = "/auth/callback"
	logoutPath         = "/auth/logout"
	defaultSessionTTL  = 12 * time.Hour
	defaultLoginWindow = 10 * time.Minute
)

// OIDCOptions configures an OIDC-protected admin surface.
type OIDCOptions struct {
	// IssuerURL is the provider's issuer (e.g. https://accounts.google.com).
	IssuerURL string

	// ClientID and ClientSecret are the provider-issued credentials.
	ClientID     string
	ClientSecret string

	// RedirectURL is the public URL of /auth/callback as the provider sees
	// it. Must exactly match what's registered with the provider.
	RedirectURL string

	// Scopes requested at authorize time. Defaults to ["openid", "email", "profile"].
	Scopes []string

	// AllowedEmails restricts admin access. nil/empty means "any
	// authenticated user", which is rarely what an operator wants — set this
	// to a small list.
	AllowedEmails []string

	// SessionTTL controls how long a successful login stays valid. Zero
	// uses defaultSessionTTL.
	SessionTTL time.Duration

	// SessionKey signs the session cookie. Must be at least 32 bytes. If
	// unset, NewOIDC generates one at startup (sessions die on restart).
	SessionKey []byte
}

// OIDC is the configured OIDC authenticator. It exposes Middleware for
// wrapping protected handlers and Mount to install /auth/callback and
// /auth/logout on a mux.
type OIDC struct {
	cfg       oauth2.Config
	verifier  *oidc.IDTokenVerifier
	allowed   map[string]struct{}
	sessKey   []byte
	stateKey  []byte
	sessTTL   time.Duration
	loginWin  time.Duration
	cookieKey string
}

// NewOIDC validates options, discovers the provider, and returns a ready
// authenticator. The provider discovery request honors ctx; a 5 second
// context is sufficient under healthy networks.
func NewOIDC(ctx context.Context, opts OIDCOptions) (*OIDC, error) {
	if opts.IssuerURL == "" {
		return nil, errors.New("adminauth: IssuerURL is required")
	}
	if opts.ClientID == "" {
		return nil, errors.New("adminauth: ClientID is required")
	}
	if opts.RedirectURL == "" {
		return nil, errors.New("adminauth: RedirectURL is required")
	}

	provider, err := oidc.NewProvider(ctx, opts.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("adminauth: discover %s: %w", opts.IssuerURL, err)
	}

	scopes := opts.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "email", "profile"}
	}

	sessKey := opts.SessionKey
	if len(sessKey) == 0 {
		sessKey = make([]byte, 32)
		if _, err := rand.Read(sessKey); err != nil {
			return nil, fmt.Errorf("adminauth: generate session key: %w", err)
		}
	}
	if len(sessKey) < 32 {
		return nil, errors.New("adminauth: SessionKey must be at least 32 bytes")
	}

	allowed := make(map[string]struct{}, len(opts.AllowedEmails))
	for _, e := range opts.AllowedEmails {
		allowed[strings.ToLower(strings.TrimSpace(e))] = struct{}{}
	}

	ttl := opts.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}

	return &OIDC{
		cfg: oauth2.Config{
			ClientID:     opts.ClientID,
			ClientSecret: opts.ClientSecret,
			Endpoint:     provider.Endpoint(),
			RedirectURL:  opts.RedirectURL,
			Scopes:       scopes,
		},
		verifier:  provider.Verifier(&oidc.Config{ClientID: opts.ClientID}),
		allowed:   allowed,
		sessKey:   sessKey,
		stateKey:  sessKey, // same key; signed bodies are distinct shapes.
		sessTTL:   ttl,
		loginWin:  defaultLoginWindow,
		cookieKey: sessionCookieName,
	}, nil
}

// Mount installs /auth/callback and /auth/logout on mux. Call after the
// admin routes are mounted so the callback paths win on those exact strings.
func (o *OIDC) Mount(mux *http.ServeMux) {
	mux.HandleFunc(callbackPath, o.handleCallback)
	mux.HandleFunc(logoutPath, o.handleLogout)
}

// Middleware wraps h with an OIDC session check. Requests without a valid
// session cookie are redirected to the provider's authorize endpoint; on
// successful callback, /auth/callback issues the session cookie and
// redirects to the originally requested path.
//
// The callback and logout paths are exempt from the auth check (otherwise
// the redirect loop would never terminate).
func (o *OIDC) Middleware(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == callbackPath || r.URL.Path == logoutPath {
			h.ServeHTTP(w, r)
			return
		}

		if c, err := r.Cookie(o.cookieKey); err == nil {
			if payload, err := verifySession(o.sessKey, c.Value); err == nil {
				if o.emailAllowed(payload.Email) {
					stripIdentityHeaders(r)
					r.Header.Set("X-Admin-User", payload.Email)
					r.Header.Set("X-Admin-Email", payload.Email)
					r.Header.Set("X-Admin-Provider", "oidc")
					h.ServeHTTP(w, r)
					return
				}
			}
		}

		o.startLogin(w, r)
	})
}

func (o *OIDC) emailAllowed(email string) bool {
	if len(o.allowed) == 0 {
		return true
	}
	_, ok := o.allowed[strings.ToLower(email)]
	return ok
}

// startLogin redirects the user to the provider's authorize URL with a
// signed state carrying both a CSRF nonce and the original request path.
func (o *OIDC) startLogin(w http.ResponseWriter, r *http.Request) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		http.Error(w, "adminauth: nonce: "+err.Error(), http.StatusInternalServerError)
		return
	}
	state, err := signState(o.stateKey, stateValue{
		Nonce: hex.EncodeToString(nonce),
		Next:  r.URL.RequestURI(),
	})
	if err != nil {
		http.Error(w, "adminauth: state: "+err.Error(), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, o.cfg.AuthCodeURL(state), http.StatusFound)
}

func (o *OIDC) handleCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if errStr := q.Get("error"); errStr != "" {
		http.Error(w, "auth: "+errStr+" — "+q.Get("error_description"), http.StatusUnauthorized)
		return
	}
	state, err := verifyState(o.stateKey, q.Get("state"))
	if err != nil {
		http.Error(w, "auth: bad state", http.StatusBadRequest)
		return
	}

	code := q.Get("code")
	if code == "" {
		http.Error(w, "auth: missing code", http.StatusBadRequest)
		return
	}

	tok, err := o.cfg.Exchange(r.Context(), code)
	if err != nil {
		http.Error(w, "auth: token exchange: "+err.Error(), http.StatusUnauthorized)
		return
	}
	rawID, ok := tok.Extra("id_token").(string)
	if !ok || rawID == "" {
		http.Error(w, "auth: id_token missing", http.StatusUnauthorized)
		return
	}
	idTok, err := o.verifier.Verify(r.Context(), rawID)
	if err != nil {
		http.Error(w, "auth: verify id_token: "+err.Error(), http.StatusUnauthorized)
		return
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if err := idTok.Claims(&claims); err != nil {
		http.Error(w, "auth: claims: "+err.Error(), http.StatusUnauthorized)
		return
	}
	if claims.Email == "" {
		http.Error(w, "auth: provider did not return an email claim", http.StatusUnauthorized)
		return
	}
	if !o.emailAllowed(claims.Email) {
		http.Error(w, "auth: "+claims.Email+" is not authorized for this dashboard", http.StatusForbidden)
		return
	}

	value, err := signSession(o.sessKey, sessionPayload{
		Email:     strings.ToLower(claims.Email),
		ExpiresAt: time.Now().Add(o.sessTTL).Unix(),
	})
	if err != nil {
		http.Error(w, "auth: sign session: "+err.Error(), http.StatusInternalServerError)
		return
	}
	setSessionCookie(w, r, o.cookieKey, value, o.sessTTL)
	http.Redirect(w, r, safeReturnTo(state.Next), http.StatusFound)
}

func (o *OIDC) handleLogout(w http.ResponseWriter, r *http.Request) {
	clearCookie(w, r, o.cookieKey)
	http.Redirect(w, r, "/", http.StatusFound)
}
