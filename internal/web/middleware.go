package web

import (
	"crypto/subtle"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/r-smith/deceptifeed/internal/config"
)

// enforcePrivateIP restricts access to private, loopback, and link-local IP
// addresses. Note: This restriction can be bypassed if the threatfeed is
// behind a proxy.
func enforcePrivateIP(next http.HandlerFunc) http.HandlerFunc {
	return enforceAccess(func() config.Access { return config.Access{} }, next)
}

// enforceWebAccess restricts access to the web UI. Only private IP addresses can
// open it, even if others are in the list of allowed IPs.
func (s *webServer) enforceWebAccess(next http.HandlerFunc) http.HandlerFunc {
	access := func() config.Access { return config.Access{AllowedIPs: s.cfg.Load().ThreatFeed.WebAllowedIPs} }
	return enforcePrivateIP(enforceAccess(access, next))
}

// enforceFeedAccess restricts access to the threatfeed, and logs each request.
func (s *webServer) enforceFeedAccess(next http.HandlerFunc) http.HandlerFunc {
	access := func() config.Access { return s.cfg.Load().ThreatFeed.Access }
	return s.logRequest(enforceAccess(access, s.requireToken(access, next)))
}

// enforceAtomAccess restricts access to the Atom reports, and logs each request.
func (s *webServer) enforceAtomAccess(next http.HandlerFunc) http.HandlerFunc {
	access := func() config.Access { return s.cfg.Load().ThreatFeed.Reporting.Access }
	return s.logRequest(enforceAccess(access, s.requireToken(access, next)))
}

// requireAtom hides the Atom reports if they're turned off.
func (s *webServer) requireAtom(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.cfg.Load().ThreatFeed.Reporting.EnableAtom {
			handleNotFound(w, r)
			return
		}

		next.ServeHTTP(w, r)
	}
}

// enforceAccess restricts access to the allowed IP addresses. The access
// function is called for every request, so new settings apply right away.
func enforceAccess(access func() config.Access, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		client, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !access().Allows(client.Addr()) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	}
}

// requireToken restricts access to clients that have the feed's token. Browsers
// that are logged in don't need it.
func (s *webServer) requireToken(access func() config.Access, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := access().Token
		if token != "" && !hasToken(r, token) && !s.isLoggedIn(r) {
			w.Header().Set("WWW-Authenticate", `Basic realm="Deceptifeed"`)
			http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
			return
		}

		next.ServeHTTP(w, r)
	}
}

// hasToken returns whether the token is in the address or is the password.
func hasToken(r *http.Request, token string) bool {
	_, password, _ := r.BasicAuth()
	return subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("token")), []byte(token)) == 1 ||
		subtle.ConstantTimeCompare([]byte(password), []byte(token)) == 1
}

// tokenQuery returns the text that adds a token to an address. It's blank if
// there isn't a token.
func tokenQuery(token string) string {
	if token == "" {
		return ""
	}
	return "?token=" + url.QueryEscape(token)
}

// requireLogin sends browsers that aren't logged in to the login page. The page
// they were opening is added to the address, so they can return to it.
func (s *webServer) requireLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isLoggedIn(r) {
			address := "/login"
			if r.Method == http.MethodGet && r.URL.Path != "/" {
				address += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, address, http.StatusSeeOther)
			return
		}

		next.ServeHTTP(w, r)
	}
}

// disableCache is a middleware that sets HTTP response headers to prevent
// clients from caching the threatfeed.
func disableCache(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store, must-revalidate")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Expires", "0")

		next.ServeHTTP(w, r)
	}
}
