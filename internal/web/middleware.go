package web

import (
	"net/http"
	"net/netip"

	"github.com/r-smith/deceptifeed/internal/config"
)

// enforcePrivateIP restricts access to private, loopback, and link-local IP
// addresses. Note: This restriction can be bypassed if the threatfeed is
// behind a proxy.
func enforcePrivateIP(next http.HandlerFunc) http.HandlerFunc {
	return enforceAccess(func() config.Access { return config.Access{} }, next)
}

// enforceFeedAccess restricts access to the IP addresses that can read the
// threatfeed.
func (s *webServer) enforceFeedAccess(next http.HandlerFunc) http.HandlerFunc {
	return enforceAccess(func() config.Access { return s.cfg.Load().ThreatFeed.Access }, next)
}

// enforceAtomAccess restricts access to the IP addresses that can read the
// Atom reports.
func (s *webServer) enforceAtomAccess(next http.HandlerFunc) http.HandlerFunc {
	return enforceAccess(func() config.Access { return s.cfg.Load().ThreatFeed.Reporting.Access }, next)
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

// enforceAccess restricts access using the settings returned by the access
// function. It's called for every request, so new settings apply right away.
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

// requireLogin sends browsers that aren't logged in to the login page.
func (s *webServer) requireLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isLoggedIn(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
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
