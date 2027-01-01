package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/r-smith/deceptifeed/internal/console"
)

// These are the names of the cookies that hold the login session ID. HTTPS has
// its own, since browsers don't let HTTP replace a cookie set over HTTPS.
const (
	sessionCookie      = "deceptifeed_session"
	sessionCookieHTTPS = "deceptifeed_session_https"
)

// loginPage holds the data for the login page template.
type loginPage struct {
	Error      string
	EnableAtom bool
}

// handleLogin serves the login page. It redirects to the setup page if a
// password hasn't been set, or to the next page if already logged in.
func (s *webServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth.canSetup() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if s.isLoggedIn(r) {
		http.Redirect(w, r, nextPage(r), http.StatusSeeOther)
		return
	}
	s.showLogin(w, "")
}

// handleLoginSubmit handles the submitted login form. It logs in or shows the
// form again with an error.
func (s *webServer) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.checkPassword(r, "password") {
		s.showLogin(w, "The password is incorrect.")
		return
	}

	console.Info(console.Feed, "Web UI login from %s", clientIP(r))
	s.startSession(w, r)
	http.Redirect(w, r, nextPage(r), http.StatusSeeOther)
}

// checkPassword reports whether the form field with the given name has the correct
// password. A wrong password is logged, and can cause an alert.
func (s *webServer) checkPassword(r *http.Request, field string) bool {
	if s.auth.checkPassword(r.PostFormValue(field)) {
		return true
	}
	console.Warning(console.Feed, "Wrong web UI password entered from %s", clientIP(r))
	s.db.FailedLogin(clientIP(r))
	return false
}

// clientIP returns the IP address of the browser that sent a request.
func clientIP(r *http.Request) netip.Addr {
	client, _ := netip.ParseAddrPort(r.RemoteAddr)
	return client.Addr().Unmap().WithZone("")
}

// nextPage returns the page to open after logging in. It's the home page unless
// the address of the login page has another page from this site.
func nextPage(r *http.Request) string {
	next, err := url.Parse(r.URL.Query().Get("next"))
	if err != nil || next.Scheme != "" || next.Host != "" || !strings.HasPrefix(next.Path, "/") || strings.HasPrefix(next.Path, "//") {
		return "/"
	}
	return next.String()
}

// handleLogout logs out the browser.
func (s *webServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{sessionCookie, sessionCookieHTTPS} {
		if c, err := r.Cookie(name); err == nil {
			s.auth.endSession(c.Value)
			http.SetCookie(w, &http.Cookie{
				Name:     name,
				Path:     "/",
				MaxAge:   -1,
				HttpOnly: true,
				Secure:   r.TLS != nil,
			})
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// showLogin displays the login form. If errMsg is set, it's shown above the
// form.
func (s *webServer) showLogin(w http.ResponseWriter, errMsg string) {
	if err := s.auth.loadErr; err != nil {
		errMsg = fmt.Sprintf("The saved password couldn't be loaded: %v. To set a new password, delete the file and restart Deceptifeed.", err)
	}
	if errMsg != "" {
		w.WriteHeader(http.StatusForbidden)
	}

	// Don't link to the Atom reports if they need a token.
	reports := s.cfg.Load().ThreatFeed.Reporting
	_ = parsedTemplates.ExecuteTemplate(w, "login.html", loginPage{
		Error:      errMsg,
		EnableAtom: reports.EnableAtom && reports.Token == "",
	})
}

// startSession logs in the browser by giving it a session cookie.
func (s *webServer) startSession(w http.ResponseWriter, r *http.Request) {
	name := sessionCookie
	if r.TLS != nil {
		name = sessionCookieHTTPS
	}
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    s.auth.newSession(),
		Path:     "/",
		MaxAge:   int(sessionLength.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
}

// isLoggedIn reports whether the request comes from a logged-in browser.
func (s *webServer) isLoggedIn(r *http.Request) bool {
	for _, name := range []string{sessionCookie, sessionCookieHTTPS} {
		if c, err := r.Cookie(name); err == nil && s.auth.validSession(c.Value) {
			return true
		}
	}
	return false
}
