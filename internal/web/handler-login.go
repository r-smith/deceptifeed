package web

import (
	"net/http"

	"github.com/r-smith/deceptifeed/internal/console"
)

// sessionCookie is the name of the cookie that holds the login session ID.
const sessionCookie = "deceptifeed_session"

// loginPage holds the data for the login page template.
type loginPage struct {
	Error string
}

// handleLogin serves the login page. It redirects to the setup page if a
// password hasn't been set, or to the home page if already logged in.
func (s *webServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.auth.canSetup() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if s.isLoggedIn(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_ = parsedTemplates.ExecuteTemplate(w, "login.html", loginPage{})
}

// handleLoginSubmit handles the submitted login form. It logs in or shows the
// form again with an error.
func (s *webServer) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.auth.checkPassword(r.PostFormValue("password")) {
		console.Warning(console.Feed, "Wrong web interface password entered from %s", r.RemoteAddr)
		w.WriteHeader(http.StatusForbidden)
		_ = parsedTemplates.ExecuteTemplate(w, "login.html", loginPage{Error: "The password is incorrect."})
		return
	}

	s.startSession(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// startSession logs in the browser by giving it a session cookie.
func (s *webServer) startSession(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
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
	c, err := r.Cookie(sessionCookie)
	return err == nil && s.auth.validSession(c.Value)
}
