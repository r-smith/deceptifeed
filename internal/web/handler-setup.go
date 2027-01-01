package web

import (
	"fmt"
	"net/http"
	"unicode/utf8"

	"github.com/r-smith/deceptifeed/internal/console"
)

// setupPage holds the data for the setup page template.
type setupPage struct {
	Error     string
	MinLength int
}

// handleSetup serves the page for setting the first password. Once a password
// is set, it redirects to the home page.
func (s *webServer) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.auth.canSetup() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.showSetup(w, "")
}

// handleSetupSubmit handles the submitted setup form. It saves the password and
// logs in, or shows the form again with an error.
func (s *webServer) handleSetupSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.auth.canSetup() {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}

	password := r.PostFormValue("password")
	if err := checkNewPassword(password, r.PostFormValue("confirm")); err != nil {
		s.showSetup(w, err.Error())
		return
	}

	if err := s.auth.setup(password); err != nil {
		console.Error(console.Feed, "Couldn't save the web UI password: %v", err)
		s.showSetup(w, fmt.Sprintf("The password couldn't be saved: %v", err))
		return
	}

	console.Info(console.Feed, "Web UI password saved to '%s'", s.auth.path)
	s.startSession(w, r)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// checkNewPassword returns an error if a new password can't be used.
func checkNewPassword(password string, confirm string) error {
	if utf8.RuneCountInString(password) < minPasswordLength {
		return formError(fmt.Sprintf("The password must be at least %d characters.", minPasswordLength))
	}
	if password != confirm {
		return formError("The passwords don't match.")
	}
	return nil
}

// showSetup displays the setup form. If errMsg is set, it's shown above the
// form.
func (s *webServer) showSetup(w http.ResponseWriter, errMsg string) {
	d := setupPage{
		Error:     errMsg,
		MinLength: minPasswordLength,
	}
	if errMsg != "" {
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "setup.html", d)
}
