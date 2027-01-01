package web

import (
	"fmt"
	"net/http"

	"github.com/r-smith/deceptifeed/internal/console"
)

// passwordPage holds the data for the template for changing the password.
type passwordPage struct {
	NavData   string
	Error     string
	MinLength int
}

// handlePassword serves the page for changing the password.
func (s *webServer) handlePassword(w http.ResponseWriter, r *http.Request) {
	showPassword(w, nil)
}

// handlePasswordSubmit changes the password and logs out all other browsers. It
// returns to the threat feed settings, or shows the form again with an error.
func (s *webServer) handlePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	if !s.checkPassword(r, "current") {
		showPassword(w, formError("The current password is incorrect."))
		return
	}
	password := r.PostFormValue("password")
	if err := checkNewPassword(password, r.PostFormValue("confirm")); err != nil {
		showPassword(w, err)
		return
	}
	if err := s.auth.change(password); err != nil {
		showPassword(w, formError(fmt.Sprintf("The password couldn't be saved: %v", err)))
		return
	}

	console.Info(console.Feed, "Web UI password changed by %s", clientIP(r))
	s.startSession(w, r)
	http.Redirect(w, r, "/config/threatfeed", http.StatusSeeOther)
}

// showPassword displays the form. If formErr is set, it's shown above the form.
func showPassword(w http.ResponseWriter, formErr error) {
	p := passwordPage{NavData: "config", MinLength: minPasswordLength}
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "password.html", p)
}
