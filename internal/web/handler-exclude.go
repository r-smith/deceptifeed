package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// excludePage holds the data for the exclude list template.
type excludePage struct {
	NavData string
	Error   string
	Text    string
}

// handleExcludeList serves the page for changing the exclude list.
func (s *webServer) handleExcludeList(w http.ResponseWriter, r *http.Request) {
	text, err := s.db.ExcludeList()
	if err != nil {
		http.Error(w, fmt.Sprintf("Couldn't read the exclude list: %v", err), http.StatusInternalServerError)
		return
	}
	showExcludeList(w, text, nil)
}

// handleExcludeListSubmit saves the exclude list. It returns to the Config
// page, or shows the form again with an error.
func (s *webServer) handleExcludeListSubmit(w http.ResponseWriter, r *http.Request) {
	// Browsers send line breaks as CRLF.
	text := strings.ReplaceAll(r.PostFormValue("text"), "\r\n", "\n")

	if err := threatfeed.CheckExcludeList(text); err != nil {
		showExcludeList(w, text, formError(fmt.Sprintf("Problem on %v.", err)))
		return
	}
	if err := s.db.SaveExcludeList(text); err != nil {
		showExcludeList(w, text, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// showExcludeList displays the form. If formErr is set, it's shown above the
// form.
func showExcludeList(w http.ResponseWriter, text string, formErr error) {
	p := excludePage{NavData: "config", Text: text}
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "exclude.html", p)
}
