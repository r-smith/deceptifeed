package web

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
)

// atomPage holds the data for the RSS settings template. The values are text, so
// the form keeps what was entered if there's a problem.
type atomPage struct {
	NavData string
	Error   string

	Enabled      bool
	AllowedIPs   string
	RequireToken bool
	Token        string
}

// handleAtom serves the page for changing the RSS settings.
func (s *webServer) handleAtom(w http.ResponseWriter, r *http.Request) {
	reporting := s.cfg.Load().ThreatFeed.Reporting
	showAtom(w, atomPage{
		Enabled:      reporting.EnableAtom,
		AllowedIPs:   formatNetworks(reporting.AllowedIPs),
		RequireToken: reporting.Token != "",
		Token:        updateToken(reporting.Token, true),
	}, nil)
}

// handleAtomSubmit saves the RSS settings. It returns to the Config page, or
// shows the form again with an error.
func (s *webServer) handleAtomSubmit(w http.ResponseWriter, r *http.Request) {
	p := atomPage{
		Enabled:      r.PostFormValue("enabled") != "",
		AllowedIPs:   strings.TrimSpace(r.PostFormValue("allowedIPs")),
		RequireToken: r.PostFormValue("requireToken") != "",
		Token:        strings.TrimSpace(r.PostFormValue("token")),
	}

	err := s.changeConfig(r, func(cfg *config.Config) error {
		allowed, err := parseNetworks(p.AllowedIPs)
		if err != nil {
			return formError(fmt.Sprintf("Allowed IPs: %v.", err))
		}
		reporting := &cfg.ThreatFeed.Reporting
		reporting.EnableAtom = p.Enabled
		reporting.AllowedIPs = allowed
		reporting.Token = updateToken(p.Token, p.RequireToken)
		return nil
	})
	if err != nil {
		showAtom(w, p, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// showAtom displays the form. If formErr is set, it's shown above the form.
func showAtom(w http.ResponseWriter, p atomPage, formErr error) {
	p.NavData = "config"
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "rss.html", p)
}
