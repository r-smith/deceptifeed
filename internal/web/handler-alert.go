package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
)

// alertPage holds the data for the alert settings template. The values are
// text, so the form keeps what was entered if there's a problem.
type alertPage struct {
	NavData string
	Error   string

	// URL is where the form is submitted.
	URL   string
	IsNew bool

	Enabled bool
	Name    string
	Type    string
	Notify  []notifyChoice

	// These are used by excessive hits alerts.
	Hits         string
	Minutes      string
	QuietMinutes string

	// These are the highest values allowed.
	MaxHits    int
	MaxMinutes int
}

// alertRow is an alert shown on the Config page.
type alertRow struct {
	config.AlertRule
	SendTo []config.Notification
}

// newAlertRows returns the alerts to show on the Config page.
func newAlertRows(cfg *config.Config) []alertRow {
	var rows []alertRow
	for _, rule := range cfg.ThreatFeed.Reporting.Alerts.Rules {
		rows = append(rows, alertRow{
			AlertRule: rule,
			SendTo:    checked(newNotifyChoices(cfg.Notifications, rule.Notify)),
		})
	}
	return rows
}

// errAlertNotFound is returned when there's no alert with the given ID.
var errAlertNotFound = errors.New("alert not found")

// findAlert returns the alert with the given ID.
func findAlert(cfg *config.Config, id string) (*config.AlertRule, error) {
	rules := cfg.ThreatFeed.Reporting.Alerts.Rules
	i := slices.IndexFunc(rules, func(rule config.AlertRule) bool { return rule.ID == id })
	if i < 0 {
		return nil, errAlertNotFound
	}
	return &rules[i], nil
}

// handleAlert serves the page for changing an alert.
func (s *webServer) handleAlert(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfg.Load()
	rule, err := findAlert(cfg, r.PathValue("id"))
	if err != nil {
		handleNotFound(w, r)
		return
	}
	showAlert(w, r, alertPage{
		Enabled:      rule.Enabled,
		Name:         rule.Name,
		Type:         string(rule.Type),
		Notify:       newNotifyChoices(cfg.Notifications, rule.Notify),
		Hits:         strconv.Itoa(rule.Hits),
		Minutes:      strconv.Itoa(rule.Minutes),
		QuietMinutes: strconv.Itoa(rule.QuietMinutes),
	}, nil)
}

// handleAlertSubmit handles the submitted form for changing an alert.
func (s *webServer) handleAlertSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveAlert(w, r, func(cfg *config.Config) (*config.AlertRule, error) {
		return findAlert(cfg, r.PathValue("id"))
	})
}

// handleNewAlert serves the page for adding an alert.
func (s *webServer) handleNewAlert(w http.ResponseWriter, r *http.Request) {
	showAlert(w, r, alertPage{
		Enabled:      true,
		Type:         string(config.AlertExcessiveHits),
		Notify:       newNotifyChoices(s.cfg.Load().Notifications, nil),
		Hits:         "100",
		Minutes:      "10",
		QuietMinutes: "60",
	}, nil)
}

// handleNewAlertSubmit handles the submitted form for adding an alert.
func (s *webServer) handleNewAlertSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveAlert(w, r, func(cfg *config.Config) (*config.AlertRule, error) {
		alerts := &cfg.ThreatFeed.Reporting.Alerts
		alerts.Rules = append(alerts.Rules, config.AlertRule{ID: newID()})
		return &alerts.Rules[len(alerts.Rules)-1], nil
	})
}

// handleDeleteAlert deletes an alert and returns to the Config page.
func (s *webServer) handleDeleteAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changeConfig(func(cfg *config.Config) error {
		if _, err := findAlert(cfg, id); err != nil {
			return err
		}
		alerts := &cfg.ThreatFeed.Reporting.Alerts
		alerts.Rules = slices.DeleteFunc(alerts.Rules, func(rule config.AlertRule) bool { return rule.ID == id })
		return nil
	})
	if errors.Is(err, errAlertNotFound) {
		handleNotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, formMessage(err), http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// saveAlert saves the submitted form to the alert returned by find. It returns
// to the Config page, or shows the form again with an error.
func (s *webServer) saveAlert(w http.ResponseWriter, r *http.Request, find func(*config.Config) (*config.AlertRule, error)) {
	text := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	p := alertPage{
		Enabled:      r.PostFormValue("enabled") != "",
		Name:         text("name"),
		Type:         text("type"),
		Hits:         text("hits"),
		Minutes:      text("minutes"),
		QuietMinutes: text("quietMinutes"),
	}
	p.Notify = newNotifyChoices(s.cfg.Load().Notifications, r.PostForm["notify"])

	err := s.changeConfig(func(cfg *config.Config) error {
		rule, err := find(cfg)
		if err != nil {
			return err
		}
		return parseAlert(p, rule)
	})
	if errors.Is(err, errAlertNotFound) {
		handleNotFound(w, r)
		return
	}
	if err != nil {
		showAlert(w, r, p, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// parseAlert updates an alert with the submitted form.
func parseAlert(p alertPage, rule *config.AlertRule) error {
	if p.Name == "" {
		return formError("Enter a name.")
	}

	numbers := []struct {
		label string
		value string
		limit int
		dest  *int
	}{
		{"number of hits", p.Hits, config.MaxAlertHits, &rule.Hits},
		{"number of minutes", p.Minutes, config.MaxAlertMinutes, &rule.Minutes},
		{"number of quiet minutes", p.QuietMinutes, config.MaxAlertMinutes, &rule.QuietMinutes},
	}
	for _, n := range numbers {
		value, err := parseNumber(n.value, 1, n.limit, 0)
		if err != nil || value == 0 {
			return formError(fmt.Sprintf("The %s must be between 1 and %d.", n.label, n.limit))
		}
		*n.dest = value
	}

	rule.Enabled = p.Enabled
	rule.Name = p.Name
	rule.Type = config.AlertType(p.Type)
	rule.Notify = nil
	for _, n := range checked(p.Notify) {
		rule.Notify = append(rule.Notify, n.ID)
	}
	return nil
}

// showAlert displays the form. If formErr is set, it's shown above the form.
func showAlert(w http.ResponseWriter, r *http.Request, p alertPage, formErr error) {
	p.NavData = "config"
	p.URL = "/config/alert/" + r.PathValue("id")
	if r.PathValue("id") == "" {
		p.URL = "/config/alert/new"
		p.IsNew = true
	}
	p.MaxHits = config.MaxAlertHits
	p.MaxMinutes = config.MaxAlertMinutes
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "alert.html", p)
}
