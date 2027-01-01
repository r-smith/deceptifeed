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

	QuietMinutes string

	// These are used by excessive hits alerts.
	Hits    string
	Minutes string

	// These are used by failed login alerts.
	Attempts       string
	AttemptMinutes string

	// These are used by SSH login alerts.
	Usernames string
	Passwords string

	// Matches is used by HTTP request alerts. A blank one is shown if there are
	// none.
	Matches []config.RequestMatch

	// These limit what can cause an alert. They aren't used by excessive hits or
	// failed login alerts. From is "any", "private", or "list". FromIPs is only
	// used by "list". Honeypots is only used if AllHoneypots is false.
	From           string
	FromIPs        string
	IgnoreIPs      string
	IgnoreExcluded bool
	AllHoneypots   bool
	Honeypots      []honeypotChoice

	// MaxMinutes is the highest value allowed.
	MaxMinutes int
}

// honeypotChoice is a honeypot in the form that can cause an alert.
type honeypotChoice struct {
	Port      uint16
	Type      string
	Checked   bool
	IsOff     bool
	IsDeleted bool

	// AlertTypes has the types of alerts it can cause, separated by commas.
	AlertTypes string
}

// Allows returns whether the honeypot can cause the given type of alert.
func (c honeypotChoice) Allows(alertType string) bool {
	return slices.Contains(strings.Split(c.AlertTypes, ","), alertType)
}

// honeypotAlertTypes returns the types of alerts that a type of honeypot can
// cause, separated by commas.
func honeypotAlertTypes(serverType config.ServerType) string {
	switch serverType {
	case config.SSH:
		return "connection,ssh-login"
	case config.HTTP, config.HTTPS:
		return "connection,http-request"
	default:
		return "connection"
	}
}

// newHoneypotChoices returns the choices for a form, with the given ports
// checked. Ports that no longer have a honeypot are included if they're checked.
// UDP honeypots aren't included, since they can't cause these alerts.
func newHoneypotChoices(servers []config.Server, ports []uint16) []honeypotChoice {
	var choices []honeypotChoice
	for _, srv := range servers {
		if srv.Type == config.UDP {
			continue
		}
		choices = append(choices, honeypotChoice{
			Port:       srv.Port,
			Type:       strings.ToUpper(srv.Type.String()),
			Checked:    slices.Contains(ports, srv.Port),
			IsOff:      !srv.Enabled,
			AlertTypes: honeypotAlertTypes(srv.Type),
		})
	}
	for _, port := range ports {
		if !slices.ContainsFunc(choices, func(c honeypotChoice) bool { return c.Port == port }) {
			choices = append(choices, honeypotChoice{
				Port:       port,
				Type:       "Honeypot",
				Checked:    true,
				IsDeleted:  true,
				AlertTypes: "connection,ssh-login,http-request",
			})
		}
	}
	return choices
}

// newAlertPage returns the data for an alert's page. The fields for the other
// types of alerts have the default values.
func newAlertPage(cfg *config.Config, rule config.AlertRule) alertPage {
	p := alertPage{
		Enabled:        rule.Enabled,
		Name:           rule.Name,
		Type:           string(rule.Type),
		Notify:         newNotifyChoices(cfg.Notifications, rule.Notify),
		QuietMinutes:   strconv.Itoa(rule.QuietMinutes),
		Hits:           "100",
		Minutes:        "10",
		Attempts:       "3",
		AttemptMinutes: "30",
		Usernames:      strings.Join(rule.Usernames, "\n"),
		Passwords:      strings.Join(rule.Passwords, "\n"),
		Matches:        rule.Matches,
		From:           "any",
		FromIPs:        formatNetworks(rule.FromIPs),
		IgnoreIPs:      formatNetworks(rule.IgnoreIPs),
		IgnoreExcluded: !rule.IncludeExcluded,
		AllHoneypots:   len(rule.Honeypots) == 0,
		Honeypots:      newHoneypotChoices(cfg.Servers, rule.Honeypots),
	}
	if len(rule.FromIPs) > 0 {
		p.From = "list"
	} else if rule.FromPrivate {
		p.From = "private"
	}
	switch rule.Type {
	case config.AlertExcessiveHits:
		p.Hits = strconv.Itoa(rule.Hits)
		p.Minutes = strconv.Itoa(rule.Minutes)
	case config.AlertFailedLogins:
		p.Attempts = strconv.Itoa(rule.Hits)
		p.AttemptMinutes = strconv.Itoa(rule.Minutes)
	}
	return p
}

// alertRow is an alert shown on the Config page.
type alertRow struct {
	config.AlertRule
	SendTo []config.Notification
}

// When describes what causes the alert. It's not used for excessive hits alerts.
func (r alertRow) When() string {
	var text string
	switch r.Type {
	case config.AlertConnection:
		text = "Any connection"
	case config.AlertSSHLogin:
		text = "Any SSH login"
		if len(r.Usernames) > 0 {
			text = "SSH login as " + shortList(r.Usernames, "or")
		}
		if len(r.Passwords) > 0 {
			text += " with a matching password"
		}
	case config.AlertHTTPRequest:
		text = "Any HTTP request"
		if len(r.Matches) > 0 {
			var matches []string
			for _, match := range r.Matches {
				if strings.EqualFold(match.Target, "password") {
					matches = append(matches, "a matching password")
				} else {
					matches = append(matches, match.Target+" "+match.Pattern)
				}
			}
			text = "HTTP request with " + shortList(matches, "and")
		}
	case config.AlertFailedLogins:
		logins, minutes := "logins", "minutes"
		if r.Hits == 1 {
			logins = "login"
		}
		if r.Minutes == 1 {
			minutes = "minute"
		}
		text = fmt.Sprintf("%d failed %s in %d %s", r.Hits, logins, r.Minutes, minutes)
	}

	if len(r.FromIPs) > 0 {
		text += " from certain IPs"
	} else if r.FromPrivate {
		text += " from private IPs"
	}
	if len(r.Honeypots) > 0 {
		text += " on port " + strings.Trim(strings.ReplaceAll(fmt.Sprint(r.Honeypots), " ", ", "), "[]")
	}
	return text
}

// shortList returns the first few items as text, and how many more there are.
func shortList(items []string, word string) string {
	const limit = 3
	if len(items) <= limit {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s, %s %d more", strings.Join(items[:limit], ", "), word, len(items)-limit)
}

// newAlertRows returns the alerts to show on the Config page.
func newAlertRows(cfg *config.Config) []alertRow {
	var rows []alertRow
	for _, rule := range cfg.Alerts.Rules {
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
	rules := cfg.Alerts.Rules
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
	showAlert(w, r, newAlertPage(cfg, *rule), nil)
}

// handleAlertSubmit handles the submitted form for changing an alert.
func (s *webServer) handleAlertSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveAlert(w, r, func(cfg *config.Config) (*config.AlertRule, error) {
		return findAlert(cfg, r.PathValue("id"))
	})
}

// handleNewAlert serves the page for adding an alert.
func (s *webServer) handleNewAlert(w http.ResponseWriter, r *http.Request) {
	showAlert(w, r, newAlertPage(s.cfg.Load(), config.AlertRule{
		Type:         config.AlertExcessiveHits,
		Enabled:      true,
		Hits:         100,
		Minutes:      10,
		QuietMinutes: 60,
	}), nil)
}

// handleNewAlertSubmit handles the submitted form for adding an alert.
func (s *webServer) handleNewAlertSubmit(w http.ResponseWriter, r *http.Request) {
	s.saveAlert(w, r, func(cfg *config.Config) (*config.AlertRule, error) {
		alerts := &cfg.Alerts
		alerts.Rules = append(alerts.Rules, config.AlertRule{ID: newID()})
		return &alerts.Rules[len(alerts.Rules)-1], nil
	})
}

// handleDeleteAlert deletes an alert and returns to the Config page.
func (s *webServer) handleDeleteAlert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.changeConfig(r, func(cfg *config.Config) error {
		if _, err := findAlert(cfg, id); err != nil {
			return err
		}
		alerts := &cfg.Alerts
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
		Enabled:        r.PostFormValue("enabled") != "",
		Name:           text("name"),
		Type:           text("type"),
		QuietMinutes:   text("quietMinutes"),
		Hits:           text("hits"),
		Minutes:        text("minutes"),
		Attempts:       text("attempts"),
		AttemptMinutes: text("attemptMinutes"),
		Usernames:      text("usernames"),
		Passwords:      text("passwords"),
		From:           text("from"),
		FromIPs:        text("fromIPs"),
		IgnoreIPs:      text("ignoreIPs"),
		IgnoreExcluded: r.PostFormValue("ignoreExcluded") != "",
		AllHoneypots:   r.PostFormValue("honeypots") != "some",
	}
	p.Matches = parseMatches(r)
	var ports []uint16
	for _, value := range r.PostForm["honeypot"] {
		if port, err := strconv.ParseUint(value, 10, 16); err == nil {
			ports = append(ports, uint16(port))
		}
	}
	cfg := s.cfg.Load()
	p.Notify = newNotifyChoices(cfg.Notifications, r.PostForm["notify"])
	p.Honeypots = newHoneypotChoices(cfg.Servers, ports)

	err := s.changeConfig(r, func(cfg *config.Config) error {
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

// parseAlert updates an alert with the submitted form. Only the settings for the
// alert's type are kept.
func parseAlert(p alertPage, rule *config.AlertRule) error {
	if p.Name == "" {
		return formError("Enter a name.")
	}

	updated := config.AlertRule{
		ID:      rule.ID,
		Type:    config.AlertType(p.Type),
		Name:    p.Name,
		Enabled: p.Enabled,
	}
	for _, n := range checked(p.Notify) {
		updated.Notify = append(updated.Notify, n.ID)
	}

	var err error
	switch updated.Type {
	case config.AlertExcessiveHits:
		if updated.Hits, err = parseAlertNumber("hits", p.Hits, config.MaxAlertHits); err != nil {
			return err
		}
		if updated.Minutes, err = parseAlertNumber("minutes", p.Minutes, config.MaxAlertMinutes); err != nil {
			return err
		}
	case config.AlertFailedLogins:
		if updated.Hits, err = parseAlertNumber("failed logins", p.Attempts, config.MaxAlertHits); err != nil {
			return err
		}
		if updated.Minutes, err = parseAlertNumber("minutes", p.AttemptMinutes, config.MaxAlertMinutes); err != nil {
			return err
		}
	case config.AlertConnection:
		if err := parseAlertLimits(p, &updated); err != nil {
			return err
		}
	case config.AlertSSHLogin:
		updated.Usernames = parseLines(p.Usernames)
		updated.Passwords = parseLines(p.Passwords)
		if err := parseAlertLimits(p, &updated); err != nil {
			return err
		}
	case config.AlertHTTPRequest:
		for _, match := range p.Matches {
			if match.Target == "" || match.Pattern == "" {
				return formError("Each row needs a field and a value.")
			}
		}
		updated.Matches = p.Matches
		if err := parseAlertLimits(p, &updated); err != nil {
			return err
		}
	}
	if updated.QuietMinutes, err = parseAlertNumber("quiet minutes", p.QuietMinutes, config.MaxAlertMinutes); err != nil {
		return err
	}

	*rule = updated
	return nil
}

// parseMatches returns the submitted values to look for in HTTP requests. Blank
// rows are skipped.
func parseMatches(r *http.Request) []config.RequestMatch {
	targets := r.PostForm["matchTarget"]
	headers := r.PostForm["matchHeader"]
	patterns := r.PostForm["matchPattern"]

	var matches []config.RequestMatch
	for i := range min(len(targets), len(headers), len(patterns)) {
		match := config.RequestMatch{Target: targets[i], Pattern: strings.TrimSpace(patterns[i])}
		if match.Target == "header" {
			match.Target = strings.TrimSpace(headers[i])
		}
		if match.Target != "" || match.Pattern != "" {
			matches = append(matches, match)
		}
	}
	return matches
}

// parseAlertLimits updates which IPs and honeypots can cause an alert.
func parseAlertLimits(p alertPage, rule *config.AlertRule) error {
	switch p.From {
	case "private":
		rule.FromPrivate = true
	case "list":
		networks, err := parseNetworks(p.FromIPs)
		if err != nil {
			return formError(fmt.Sprintf("From: %v.", err))
		}
		if len(networks) == 0 {
			return formError("Enter at least one IP address or network for the alert.")
		}
		rule.FromIPs = networks
	}

	networks, err := parseNetworks(p.IgnoreIPs)
	if err != nil {
		return formError(fmt.Sprintf("Ignore these IPs: %v.", err))
	}
	rule.IgnoreIPs = networks
	rule.IncludeExcluded = !p.IgnoreExcluded
	if p.AllHoneypots {
		return nil
	}
	for _, honeypot := range p.Honeypots {
		if honeypot.Checked && honeypot.Allows(p.Type) {
			rule.Honeypots = append(rule.Honeypots, honeypot.Port)
		}
	}
	if len(rule.Honeypots) == 0 {
		return formError("Check at least one honeypot, or change it to all of them.")
	}
	return nil
}

// parseAlertNumber converts a form value to a number between 1 and limit.
func parseAlertNumber(name string, value string, limit int) (int, error) {
	n, err := parseNumber(value, 1, limit, 0)
	if err != nil || n == 0 {
		return 0, formError(fmt.Sprintf("The number of %s must be between 1 and %d.", name, limit))
	}
	return n, nil
}

// showAlert displays the form. If formErr is set, it's shown above the form.
func showAlert(w http.ResponseWriter, r *http.Request, p alertPage, formErr error) {
	p.NavData = "config"
	p.URL = "/config/alert/" + r.PathValue("id")
	if r.PathValue("id") == "" {
		p.URL = "/config/alert/new"
		p.IsNew = true
	}
	p.MaxMinutes = config.MaxAlertMinutes
	if len(p.Matches) == 0 {
		p.Matches = []config.RequestMatch{{}}
	}
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "alert.html", p)
}
