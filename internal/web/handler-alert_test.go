package web

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// submitAlert sends the form for the alert with the given ID, with some of the
// fields changed. A blank ID adds an alert.
func submitAlert(s *webServer, id string, changes map[string]string) *httptest.ResponseRecorder {
	fields := map[string]string{
		"enabled":      "on",
		"name":         "Busy IPs",
		"type":         "excessive-hits",
		"hits":         "50",
		"minutes":      "5",
		"quietMinutes": "120",
	}
	maps.Copy(fields, changes)
	form := url.Values{}
	for name, value := range fields {
		form.Set(name, value)
	}

	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if id == "" {
		s.handleNewAlertSubmit(w, r)
	} else {
		r.SetPathValue("id", id)
		s.handleAlertSubmit(w, r)
	}
	return w
}

// TestChangeAlert verifies that alerts can be added, changed, and deleted.
func TestChangeAlert(t *testing.T) {
	s := newConfigServer(t)
	notifyID := addNotification(t, s).ID
	rules := func() []config.AlertRule { return s.cfg.Load().Alerts.Rules }
	defaults := rules()

	// Add an alert.
	if w := submitAlert(s, "", map[string]string{"notify": notifyID}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if len(rules()) != len(defaults)+1 {
		t.Fatalf("got %d alerts, want %d", len(rules()), len(defaults)+1)
	}
	added := rules()[len(defaults)]
	if !added.Enabled || added.Name != "Busy IPs" || added.Hits != 50 || added.Minutes != 5 || added.QuietMinutes != 120 || !slices.Equal(added.Notify, []string{notifyID}) {
		t.Errorf("wrong settings for the new alert: %+v", added)
	}

	// It's shown on its own page and on the Config page.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", added.ID)
	alertPage, configPage := httptest.NewRecorder(), httptest.NewRecorder()
	s.handleAlert(alertPage, r)
	s.handleConfig(configPage, r)
	for _, w := range []*httptest.ResponseRecorder{alertPage, configPage} {
		if body := w.Body.String(); !strings.Contains(body, "</html>") || !strings.Contains(body, "Busy IPs") || !strings.Contains(body, "IT team") {
			t.Errorf("the page is incomplete or doesn't have the alert: %s", body)
		}
	}

	// Change it.
	if w := submitAlert(s, added.ID, map[string]string{"enabled": "", "name": "Changed"}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if got := rules()[len(defaults)]; got.ID != added.ID || got.Enabled || got.Name != "Changed" || len(got.Notify) != 0 {
		t.Errorf("wrong settings after changing the alert: %+v", got)
	}

	// Delete all of them. The default ones aren't added again by saving other
	// settings.
	for _, rule := range rules() {
		r.SetPathValue("id", rule.ID)
		w := httptest.NewRecorder()
		s.handleDeleteAlert(w, r)
		if w.Code != http.StatusSeeOther {
			t.Errorf("got status %d after deleting, want %d", w.Code, http.StatusSeeOther)
		}
	}
	submitThreatFeed(s, nil)
	if len(rules()) != 0 {
		t.Errorf("got alerts %+v after deleting, want none", rules())
	}
}

// TestChangeAlertType verifies that only the settings for the selected type are
// saved, and what's shown for SSH logins on the Config page.
func TestChangeAlertType(t *testing.T) {
	s := newConfigServer(t)
	rule := func() config.AlertRule { return s.cfg.Load().Alerts.Rules[0] }
	id := rule().ID

	tests := []struct {
		usernames string
		passwords string
		want      string
	}{
		{"", "", "Any SSH login"},
		{"root\r\n\r\n admin* \r\n", "", "SSH login as root, admin*"},
		{"a\nb\nc\nd\ne", "", "SSH login as a, b, c, or 2 more"},
		{"root", "planted", "SSH login as root with a matching password"},
		{"", "planted", "Any SSH login with a matching password"},
	}
	for _, tt := range tests {
		// The fields for the other type are ignored, even if they're not valid.
		changes := map[string]string{"type": "ssh-login", "usernames": tt.usernames, "passwords": tt.passwords, "hits": "0"}
		if w := submitAlert(s, id, changes); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}
		w := httptest.NewRecorder()
		s.handleConfig(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if body := w.Body.String(); !strings.Contains(body, "<td>"+tt.want+"\n") {
			t.Errorf("the Config page doesn't have %q: %s", tt.want, body)
		}
	}
	if got := rule(); got.ID != id || got.Type != config.AlertSSHLogin || got.Hits != 0 || got.Minutes != 0 || got.QuietMinutes != 120 {
		t.Errorf("wrong settings for an SSH login: %+v", got)
	}

	// The page has the saved settings.
	submitAlert(s, id, map[string]string{"type": "ssh-login", "usernames": "root\nadmin*"})
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	s.handleAlert(w, r)
	if body := w.Body.String(); !strings.Contains(body, `"ssh-login" selected`) || !strings.Contains(body, ">root\nadmin*</textarea>") {
		t.Errorf("the page doesn't have the saved settings: %s", body)
	}

	// Change it back.
	submitAlert(s, id, map[string]string{"usernames": "root"})
	if got := rule(); got.Type != config.AlertExcessiveHits || got.Hits != 50 || len(got.Usernames) != 0 {
		t.Errorf("wrong settings after changing the type back: %+v", got)
	}
}

// TestChangeFailedLoginsAlert verifies the settings for failed login alerts.
func TestChangeFailedLoginsAlert(t *testing.T) {
	s := newConfigServer(t)
	rule := func() config.AlertRule { return s.cfg.Load().Alerts.Rules[0] }
	id := rule().ID

	// The limits for excessive hits are ignored, and so are the IPs and honeypots.
	changes := map[string]string{"type": "failed-logins", "attempts": "4", "attemptMinutes": "20", "hits": "0", "from": "private", "honeypots": "some"}
	if w := submitAlert(s, id, changes); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if got := rule(); got.Type != config.AlertFailedLogins || got.Hits != 4 || got.Minutes != 20 || got.FromPrivate || len(got.Honeypots) != 0 {
		t.Errorf("wrong settings: %+v", got)
	}
	if text := (alertRow{AlertRule: rule()}).When(); text != "4 failed logins in 20 minutes" {
		t.Errorf("got %q for failed logins", text)
	}

	// The page has the saved settings, and the default ones for excessive hits.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	s.handleAlert(w, r)
	for _, want := range []string{`"failed-logins" selected`, `name="attempts" type="number" value="4"`, `name="attemptMinutes" type="number" value="20"`, `name="hits" type="number" value="100"`} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the page doesn't have %s: %s", want, w.Body)
		}
	}

	submitAlert(s, id, map[string]string{"type": "failed-logins", "attempts": "1", "attemptMinutes": "1"})
	if text := (alertRow{AlertRule: rule()}).When(); text != "1 failed login in 1 minute" {
		t.Errorf("got %q for one failed login", text)
	}
}

// TestChangeAlertLimits verifies the settings for which IPs and honeypots can
// cause an alert.
func TestChangeAlertLimits(t *testing.T) {
	s := newConfigServer(t)
	rule := func() config.AlertRule { return s.cfg.Load().Alerts.Rules[0] }
	id := rule().ID

	tests := []struct {
		changes map[string]string
		private bool
		ips     string
		text    string
	}{
		{map[string]string{"from": "any", "fromIPs": "10.0.0.0/8", "honeypots": "all", "honeypot": "8080"}, false, "", "Any SSH login"},
		{map[string]string{"from": "private"}, true, "", "Any SSH login from private IPs"},
		{map[string]string{"from": "list", "fromIPs": "10.0.0.5\n192.168.1.7/24"}, false, "10.0.0.5\n192.168.1.0/24", "Any SSH login from certain IPs"},
	}
	for _, tt := range tests {
		tt.changes["type"] = "ssh-login"
		if w := submitAlert(s, id, tt.changes); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}
		got := rule()
		if got.FromPrivate != tt.private || formatNetworks(got.FromIPs) != tt.ips || !got.IncludeExcluded || len(got.Honeypots) != 0 {
			t.Errorf("%s: wrong settings: %+v", tt.text, got)
		}
		if text := (alertRow{AlertRule: got}).When(); text != tt.text {
			t.Errorf("got %q, want %q", text, tt.text)
		}
	}

	// The IPs to ignore are kept with any choice, and shown on the page.
	submitAlert(s, id, map[string]string{"type": "connection", "from": "private", "ignoreIPs": "192.168.1.20\r\n10.0.50.7/24\r\n"})
	if got := rule(); !got.FromPrivate || formatNetworks(got.IgnoreIPs) != "192.168.1.20\n10.0.50.0/24" {
		t.Errorf("wrong settings: %+v", got)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	s.handleAlert(w, r)
	if body := w.Body.String(); !strings.Contains(body, ">192.168.1.20\n10.0.50.0/24</textarea>") {
		t.Errorf("the page doesn't have the IPs to ignore: %s", body)
	}

	// The alert keeps its honeypot when the honeypot's port is changed.
	submitAlert(s, id, map[string]string{"type": "connection", "ignoreExcluded": "on", "honeypots": "some", "honeypot": "8080"})
	if text := (alertRow{AlertRule: rule()}).When(); text != "Any connection on port 8080" {
		t.Errorf("got %q for a connection", text)
	}
	if got := rule(); got.IncludeExcluded || !slices.Equal(got.Honeypots, []uint16{8080}) {
		t.Errorf("wrong settings: %+v", got)
	}
	if w := submitHoneypot(s, "8080", url.Values{"port": {"8081"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if got := rule(); !slices.Equal(got.Honeypots, []uint16{8081}) {
		t.Errorf("got honeypots %v after changing the port, want 8081", got.Honeypots)
	}

	// An HTTP honeypot can't cause an SSH login alert.
	if w := submitAlert(s, id, map[string]string{"type": "ssh-login", "honeypots": "some", "honeypot": "8081"}); w.Code != http.StatusBadRequest {
		t.Errorf("got status %d for an SSH login on an HTTP honeypot, want %d", w.Code, http.StatusBadRequest)
	}

	// None of this is kept for excessive hits.
	submitAlert(s, id, map[string]string{"from": "private", "ignoreIPs": "192.168.1.20", "honeypots": "some", "honeypot": "8081"})
	if got := rule(); got.FromPrivate || len(got.IgnoreIPs) != 0 || len(got.Honeypots) != 0 {
		t.Errorf("wrong settings for another type: %+v", got)
	}
}

// TestChangeAlertMatches verifies the settings for HTTP request alerts.
func TestChangeAlertMatches(t *testing.T) {
	s := newConfigServer(t)
	id := s.cfg.Load().Alerts.Rules[0].ID
	submit := func(targets []string, headers []string, patterns []string) *httptest.ResponseRecorder {
		form := url.Values{
			"name":         {"Test"},
			"type":         {"http-request"},
			"quietMinutes": {"60"},
			"matchTarget":  targets,
			"matchHeader":  headers,
			"matchPattern": patterns,
		}
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		s.handleAlertSubmit(w, r)
		return w
	}

	tests := []struct {
		targets  []string
		headers  []string
		patterns []string
		count    int
		text     string
	}{
		{[]string{""}, []string{""}, []string{""}, 0, "Any HTTP request"},
		{[]string{"path", "", "header"}, []string{"ignored", "", " X-Test "}, []string{" /wp-* ", "", "*a b*"}, 2, "HTTP request with path /wp-*, X-Test *a b*"},
		{[]string{"username", "password"}, []string{"", ""}, []string{"admin", "secret"}, 2, "HTTP request with username admin, a matching password"},
		{[]string{"path", "path", "path", "header"}, []string{"", "", "", "Cookie"}, []string{"/a", "/b", "/c", "/d"}, 4, "HTTP request with path /a, path /b, path /c, and 1 more"},
	}
	for _, tt := range tests {
		if w := submit(tt.targets, tt.headers, tt.patterns); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}
		rule := s.cfg.Load().Alerts.Rules[0]
		if text := (alertRow{AlertRule: rule}).When(); len(rule.Matches) != tt.count || text != tt.text {
			t.Errorf("got %d matches and %q, want %d and %q", len(rule.Matches), text, tt.count, tt.text)
		}
	}

	// The page has the saved rows. An unfinished row isn't saved, but it's kept
	// in the form.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	s.handleAlert(w, r)
	if body := w.Body.String(); !strings.Contains(body, "</html>") || !strings.Contains(body, `value="/d"`) || !strings.Contains(body, `value="Cookie"`) {
		t.Errorf("the page is incomplete or doesn't have the saved rows: %s", body)
	}
	w = submit([]string{"path", ""}, []string{"", ""}, []string{"/new", "unfinished"})
	if body := w.Body.String(); w.Code != http.StatusBadRequest || !strings.Contains(body, `value="unfinished"`) {
		t.Errorf("got status %d, want %d with the unfinished row: %s", w.Code, http.StatusBadRequest, body)
	}
	if got := len(s.cfg.Load().Alerts.Rules[0].Matches); got != 4 {
		t.Errorf("got %d matches after an error, want 4", got)
	}
}

// TestChangeAlertErrors verifies that nothing is saved if there's a problem.
func TestChangeAlertErrors(t *testing.T) {
	s := newConfigServer(t)
	before := s.cfg.Load()

	tests := []struct {
		name    string
		id      string
		changes map[string]string
		code    int
	}{
		{"no name", "", map[string]string{"name": " "}, http.StatusBadRequest},
		{"unknown type", "", map[string]string{"type": "test"}, http.StatusBadRequest},
		{"no hits", "", map[string]string{"hits": ""}, http.StatusBadRequest},
		{"zero minutes", "", map[string]string{"minutes": "0"}, http.StatusBadRequest},
		{"too many quiet minutes", "", map[string]string{"quietMinutes": "1441"}, http.StatusBadRequest},
		{"no failed logins", "", map[string]string{"type": "failed-logins", "attempts": "0", "attemptMinutes": "15"}, http.StatusBadRequest},
		{"no IPs", "", map[string]string{"type": "ssh-login", "from": "list"}, http.StatusBadRequest},
		{"no honeypots", "", map[string]string{"type": "ssh-login", "honeypots": "some"}, http.StatusBadRequest},
		{"not an IP", "", map[string]string{"type": "ssh-login", "from": "list", "fromIPs": "office"}, http.StatusBadRequest},
		{"not an IP to ignore", "", map[string]string{"type": "ssh-login", "ignoreIPs": "office"}, http.StatusBadRequest},
		{"deleted alert", "deleted", nil, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := submitAlert(s, tt.id, tt.changes)
			if w.Code != tt.code {
				t.Errorf("got status %d, want %d", w.Code, tt.code)
			}
			if tt.code == http.StatusBadRequest && !strings.Contains(w.Body.String(), "form-error") {
				t.Error("the error isn't shown")
			}
		})
	}
	if s.cfg.Load() != before {
		t.Error("the settings changed")
	}
}
