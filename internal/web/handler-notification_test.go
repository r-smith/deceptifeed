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

// submitNotification sends the form for the notification with the given ID,
// with some of the fields changed. A blank ID adds a notification.
func submitNotification(s *webServer, id string, changes map[string]string) *httptest.ResponseRecorder {
	fields := map[string]string{
		"enabled":  "on",
		"name":     "IT team",
		"to":       "it@example.com\r\n\r\nhelpdesk@example.com\r\n",
		"from":     "Deceptifeed <deceptifeed@example.com>",
		"server":   "smtp.example.com",
		"port":     "587",
		"security": "starttls",
		"username": "user",
		"password": "secret",
	}
	maps.Copy(fields, changes)
	form := url.Values{}
	for name, value := range fields {
		form.Set(name, value)
	}

	r := httptest.NewRequest(http.MethodPost, "/?type=email", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if id == "" {
		s.handleNewNotificationSubmit(w, r)
	} else {
		r.SetPathValue("id", id)
		s.handleNotificationSubmit(w, r)
	}
	return w
}

// addNotification adds a notification and returns the saved settings.
func addNotification(t *testing.T, s *webServer) config.Notification {
	t.Helper()
	if w := submitNotification(s, "", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	return s.cfg.Load().Notifications[0]
}

// TestChangeNotification verifies that notifications can be added, changed, and
// deleted.
func TestChangeNotification(t *testing.T) {
	s := newConfigServer(t)
	added := addNotification(t, s)
	if added.ID == "" || !added.Enabled || added.Port != 587 || added.Password.Value != "secret" ||
		!slices.Equal(added.To, []string{"it@example.com", "helpdesk@example.com"}) {
		t.Errorf("wrong settings after adding: %+v", added)
	}

	// The saved password isn't shown.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", added.ID)
	w := httptest.NewRecorder()
	s.handleNotification(w, r)
	if body := w.Body.String(); !strings.Contains(body, "</html>") || strings.Contains(body, "secret") {
		t.Errorf("the page is incomplete or shows the password: %s", body)
	}

	// The ID and the saved password are kept.
	submitNotification(s, added.ID, map[string]string{"name": "Help desk", "enabled": "", "username": "user2", "password": ""})
	changed := s.cfg.Load().Notifications[0]
	if changed.ID != added.ID || changed.Name != "Help desk" || changed.Enabled || changed.Username != "user2" || changed.Password.Value != "secret" {
		t.Errorf("wrong settings after changing: %+v", changed)
	}

	// The password is replaced, including for a new server.
	submitNotification(s, added.ID, map[string]string{"server": "192.0.2.25", "security": "none", "password": "secret2", "newPassword": "on"})
	if n := s.cfg.Load().Notifications[0]; n.Server != "192.0.2.25" || n.Password.Value != "secret2" {
		t.Errorf("got server %q and password %q, want the new ones", n.Server, n.Password.Value)
	}

	// The new password can be blank.
	submitNotification(s, added.ID, map[string]string{"password": "", "newPassword": "on"})
	if n := s.cfg.Load().Notifications[0]; n.Username != "user" || n.Password.Value != "" {
		t.Errorf("got username %q and password %q, want a blank password", n.Username, n.Password.Value)
	}

	// The password is removed with the username.
	submitNotification(s, added.ID, map[string]string{"newPassword": "on"})
	submitNotification(s, added.ID, map[string]string{"username": "", "password": ""})
	if n := s.cfg.Load().Notifications[0]; n.Username != "" || n.Password.Value != "" {
		t.Errorf("got username %q and password %q, want both blank", n.Username, n.Password.Value)
	}

	// Deleting it also removes it from the reports.
	submitReport(s, "daily", url.Values{"time": {"09:00"}, "notify": {added.ID}})
	if ids := s.cfg.Load().ThreatFeed.Reporting.Daily.Notify; !slices.Equal(ids, []string{added.ID}) {
		t.Errorf("got %v for the daily report, want %s", ids, added.ID)
	}
	w = httptest.NewRecorder()
	s.handleDeleteNotification(w, r)
	if ids := s.cfg.Load().ThreatFeed.Reporting.Daily.Notify; len(ids) != 0 {
		t.Errorf("got %v for the daily report after deleting", ids)
	}
	if n := len(s.cfg.Load().Notifications); w.Code != http.StatusSeeOther || n != 0 {
		t.Errorf("got status %d and %d notifications after deleting, want %d and 0", w.Code, n, http.StatusSeeOther)
	}
}

// TestNotificationError verifies that the Config page shows the last error, and
// that a test email with the saved settings updates it.
func TestNotificationError(t *testing.T) {
	s := newConfigServer(t)
	submitNotification(s, "", map[string]string{"server": "127.0.0.1", "port": "1"})
	saved := s.cfg.Load().Notifications[0]
	showsError := func() bool {
		w := httptest.NewRecorder()
		s.handleConfig(w, httptest.NewRequest(http.MethodGet, "/config", nil))
		if !strings.Contains(w.Body.String(), "</html>") {
			t.Fatal("the Config page is incomplete")
		}
		return strings.Contains(w.Body.String(), "Last attempt failed")
	}

	if showsError() {
		t.Error("the page shows an error before sending")
	}
	test := func(port string) {
		t.Helper()
		form := url.Values{"enabled": {"on"}, "name": {saved.Name}, "to": {strings.Join(saved.To, "\n")}, "from": {saved.From},
			"server": {saved.Server}, "port": {port}, "security": {saved.Security}, "username": {saved.Username}}
		r := httptest.NewRequest(http.MethodPost, "/?id="+saved.ID, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.handleTestNotification(w, r)
		if w.Code != http.StatusBadGateway {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusBadGateway, w.Body)
		}
	}
	test("2")
	if showsError() {
		t.Error("the page shows an error for settings that weren't saved")
	}
	test("1")
	if !showsError() {
		t.Error("the page doesn't show the error")
	}
}

// TestChangeNotificationErrors verifies that nothing is saved if there's a
// problem with the form.
func TestChangeNotificationErrors(t *testing.T) {
	s := newConfigServer(t)
	saved := addNotification(t, s)

	tests := []struct {
		name    string
		id      string
		changes map[string]string
		want    string
	}{
		{"same name", "", map[string]string{"name": "it TEAM"}, "already named"},
		{"no name", saved.ID, map[string]string{"name": " "}, "Enter a name"},
		{"no address", saved.ID, map[string]string{"to": "\r\n"}, "at least one address"},
		{"invalid address", saved.ID, map[string]string{"to": "it@example.com, helpdesk@example.com"}, "an email address"},
		{"invalid from", saved.ID, map[string]string{"from": "deceptifeed"}, "from address"},
		{"server with a port", saved.ID, map[string]string{"server": "smtp.example.com:587"}, "without a port"},
		{"invalid port", saved.ID, map[string]string{"port": "0"}, "between 1 and 65535"},
		{"invalid security", saved.ID, map[string]string{"security": "other"}, "be saved: invalid"},
		{"password without a username", "", map[string]string{"name": "New", "username": ""}, "Enter a username"},
		{"new server with the saved password", saved.ID, map[string]string{"server": "mail.example.com", "password": ""}, "The mail server was changed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := submitNotification(s, tt.id, tt.changes)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("got status %d, want %d and %q: %s", w.Code, http.StatusBadRequest, tt.want, w.Body)
			}
		})
	}
	if n := s.cfg.Load().Notifications; len(n) != 1 || n[0].Name != saved.Name || n[0].Server != saved.Server {
		t.Errorf("the settings changed: %+v", n)
	}

	if w := submitNotification(s, "missing", nil); w.Code != http.StatusNotFound {
		t.Errorf("got status %d for a notification that doesn't exist, want %d", w.Code, http.StatusNotFound)
	}
}
