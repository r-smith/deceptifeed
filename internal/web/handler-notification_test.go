package web

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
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
		"type":     "email",
		"to":       "it@example.com\r\n\r\nhelpdesk@example.com\r\n",
		"from":     "Deceptifeed <deceptifeed@example.com>",
		"server":   "smtp.example.com",
		"port":     "587",
		"security": "starttls",
		"username": "user",
		"password": "test-password",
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
	if added.ID == "" || !added.Enabled || added.Port != 587 || added.Password.Value != "test-password" ||
		!slices.Equal(added.To, []string{"it@example.com", "helpdesk@example.com"}) {
		t.Errorf("wrong settings after adding: %+v", added)
	}

	// The saved password isn't shown.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", added.ID)
	w := httptest.NewRecorder()
	s.handleNotification(w, r)
	if body := w.Body.String(); !strings.Contains(body, "</html>") || strings.Contains(body, "test-password") {
		t.Errorf("the page is incomplete or shows the password: %s", body)
	}

	// The ID and the saved password are kept.
	submitNotification(s, added.ID, map[string]string{"name": "Help desk", "enabled": "", "username": "user2", "password": ""})
	changed := s.cfg.Load().Notifications[0]
	if changed.ID != added.ID || changed.Name != "Help desk" || changed.Enabled || changed.Username != "user2" || changed.Password.Value != "test-password" {
		t.Errorf("wrong settings after changing: %+v", changed)
	}

	// The password is replaced, including for a new server.
	submitNotification(s, added.ID, map[string]string{"server": "192.0.2.25", "security": "none", "password": "new-password", "newPassword": "on"})
	if n := s.cfg.Load().Notifications[0]; n.Server != "192.0.2.25" || n.Password.Value != "new-password" {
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

// TestChangeNotificationType verifies the settings for Microsoft 365, and that
// switching keeps the ID and only the settings for the selected type.
func TestChangeNotificationType(t *testing.T) {
	s := newConfigServer(t)
	saved := addNotification(t, s)
	get := func() config.Notification { return s.cfg.Load().Notifications[0] }

	// The settings for a mail server are ignored, even if they're not valid.
	microsoft := map[string]string{"type": "microsoft365", "tenantID": "tenant", "clientID": "client", "clientSecret": " test-key ", "clientSecretExpires": "2028-11-23", "port": "0"}
	if w := submitNotification(s, saved.ID, microsoft); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	want := config.Notification{ID: saved.ID, Type: config.NotificationMicrosoft365, Name: saved.Name, Enabled: true, From: saved.From, To: saved.To,
		TenantID: "tenant", ClientID: "client", ClientSecret: config.Secret{Value: "test-key"}, ClientSecretExpires: "2028-11-23"}
	if got := get(); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}

	// The saved client secret isn't shown.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", saved.ID)
	page, configPage := httptest.NewRecorder(), httptest.NewRecorder()
	s.handleNotification(page, r)
	s.handleConfig(configPage, r)
	if body := page.Body.String(); !strings.Contains(body, "</html>") || !strings.Contains(body, `"microsoft365" selected`) || strings.Contains(body, "test-key") {
		t.Errorf("the page is incomplete or shows the client secret: %s", body)
	}
	if !strings.Contains(configPage.Body.String(), "Email (Microsoft 365)") {
		t.Error("the Config page doesn't show the type")
	}

	// It's kept unless there's a new one.
	submitNotification(s, saved.ID, map[string]string{"type": "microsoft365", "tenantID": "tenant2", "clientID": "client", "clientSecret": "other"})
	if got := get(); got.TenantID != "tenant2" || got.ClientSecret.Value != "test-key" {
		t.Errorf("got %+v, want a new tenant ID with the same client secret", got)
	}
	submitNotification(s, saved.ID, map[string]string{"type": "microsoft365", "tenantID": "tenant", "clientID": "client", "clientSecret": "other", "newClientSecret": "on"})
	if got := get(); got.ClientSecret.Value != "other" {
		t.Errorf("got client secret %q, want the new one", got.ClientSecret.Value)
	}

	// Switch back.
	submitNotification(s, saved.ID, nil)
	if got := get(); !reflect.DeepEqual(got, saved) {
		t.Errorf("got %+v after switching back, want %+v", got, saved)
	}
}

// TestChangeWebhook verifies the settings for a webhook.
func TestChangeWebhook(t *testing.T) {
	s := newConfigServer(t)
	get := func() config.Notification { return s.cfg.Load().Notifications[0] }

	ntfy := map[string]string{"type": "ntfy", "webhookURL": " https://ntfy.example.com/test-topic ", "token": "test-token"}
	if w := submitNotification(s, "", ntfy); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	saved := get()
	want := config.Notification{ID: saved.ID, Type: config.NotificationNtfy, Name: "IT team", Enabled: true,
		URL: config.Secret{Value: "https://ntfy.example.com/test-topic"}, Token: config.Secret{Value: "test-token"}}
	if !reflect.DeepEqual(saved, want) {
		t.Errorf("got %+v, want %+v", saved, want)
	}

	// The saved URL and access token aren't shown.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", saved.ID)
	page, configPage := httptest.NewRecorder(), httptest.NewRecorder()
	s.handleNotification(page, r)
	s.handleConfig(configPage, r)
	for _, body := range []string{page.Body.String(), configPage.Body.String()} {
		if !strings.Contains(body, "</html>") || strings.Contains(body, "test-topic") || strings.Contains(body, "test-token") {
			t.Errorf("the page is incomplete or shows the URL or access token: %s", body)
		}
	}
	if !strings.Contains(configPage.Body.String(), "ntfy.example.com") {
		t.Error("the Config page doesn't show the server")
	}

	// They're kept unless there are new ones.
	submitNotification(s, saved.ID, map[string]string{"type": "ntfy", "name": "Phone", "webhookURL": "", "token": ""})
	if got := get(); got.Name != "Phone" || got.URL != saved.URL || got.Token != saved.Token {
		t.Errorf("got %+v, want a new name with the same URL and access token", got)
	}
	submitNotification(s, saved.ID, map[string]string{"type": "ntfy", "webhookURL": "https://ntfy.example.com/other", "newWebhookURL": "on"})
	if got := get(); got.URL.Value != "https://ntfy.example.com/other" || got.Token != saved.Token {
		t.Errorf("got %+v, want a new URL with the same access token", got)
	}

	tests := []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"new server with the saved access token", map[string]string{"type": "ntfy", "webhookURL": "https://ntfy.sh/other", "newWebhookURL": "on"}, "The server was changed"},
		{"new service with the saved URL", map[string]string{"type": "slack"}, "The service was changed"},
		{"no URL", map[string]string{"type": "ntfy", "newWebhookURL": "on"}, "Enter a URL"},
		{"invalid URL", map[string]string{"type": "ntfy", "webhookURL": "ntfy.sh/test", "newWebhookURL": "on"}, "Enter a URL"},
	}
	before := get()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := submitNotification(s, saved.ID, tt.changes)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("got status %d, want %d and %q: %s", w.Code, http.StatusBadRequest, tt.want, w.Body)
			}
		})
	}
	if got := get(); !reflect.DeepEqual(got, before) {
		t.Errorf("the settings changed: %+v", got)
	}

	// The access token is only kept for ntfy.
	submitNotification(s, saved.ID, map[string]string{"type": "slack", "webhookURL": "https://hooks.example.com/a", "newWebhookURL": "on", "token": "a"})
	if got := get(); got.Type != config.NotificationSlack || got.Token.IsSet() {
		t.Errorf("got %+v, want Slack without an access token", got)
	}
}

// TestChangeHeaders verifies the HTTP headers for a webhook that uses JSON.
func TestChangeHeaders(t *testing.T) {
	s := newConfigServer(t)
	get := func() config.Notification { return s.cfg.Load().Notifications[0] }
	header := func(name, value string) config.Header {
		return config.Header{Name: name, Secret: config.Secret{Value: value}}
	}

	submitNotification(s, "", map[string]string{"type": "json", "webhookURL": "https://example.com/a", "headers": "X-Id: test-id\r\n\r\n Authorization :Bearer a:b \r\n"})
	saved := get()
	want := []config.Header{header("X-Id", "test-id"), header("Authorization", "Bearer a:b")}
	if saved.Type != config.NotificationJSON || !slices.Equal(saved.Headers, want) {
		t.Fatalf("got %+v, want headers %+v", saved, want)
	}

	// Only the names are shown.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetPathValue("id", saved.ID)
	w := httptest.NewRecorder()
	s.handleNotification(w, r)
	if body := w.Body.String(); !strings.Contains(body, "</html>") || !strings.Contains(body, "X-Id, Authorization") || strings.Contains(body, "test-id") {
		t.Errorf("the page is incomplete or shows the headers: %s", body)
	}

	// They're kept unless there are new ones.
	submitNotification(s, saved.ID, map[string]string{"type": "json", "webhookURL": "https://example.com/b", "newWebhookURL": "on"})
	if got := get(); got.URL.Value != "https://example.com/b" || !slices.Equal(got.Headers, want) {
		t.Errorf("got %+v, want a new URL with the same headers", got)
	}
	tests := []struct {
		name    string
		changes map[string]string
		want    string
	}{
		{"new server with the saved headers", map[string]string{"webhookURL": "https://example.org/b", "newWebhookURL": "on"}, "The server was changed"},
		{"no value", map[string]string{"headers": "X-Id:", "newHeaders": "on"}, "Enter one header per line"},
		{"no name", map[string]string{"headers": "test", "newHeaders": "on"}, "Enter one header per line"},
		{"invalid name", map[string]string{"headers": "X Id: test", "newHeaders": "on"}, "Enter one header per line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.changes["type"] = "json"
			w := submitNotification(s, saved.ID, tt.changes)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("got status %d, want %d and %q: %s", w.Code, http.StatusBadRequest, tt.want, w.Body)
			}
		})
	}
	if got := get(); !slices.Equal(got.Headers, want) {
		t.Errorf("the headers changed: %+v", got.Headers)
	}

	// They can be removed.
	submitNotification(s, saved.ID, map[string]string{"type": "json", "headers": "", "newHeaders": "on"})
	if got := get(); len(got.Headers) != 0 {
		t.Errorf("got headers %+v, want none", got.Headers)
	}
}

// TestNotificationError verifies that the Config page shows the last error, and
// that a test message with the saved settings updates it.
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
		form := url.Values{"enabled": {"on"}, "name": {saved.Name}, "type": {"email"}, "to": {strings.Join(saved.To, "\n")}, "from": {saved.From},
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
		{"unknown type", saved.ID, map[string]string{"type": "test"}, "be saved: invalid"},
		{"no tenant ID", saved.ID, map[string]string{"type": "microsoft365", "clientID": "a", "clientSecret": "b"}, "Enter the tenant ID"},
		{"no client ID", saved.ID, map[string]string{"type": "microsoft365", "tenantID": "a", "clientSecret": "b"}, "Enter the client ID"},
		{"invalid expiry date", saved.ID, map[string]string{"type": "microsoft365", "tenantID": "a", "clientID": "b", "clientSecret": "c", "clientSecretExpires": "11/23/2028"}, "The expiry date"},
		{"no client secret", saved.ID, map[string]string{"type": "microsoft365", "tenantID": "a", "clientID": "b"}, "Enter the client secret"},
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
