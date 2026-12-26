package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// submitThreatFeed sends the threat feed form. The given values replace the
// defaults.
func submitThreatFeed(s *webServer, changes map[string]string) *httptest.ResponseRecorder {
	form := url.Values{
		"expiryHours":  {"24"},
		"dailyTime":    {"06:30"},
		"weeklyDay":    {"Friday"},
		"weeklyTime":   {"07:45"},
		"port":         {"9000"},
		"databasePath": {filepath.Join(filepath.Dir(s.cfg.Load().FilePath), "new", "feed.csv")},
	}
	for name, value := range changes {
		form.Set(name, value)
	}

	r := httptest.NewRequest(http.MethodPost, "/config/threatfeed", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handleThreatFeedSubmit(w, r)
	return w
}

// TestChangeThreatFeed verifies that submitted settings are saved, and that
// other settings aren't changed.
func TestChangeThreatFeed(t *testing.T) {
	s := newConfigServer(t)
	if w := submitThreatFeed(s, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}

	saved, err := config.Load(s.cfg.Load().FilePath)
	if err != nil {
		t.Fatal(err)
	}
	feed := saved.ThreatFeed
	if feed.Port != 9000 || len(saved.Servers) != 2 {
		t.Errorf("other settings changed: port %d, %d honeypots", feed.Port, len(saved.Servers))
	}
	if feed.ExpiryHours != 24 {
		t.Errorf("got %d hours, want 24", feed.ExpiryHours)
	}
	if d := feed.Reporting.Daily; d.Hour != 6 || d.Minute != 30 {
		t.Errorf("got daily time %d:%d, want 6:30", d.Hour, d.Minute)
	}
	if wk := feed.Reporting.Weekly; wk.Weekday.String() != "Friday" || wk.Hour != 7 || wk.Minute != 45 {
		t.Errorf("got weekly time %s %d:%d, want Friday 7:45", wk.Weekday, wk.Hour, wk.Minute)
	}
}

// TestChangeThreatFeedErrors verifies that nothing is saved if there's a
// problem.
func TestChangeThreatFeedErrors(t *testing.T) {
	s := newConfigServer(t)
	path := s.cfg.Load().FilePath
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		changes map[string]string
	}{
		{"hours", map[string]string{"expiryHours": "-1"}},
		{"time", map[string]string{"dailyTime": "25:00"}},
		{"day", map[string]string{"weeklyDay": "Someday"}},
		{"no file", map[string]string{"databasePath": ""}},
		{"existing file", map[string]string{"databasePath": path}},
		{"not an exclude list", map[string]string{"excludeListPath": path}},
		{"no port", map[string]string{"port": ""}},
		{"honeypot port", map[string]string{"port": "8080"}},
		{"no private key", map[string]string{"enableTLS": "on", "certPath": path + ".crt"}},
		{"not a certificate", map[string]string{"enableTLS": "on", "certPath": path, "keyPath": path + ".key"}},
		{"same file", map[string]string{"databasePath": path + ".new", "historyPath": path + ".new"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := submitThreatFeed(s, tt.changes)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "form-error") {
				t.Errorf("got status %d without an error message", w.Code)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Error("the configuration file changed")
			}
		})
	}
}
