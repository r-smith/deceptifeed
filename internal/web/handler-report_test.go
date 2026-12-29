package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// submitReport sends the form for the daily or weekly report's settings.
func submitReport(s *webServer, name string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("name", name)
	w := httptest.NewRecorder()
	s.handleReportSettingsSubmit(w, r)
	return w
}

// TestChangeReports verifies that each report has its own settings, and that
// they're shown on the Config page.
func TestChangeReports(t *testing.T) {
	s := newConfigServer(t)
	id := addNotification(t, s).ID

	if w := submitReport(s, "daily", url.Values{"time": {"06:30"}, "notify": {id, "deleted"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if w := submitReport(s, "weekly", url.Values{"day": {"Friday"}, "time": {"19:45"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}

	reporting := s.cfg.Load().ThreatFeed.Reporting
	if d := reporting.Daily; d.Hour != 6 || d.Minute != 30 || !slices.Equal(d.Notify, []string{id}) {
		t.Errorf("wrong daily settings: %+v", d)
	}
	if wk := reporting.Weekly; wk.Weekday != time.Friday || wk.Hour != 19 || wk.Minute != 45 || len(wk.Notify) != 0 {
		t.Errorf("wrong weekly settings: %+v", wk)
	}

	w := httptest.NewRecorder()
	s.handleConfig(w, httptest.NewRequest(http.MethodGet, "/config", nil))
	for _, want := range []string{"Every day at 6:30 AM", "Fridays at 7:45 PM", "IT team", "Nobody"} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the Config page doesn't have %q", want)
		}
	}
}

// TestChangeReportErrors verifies that nothing is saved if there's a problem.
func TestChangeReportErrors(t *testing.T) {
	s := newConfigServer(t)
	before := s.cfg.Load()

	tests := []struct {
		name   string
		report string
		form   url.Values
		code   int
	}{
		{"time", "daily", url.Values{"time": {"25:00"}}, http.StatusBadRequest},
		{"day", "weekly", url.Values{"time": {"09:00"}, "day": {"Someday"}}, http.StatusBadRequest},
		{"report", "monthly", url.Values{"time": {"09:00"}}, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if w := submitReport(s, tt.report, tt.form); w.Code != tt.code {
				t.Errorf("got status %d, want %d", w.Code, tt.code)
			}
		})
	}
	if s.cfg.Load() != before {
		t.Error("the settings changed")
	}
}
