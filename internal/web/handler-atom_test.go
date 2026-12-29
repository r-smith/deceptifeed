package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// submitAtom sends the form for the RSS settings.
func submitAtom(t *testing.T, s *webServer, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{}
	for name, value := range fields {
		form.Set(name, value)
	}
	r := httptest.NewRequest(http.MethodPost, "/config/rss", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handleAtomSubmit(w, r)
	return w
}

// TestChangeAtom verifies that the RSS settings are saved, shown on the page,
// and separate from the threat feed's settings.
func TestChangeAtom(t *testing.T) {
	s := newConfigServer(t)
	fields := map[string]string{"enabled": "on", "allowedIPs": "10.0.0.0/8\r\n", "requireToken": "on", "token": "ABC"}
	if w := submitAtom(t, s, fields); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if w := submitThreatFeed(s, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}

	feed := s.cfg.Load().ThreatFeed
	if r := feed.Reporting; !r.EnableAtom || len(r.AllowedIPs) != 1 || r.Token != "ABC" {
		t.Errorf("wrong settings: %+v", r)
	}
	if len(feed.AllowedIPs) != 0 || feed.Token != "" {
		t.Errorf("the threat feed's access changed: %+v", feed.Access)
	}

	w := httptest.NewRecorder()
	s.handleAtom(w, httptest.NewRequest(http.MethodGet, "/config/rss", nil))
	if body := w.Body.String(); !strings.Contains(body, "</html>") || !strings.Contains(body, "10.0.0.0/8") || !strings.Contains(body, "ABC") {
		t.Errorf("the page is incomplete or doesn't have the saved settings: %s", body)
	}

	// Nothing is saved if there's a problem.
	before := s.cfg.Load()
	if w := submitAtom(t, s, map[string]string{"allowedIPs": "office"}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "form-error") {
		t.Errorf("got status %d without an error message", w.Code)
	}
	if s.cfg.Load() != before {
		t.Error("the settings changed")
	}
}
