package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// TestAllowedIPs verifies that the threatfeed, the Atom reports, and the web
// pages each have their own access rules.
func TestAllowedIPs(t *testing.T) {
	s := newConfigServer(t)
	handler := s.newHandler(&threatfeed.Reporter{})

	// These addresses aren't found, because they don't exist or the Atom reports
	// are off. The result is 403 if the IP isn't allowed, and 404 if it is.
	const feed, reports, pages = "/taxii2/none", "/reports/weekly.xml", "/none"
	submitAtom(t, s, nil)
	check := func(ip string, path string, allowed bool) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = ip + ":50000"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		want := http.StatusForbidden
		if allowed {
			want = http.StatusNotFound
		}
		if w.Code != want {
			t.Errorf("%s from %s: got status %d, want %d", path, ip, w.Code, want)
		}
	}

	for _, path := range []string{feed, reports, pages} {
		check("192.168.1.20", path, true)
		check("203.0.113.5", path, false)
	}

	if w := submitThreatFeed(s, map[string]string{"allowedIPs": "203.0.113.5\r\n\r\n10.0.0.0/8\r\n"}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if w := submitAtom(t, s, map[string]string{"allowedIPs": "198.51.100.0/24"}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	tests := []struct {
		ip                   string
		feed, reports, pages bool
	}{
		{"203.0.113.5", true, false, false},
		{"10.1.2.3", true, false, true},
		{"198.51.100.7", false, true, false},
		{"192.168.1.20", false, false, true},
	}
	for _, tt := range tests {
		check(tt.ip, feed, tt.feed)
		check(tt.ip, reports, tt.reports)
		check(tt.ip, pages, tt.pages)
	}
}

// TestWebAllowedIPs verifies which IPs can open the web UI. Public IPs never can,
// even if they're in the configuration file.
func TestWebAllowedIPs(t *testing.T) {
	s := newConfigServer(t)
	s.auth = newAuth(filepath.Join(t.TempDir(), authFileName))
	handler := s.newHandler(&threatfeed.Reporter{})
	networks, err := parseNetworks("192.168.1.20\n203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	s.cfg.Load().ThreatFeed.WebAllowedIPs = networks

	allowed := map[string]bool{"192.168.1.20": true, "192.168.1.21": false, "203.0.113.5": false, "127.0.0.1": false}
	for ip, want := range allowed {
		for _, path := range []string{"/login", "/config", "/live-ws", "/none"} {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.RemoteAddr = ip + ":50000"
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if got := w.Code != http.StatusForbidden; got != want {
				t.Errorf("%s from %s: got status %d, want allowed to be %t", path, ip, w.Code, want)
			}
		}

		// The threat feed has its own list.
		r := httptest.NewRequest(http.MethodGet, "/taxii2/none", nil)
		r.RemoteAddr = ip + ":50000"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if isPublic := ip == "203.0.113.5"; (w.Code == http.StatusForbidden) != isPublic {
			t.Errorf("the threat feed from %s: got status %d", ip, w.Code)
		}
	}
}

// TestRequireAtom verifies that the Atom reports are hidden if they're turned
// off.
func TestRequireAtom(t *testing.T) {
	s := newConfigServer(t)
	report := s.requireAtom(func(w http.ResponseWriter, r *http.Request) {})

	tests := []struct {
		enableAtom string
		want       int
	}{
		{"on", http.StatusOK},
		{"", http.StatusNotFound},
	}
	for _, tt := range tests {
		if w := submitAtom(t, s, map[string]string{"enabled": tt.enableAtom}); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}
		w := httptest.NewRecorder()
		report(w, httptest.NewRequest(http.MethodGet, "/reports/weekly.xml", nil))
		if w.Code != tt.want {
			t.Errorf("enableAtom = %q: got status %d, want %d", tt.enableAtom, w.Code, tt.want)
		}
	}
}

// TestRequireToken verifies that the threatfeed and the Atom reports each need
// their own token.
func TestRequireToken(t *testing.T) {
	s := newConfigServer(t)
	s.auth = &auth{sessions: make(map[string]time.Time)}
	handler := s.newHandler(&threatfeed.Reporter{})
	get := func(path string, password string) int {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "192.168.1.20:50000"
		if password != "" {
			r.SetBasicAuth("anyone", password)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}

	changes := map[string]string{"requireToken": "on"}
	if w := submitThreatFeed(s, changes); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	if w := submitAtom(t, s, changes); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	feed := s.cfg.Load().ThreatFeed
	token, atomToken := feed.Token, feed.Reporting.Token
	if token == "" || atomToken == "" || token == atomToken {
		t.Fatalf("got tokens %q and %q", token, atomToken)
	}

	// The Atom reports are off, so the result is 404 if the token is accepted.
	const report = "/reports/weekly.xml"
	tests := []struct {
		path     string
		password string
		want     int
	}{
		{"/plain", "", http.StatusUnauthorized},
		{"/plain?token=", "", http.StatusUnauthorized},
		{"/plain?token=" + atomToken, "", http.StatusUnauthorized},
		{"/plain", atomToken, http.StatusUnauthorized},
		{"/plain?token=" + token, "", http.StatusOK},
		{"/plain", token, http.StatusOK},
		{"/taxii2/", "", http.StatusUnauthorized},
		{"/taxii2/", token, http.StatusOK},
		{report, "", http.StatusUnauthorized},
		{report, token, http.StatusUnauthorized},
		{report + "?token=" + atomToken, "", http.StatusNotFound},
		{report, atomToken, http.StatusNotFound},
	}
	for _, tt := range tests {
		if got := get(tt.path, tt.password); got != tt.want {
			t.Errorf("%s with password %q: got status %d, want %d", tt.path, tt.password, got, tt.want)
		}
	}

	// The allowed IPs still apply.
	changes["allowedIPs"] = "10.0.0.0/8"
	submitThreatFeed(s, changes)
	if got := get("/plain", token); got != http.StatusForbidden {
		t.Errorf("IP that isn't allowed: got status %d, want %d", got, http.StatusForbidden)
	}
}
