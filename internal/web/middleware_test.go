package web

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// TestAllowedIPs verifies that the threatfeed, the Atom reports, and the web
// pages each have their own access rules.
func TestAllowedIPs(t *testing.T) {
	s := newConfigServer(t)
	handler := s.newHandler(&threatfeed.Reporter{})

	// The addresses don't have a page or a report. The result is 403 if the IP
	// isn't allowed, and 404 if it is.
	const feed, reports, pages = "/taxii2/none", "/reports/none", "/none"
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

	changes := map[string]string{"allowedIPs": "203.0.113.5\r\n\r\n10.0.0.0/8\r\n", "atomAllowedIPs": "198.51.100.0/24"}
	if w := submitThreatFeed(s, changes); w.Code != http.StatusSeeOther {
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
		if w := submitThreatFeed(s, map[string]string{"enableAtom": tt.enableAtom}); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}
		w := httptest.NewRecorder()
		report(w, httptest.NewRequest(http.MethodGet, "/reports/weekly.xml", nil))
		if w.Code != tt.want {
			t.Errorf("enableAtom = %q: got status %d, want %d", tt.enableAtom, w.Code, tt.want)
		}
	}
}
