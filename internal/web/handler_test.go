package web

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

func TestTimeAgo(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{0, "just now"},
		{59 * time.Second, "just now"},
		{time.Minute, "1 min ago"},
		{59 * time.Minute, "59 min ago"},
		{time.Hour, "1 hr ago"},
		{23 * time.Hour, "23 hr ago"},
		{24 * time.Hour, "1 day ago"},
		{47 * time.Hour, "1 day ago"},
		{48 * time.Hour, "2 days ago"},
	}
	for _, tt := range tests {
		if got := timeAgo(tt.d); got != tt.want {
			t.Errorf("%v: got %q, want %q", tt.d, got, tt.want)
		}
	}
}

// TestAtomLinks verifies that the pages only link to the Atom reports if
// they're turned on.
func TestAtomLinks(t *testing.T) {
	s := newConfigServer(t)
	s.auth = &auth{}
	for _, enableAtom := range []string{"on", ""} {
		if w := submitThreatFeed(s, map[string]string{"enableAtom": enableAtom}); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}

		home, login := httptest.NewRecorder(), httptest.NewRecorder()
		s.handleHome(home, httptest.NewRequest(http.MethodGet, "/", nil))
		s.showLogin(login, "")
		for name, w := range map[string]*httptest.ResponseRecorder{"home": home, "login": login} {
			if got := strings.Contains(w.Body.String(), "/reports/weekly.xml"); got != (enableAtom != "") {
				t.Errorf("%s page with enableAtom = %q: got links = %t", name, enableAtom, got)
			}
		}
	}
}

// TestDocs verifies that the examples use the address of the site, and the
// token if there is one.
func TestDocs(t *testing.T) {
	s := newConfigServer(t)
	for _, required := range []string{"", "on"} {
		submitThreatFeed(s, map[string]string{"requireToken": required, "token": "ABC"})
		w := httptest.NewRecorder()
		s.handleDocs(w, httptest.NewRequest(http.MethodGet, "http://192.0.2.1:9000/docs", nil))

		first, last := `http://192.0.2.1:9000/plain"`, `last_seen_hours=24"`
		if required != "" {
			first, last = `http://192.0.2.1:9000/plain?token=ABC"`, `last_seen_hours=24&token=ABC"`
		}
		for _, want := range []string{first, last, "</html>"} {
			if !strings.Contains(w.Body.String(), want) {
				t.Errorf("token required = %q: the page doesn't have %s", required, want)
			}
		}
	}
}

// TestFeedIP verifies that the threat feed can be limited to a single IP.
func TestFeedIP(t *testing.T) {
	s := &webServer{db: threatfeed.NewDB(config.ThreatFeed{Enabled: true})}
	for _, ip := range []string{"203.0.113.5", "203.0.113.24", "2001:db8::24"} {
		s.db.Update(netip.MustParseAddr(ip))
	}

	tests := []struct {
		name  string
		query string
		code  int
		want  string
	}{
		{"no IP", "", http.StatusOK, "203.0.113.5\n203.0.113.24\n2001:db8::24\n"},
		{"match", "?ip=203.0.113.24", http.StatusOK, "203.0.113.24\n"},
		{"no match", "?ip=203.0.113.25", http.StatusOK, ""},
		{"IPv6", "?ip=2001:db8::24", http.StatusOK, "2001:db8::24\n"},
		{"IPv6 written another way", "?ip=2001:0DB8:0:0:0:0:0:24", http.StatusOK, "2001:db8::24\n"},
		{"IPv6 with escaped colons", "?ip=2001%3Adb8%3A%3A24", http.StatusOK, "2001:db8::24\n"},
		{"with another option", "?ip=203.0.113.24&last_seen_hours=1", http.StatusOK, "203.0.113.24\n"},
		{"incomplete IP", "?ip=203.0.113", http.StatusBadRequest, "invalid 'ip' value\n"},
		{"blank IP", "?ip=", http.StatusBadRequest, "invalid 'ip' value\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.handlePlain(w, httptest.NewRequest(http.MethodGet, "/plain"+tt.query, nil))
			if w.Code != tt.code || w.Body.String() != tt.want {
				t.Errorf("got status %d and %q, want %d and %q", w.Code, w.Body, tt.code, tt.want)
			}
		})
	}
}
