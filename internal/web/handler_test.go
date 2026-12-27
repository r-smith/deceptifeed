package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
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
