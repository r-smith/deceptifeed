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
