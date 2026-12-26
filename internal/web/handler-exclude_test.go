package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// TestChangeExcludeList verifies that a valid list is saved, and that nothing
// is saved if there's a problem.
func TestChangeExcludeList(t *testing.T) {
	dir := t.TempDir()
	s := &webServer{db: threatfeed.NewDB(config.ThreatFeed{
		Enabled:         true,
		DatabasePath:    filepath.Join(dir, "feed.csv"),
		ExcludeListPath: filepath.Join(dir, "exclude.txt"),
	})}
	submit := func(text string) *httptest.ResponseRecorder {
		form := url.Values{"text": {text}}
		r := httptest.NewRequest(http.MethodPost, "/config/exclude-list", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.handleExcludeListSubmit(w, r)
		return w
	}

	if w := submit("203.0.113.5\r\n198.51.100.0/24\r\n"); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}
	w := submit("203.0.113.5\r\nnope\r\n")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Problem on line 2") {
		t.Errorf("got status %d without the line number", w.Code)
	}

	const want = "203.0.113.5\n198.51.100.0/24\n"
	if got, err := s.db.ExcludeList(); err != nil || got != want {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}
