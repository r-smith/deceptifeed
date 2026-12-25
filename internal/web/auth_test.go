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

// submitSetup sends the setup form and returns the response.
func submitSetup(s *webServer, password string, confirm string) *httptest.ResponseRecorder {
	form := url.Values{"password": {password}, "confirm": {confirm}}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handleSetupSubmit(w, r)
	return w
}

// TestSetup verifies the first password can only be set once.
func TestSetup(t *testing.T) {
	path := filepath.Join(t.TempDir(), authFileName)
	a, err := newAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &webServer{cfg: &config.Config{}, auth: a}
	const password = "correct horse battery"

	rejected := []struct {
		name     string
		password string
		confirm  string
	}{
		{"no password", "", ""},
		{"short password", "short", "short"},
		{"passwords don't match", password, password + "!"},
	}
	for _, tt := range rejected {
		t.Run(tt.name, func(t *testing.T) {
			if w := submitSetup(s, tt.password, tt.confirm); w.Code != http.StatusBadRequest {
				t.Errorf("got status %d, want %d", w.Code, http.StatusBadRequest)
			}
			if _, err := os.Stat(path); err == nil {
				t.Error("password was saved")
			}
		})
	}

	if w := submitSetup(s, password, password); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d", w.Code, http.StatusSeeOther)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(saved), password) {
		t.Error("the password was saved as plain text")
	}

	// Setup can't be used again.
	submitSetup(s, "a different password", "a different password")
	if after, _ := os.ReadFile(path); string(after) != string(saved) {
		t.Error("the password was replaced")
	}

	// After a restart, the password is loaded and setup is still unavailable.
	a, err = newAuth(path)
	if err != nil {
		t.Fatal(err)
	}
	if a.canSetup() {
		t.Error("setup is still available after a restart")
	}
}

// TestDamagedPassword verifies a damaged password file doesn't allow a new
// password to be set.
func TestDamagedPassword(t *testing.T) {
	for _, data := range []string{"", "{}", "not json"} {
		path := filepath.Join(t.TempDir(), authFileName)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		a, err := newAuth(path)
		if err == nil {
			t.Errorf("%q: got no error", data)
		}
		if a.canSetup() {
			t.Errorf("%q: setup is available", data)
		}
	}
}
