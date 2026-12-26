package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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

// TestDamagedPassword verifies a damaged password file doesn't allow logging in
// or setting a new password.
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
		if a.checkPassword("") {
			t.Errorf("%q: an empty password was accepted", data)
		}
	}
}

// submitLogin sends the login form and returns the response.
func submitLogin(s *webServer, password string) *httptest.ResponseRecorder {
	form := url.Values{"password": {password}}
	r := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.handleLoginSubmit(w, r)
	return w
}

// TestLogin verifies only the correct password logs in.
func TestLogin(t *testing.T) {
	a, err := newAuth(filepath.Join(t.TempDir(), authFileName))
	if err != nil {
		t.Fatal(err)
	}
	s := &webServer{cfg: &config.Config{}, auth: a}
	const password = "correct horse battery"

	// Nobody can log in before a password is set.
	if w := submitLogin(s, ""); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
		t.Error("logged in before a password was set")
	}

	if err := a.setup(password); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"", "wrong", password + " ", strings.ToUpper(password)} {
		if w := submitLogin(s, wrong); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
			t.Errorf("logged in with the wrong password %q", wrong)
		}
	}

	// The correct password returns a cookie that identifies the browser.
	w := submitLogin(s, password)
	cookies := w.Result().Cookies()
	if w.Code != http.StatusSeeOther || len(cookies) != 1 {
		t.Fatalf("got status %d and %d cookies, want %d and 1", w.Code, len(cookies), http.StatusSeeOther)
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	if s.isLoggedIn(r) {
		t.Error("logged in without a cookie")
	}
	r.AddCookie(cookies[0])
	if !s.isLoggedIn(r) {
		t.Error("not logged in with the cookie")
	}
}

// TestSessionExpires verifies login sessions end after sessionLength.
func TestSessionExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, err := newAuth(filepath.Join(t.TempDir(), authFileName))
		if err != nil {
			t.Fatal(err)
		}
		id := a.newSession()

		time.Sleep(sessionLength - time.Second)
		if !a.validSession(id) {
			t.Error("session expired early")
		}
		time.Sleep(time.Second)
		if a.validSession(id) {
			t.Error("session didn't expire")
		}

		// Expired sessions are removed when a new one starts.
		a.newSession()
		if len(a.sessions) != 1 {
			t.Errorf("got %d sessions, want 1", len(a.sessions))
		}
	})
}
