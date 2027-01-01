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
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/honeypot"
	"github.com/r-smith/deceptifeed/internal/notify"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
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
	a := newAuth(path)
	s := &webServer{auth: a}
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
	a = newAuth(path)
	if a.canSetup() {
		t.Error("setup is still available after a restart")
	}
}

// TestDamagedPassword verifies a damaged password file doesn't allow logging in
// or setting a new password.
func TestDamagedPassword(t *testing.T) {
	synctest.Test(t, testDamagedPassword)
}

func testDamagedPassword(t *testing.T) {
	for _, data := range []string{"", "{}", "not json"} {
		path := filepath.Join(t.TempDir(), authFileName)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		a := newAuth(path)
		if a.loadErr == nil {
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

// TestLoginLog verifies that logins and wrong passwords are logged with only the
// IP address.
func TestLoginLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuth(filepath.Join(t.TempDir(), authFileName))
		s := &webServer{auth: a, db: threatfeed.NewDB(config.ThreatFeed{})}
		s.cfg.Store(&config.Config{})
		const password = "correct horse battery"
		if err := a.setup(password); err != nil {
			t.Fatal(err)
		}

		submitLogin(s, "wrong")
		if got, want := console.History()[0].Message, "Wrong web UI password entered from 192.0.2.1"; got != want {
			t.Errorf("got %q after a wrong password, want %q", got, want)
		}
		submitLogin(s, password)
		if got, want := console.History()[0].Message, "Web UI login from 192.0.2.1"; got != want {
			t.Errorf("got %q after logging in, want %q", got, want)
		}
	})
}

// TestChangePassword verifies that the password can be changed, and that it logs
// out all other browsers.
func TestChangePassword(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		path := filepath.Join(t.TempDir(), authFileName)
		s := &webServer{auth: newAuth(path), db: threatfeed.NewDB(config.ThreatFeed{})}
		s.cfg.Store(&config.Config{})
		const before, after = "correct horse battery", "a different password"
		if err := s.auth.setup(before); err != nil {
			t.Fatal(err)
		}
		session, other := s.auth.newSession(), s.auth.newSession()

		submit := func(current string, password string, confirm string) *httptest.ResponseRecorder {
			form := url.Values{"current": {current}, "password": {password}, "confirm": {confirm}}
			r := httptest.NewRequest(http.MethodPost, "/config/password", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
			w := httptest.NewRecorder()
			s.handlePasswordSubmit(w, r)
			return w
		}

		// Nothing changes if there's a problem.
		for _, tt := range [][3]string{{"wrong", after, after}, {"", after, after}, {before, "short", "short"}, {before, after, before}} {
			w := submit(tt[0], tt[1], tt[2])
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "form-error") {
				t.Errorf("%q: got status %d without an error message", tt, w.Code)
			}
		}
		if !s.auth.checkPassword(before) || !s.auth.validSession(session) || !s.auth.validSession(other) {
			t.Error("the password changed or a browser was logged out after an error")
		}

		// This browser gets a new session. The old ones are ended.
		w := submit(before, after, after)
		cookies := w.Result().Cookies()
		if w.Code != http.StatusSeeOther || len(cookies) != 1 || !s.auth.validSession(cookies[0].Value) {
			t.Fatalf("got status %d and cookies %v, want %d and a new session", w.Code, cookies, http.StatusSeeOther)
		}
		if s.auth.validSession(session) || s.auth.validSession(other) {
			t.Error("the old sessions still work")
		}

		// Only the new password works, also after a restart.
		for _, a := range []*auth{s.auth, newAuth(path)} {
			if a.checkPassword(before) || !a.checkPassword(after) {
				t.Error("the new password wasn't saved")
			}
		}
	})
}

// TestLogin verifies only the correct password logs in.
func TestLogin(t *testing.T) {
	synctest.Test(t, testLogin)
}

func testLogin(t *testing.T) {
	a := newAuth(filepath.Join(t.TempDir(), authFileName))
	s := &webServer{auth: a, db: threatfeed.NewDB(config.ThreatFeed{})}
	s.cfg.Store(&config.Config{})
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

// TestWrongPasswordDelay verifies only wrong passwords are slowed down.
func TestWrongPasswordDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const password = "correct horse battery"
		a := newAuth(filepath.Join(t.TempDir(), authFileName))
		if err := a.setup(password); err != nil {
			t.Fatal(err)
		}

		start := time.Now()
		a.checkPassword("wrong")
		if got := time.Since(start); got != wrongPasswordDelay {
			t.Errorf("wrong password took %v, want %v", got, wrongPasswordDelay)
		}

		start = time.Now()
		a.checkPassword(password)
		if got := time.Since(start); got != 0 {
			t.Errorf("correct password was delayed by %v", got)
		}
	})
}

// TestSessionExpires verifies login sessions end after sessionLength.
func TestSessionExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newAuth(filepath.Join(t.TempDir(), authFileName))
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

// TestRequireLogin verifies the web UI needs a login and the feeds don't.
func TestRequireLogin(t *testing.T) {
	s := &webServer{
		db:        threatfeed.NewDB(config.ThreatFeed{}),
		auth:      newAuth(filepath.Join(t.TempDir(), authFileName)),
		honeypots: honeypot.NewManager(nil, nil),
		notifier:  notify.New(nil),
	}
	s.cfg.Store(&config.Config{})
	handler := s.newHandler(nil)
	session := &http.Cookie{Name: sessionCookie, Value: s.auth.newSession()}

	// get requests a page and returns the status code and redirect location.
	get := func(path string, cookie *http.Cookie) (int, string) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.RemoteAddr = "127.0.0.1:50000"
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code, w.Header().Get("Location")
	}

	for _, path := range []string{"/", "/webfeed", "/logs", "/logs/http", "/logs/http/ip", "/logs/console", "/logs/feed", "/reports", "/reports/daily", "/reports/alerts", "/reports/daily/20261226T0900Z", "/live", "/live-ws", "/docs", "/config", "/config/exclude-list", "/config/threatfeed", "/config/password", "/config/honeypot/22", "/config/honeypot/new?type=ssh"} {
		if code, location := get(path, nil); code != http.StatusSeeOther || !strings.HasPrefix(location, "/login") {
			t.Errorf("%s: got status %d without a login, want a redirect to /login", path, code)
		}
	}
	for _, path := range []string{"/", "/webfeed", "/logs", "/logs/console", "/logs/feed", "/live", "/docs", "/config"} {
		if code, _ := get(path, session); code != http.StatusOK {
			t.Errorf("%s: got status %d when logged in, want %d", path, code, http.StatusOK)
		}
	}
	for _, path := range []string{"/plain", "/text", "/csv", "/json", "/stix", "/taxii2/", "/css/style.css", "/favicon.svg"} {
		if code, location := get(path, nil); location != "" {
			t.Errorf("%s: got status %d and a redirect to %s, want no login", path, code, location)
		}
	}

	// Logging out ends the session.
	r := httptest.NewRequest(http.MethodPost, "/logout", nil)
	r.RemoteAddr = "127.0.0.1:50000"
	r.AddCookie(session)
	handler.ServeHTTP(httptest.NewRecorder(), r)
	if code, _ := get("/", session); code != http.StatusSeeOther {
		t.Errorf("got status %d after logging out, want %d", code, http.StatusSeeOther)
	}
}

// TestNextPage verifies that logging in returns to the page that was being
// opened, but never to another site.
func TestNextPage(t *testing.T) {
	s := &webServer{auth: newAuth(filepath.Join(t.TempDir(), authFileName))}
	login := s.requireLogin(func(http.ResponseWriter, *http.Request) {})

	for _, page := range []string{"/", "/config", "/reports/hourly?time=20261226T1100Z", "/reports/alerts?ip=2001:db8::1&time=20261226T1000Z"} {
		w := httptest.NewRecorder()
		login(w, httptest.NewRequest(http.MethodGet, page, nil))
		address := w.Header().Get("Location")
		if got := nextPage(httptest.NewRequest(http.MethodPost, address, nil)); got != page {
			t.Errorf("%s: got %s after logging in with %s", page, got, address)
		}
	}

	for _, next := range []string{"", "config", "http://example.com/", "//example.com/", "///example.com/", "/%2Fexample.com/", "/\\example.com/", "\\\\example.com/", "/\t/example.com/", "javascript:alert(1)"} {
		r := httptest.NewRequest(http.MethodPost, "/login?next="+url.QueryEscape(next), nil)
		w := httptest.NewRecorder()
		http.Redirect(w, r, nextPage(r), http.StatusSeeOther)
		location := w.Header().Get("Location")
		if !strings.HasPrefix(location, "/") || strings.HasPrefix(location, "//") || strings.Contains(location, "\\") {
			t.Errorf("%q: got a redirect to %q", next, location)
		}
	}
}
