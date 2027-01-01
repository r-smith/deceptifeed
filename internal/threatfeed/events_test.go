package threatfeed

import (
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

func TestMatchesPattern(t *testing.T) {
	tests := []struct {
		pattern string
		value   string
		want    bool
	}{
		{"admin", "admin", true},
		{"admin", "ADMIN", true},
		{"Admin", "admin", true},
		{"admin", "admin2", false},
		{"admin", "", false},
		{"", "", true},
		{"", "admin", false},
		{"*", "", true},
		{"*", "anything", true},
		{"admin*", "administrator", true},
		{"admin*", "sysadmin", false},
		{"*admin", "sysadmin", true},
		{"*admin*", "sysadmin2", true},
		{"/wp-*/*.php", "/wp-content/a/b.php", true},
		{"/wp-*/*.php", "/wp-content.php", false},
		{"ab*ba", "aba", false},
		{"a*b*c", "a-c-b", false},
		{"a**c", "abc", true},
		{"[a-z]?", "b1", false},
	}
	for _, tt := range tests {
		if got := matchesPattern(tt.pattern, tt.value); got != tt.want {
			t.Errorf("matchesPattern(%q, %q) = %t, want %t", tt.pattern, tt.value, got, tt.want)
		}
	}
}

// TestSSHLoginAlerts verifies which logins cause an alert.
func TestSSHLoginAlerts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		excludePath := filepath.Join(t.TempDir(), "exclude.txt")
		if err := os.WriteFile(excludePath, []byte("203.0.113.5"), 0600); err != nil {
			t.Fatal(err)
		}
		settings := config.ThreatFeed{Enabled: true, ExcludeListPath: excludePath}
		rules := []config.AlertRule{
			{ID: "admin", Type: config.AlertSSHLogin, Enabled: true, QuietMinutes: 60, Usernames: []string{"root", "admin*"}},
			{ID: "password", Type: config.AlertSSHLogin, Enabled: true, QuietMinutes: 5, Passwords: []string{"planted"}},
			{ID: "both", Type: config.AlertSSHLogin, Enabled: true, QuietMinutes: 5, Usernames: []string{"backup"}, Passwords: []string{"*"}},
			{ID: "off", Type: config.AlertSSHLogin, QuietMinutes: 5},
			{ID: "hits", Type: config.AlertExcessiveHits, Enabled: true, Hits: 1, Minutes: 5, QuietMinutes: 5},
		}
		tdb := NewDB(settings)
		tdb.SetAlertRules(rules)
		lastMatch := make(map[alertKey]time.Time)

		// check compares the rules that a login caused an alert for.
		check := func(name string, login SSHLogin, want ...string) {
			t.Helper()
			tdb.checkEvent(login, lastMatch)
			var got []string
			for len(tdb.alertQueue) > 0 {
				got = append(got, (<-tdb.alertQueue).RuleID)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: got alerts %v, want %v", name, got, want)
			}
		}

		public, private := netip.MustParseAddr("203.0.113.1"), netip.MustParseAddr("192.168.1.10")
		admin := SSHLogin{IP: public, Username: "administrator", Password: "test", HasPassword: true}
		check("username", admin, "admin")
		check("same IP again", admin)
		check("other username", SSHLogin{IP: public, Username: "guest", Password: "test", HasPassword: true})
		check("password", SSHLogin{IP: public, Username: "guest", Password: "Planted", HasPassword: true}, "password")
		check("username and password", SSHLogin{IP: public, Username: "root", Password: "planted", HasPassword: true})
		check("private IP", SSHLogin{IP: private, Username: "root", Password: "planted", HasPassword: true}, "admin", "password")
		check("excluded IP", SSHLogin{IP: netip.MustParseAddr("203.0.113.5"), Username: "root"})

		// Logins with a key don't have a password.
		check("key", SSHLogin{IP: private, Username: "backup"})
		check("blank password", SSHLogin{IP: private, Username: "backup", HasPassword: true}, "both")

		// The quiet time starts over with each match.
		for range 3 {
			time.Sleep(50 * time.Minute)
			check("not quiet for long enough", admin)
		}
		time.Sleep(61 * time.Minute)
		check("quiet for long enough", admin, "admin")
	})
}

// TestConnectionAlert verifies which events cause a connection alert, and what's
// included in it.
func TestConnectionAlert(t *testing.T) {
	tdb := NewDB(config.ThreatFeed{Enabled: true})
	tdb.SetAlertRules([]config.AlertRule{
		{ID: "connection", Name: "Test", Type: config.AlertConnection, Enabled: true, QuietMinutes: 60},
		{ID: "login", Type: config.AlertSSHLogin, Enabled: true, QuietMinutes: 60},
	})
	lastMatch := make(map[alertKey]time.Time)
	ip := netip.MustParseAddr("192.168.1.10")

	tdb.checkEvent(SSHLogin{IP: ip, Port: 2222}, lastMatch)
	if alert := <-tdb.alertQueue; alert.RuleID != "login" || len(tdb.alertQueue) != 0 {
		t.Errorf("got alert %+v for a login", alert)
	}

	// Connecting to another honeypot doesn't cause another alert.
	tdb.checkEvent(Connection{IP: ip, Port: 8443, Type: config.HTTPS}, lastMatch)
	tdb.checkEvent(Connection{IP: ip, Port: 23, Type: config.TCP}, lastMatch)
	alert := <-tdb.alertQueue
	if alert.RuleID != "connection" || len(tdb.alertQueue) != 0 {
		t.Errorf("got alert %+v for a connection", alert)
	}
	msg, err := newAlertMessage(alert)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{msg.Text, msg.HTML} {
		if !strings.Contains(text, "Connected to: HTTPS on port 8443") || strings.Contains(text, "hits") {
			t.Errorf("the email is wrong: %s", text)
		}
	}
}

// TestHTTPRequestAlerts verifies which requests match a rule.
func TestHTTPRequestAlerts(t *testing.T) {
	request := HTTPRequest{
		Method:   "GET",
		Path:     "/wp-login.php",
		Query:    "a=1&b=2",
		Host:     "example.com:8080",
		Header:   http.Header{"User-Agent": {"Mozilla/5.0 sqlmap/1.9"}, "X-Test": {"one", "two"}},
		Username: "admin",
		Password: "secret",
		HasLogin: true,
	}
	noLogin := request
	noLogin.HasLogin = false

	tests := []struct {
		name    string
		request HTTPRequest
		matches []string // Each one is a target and a pattern.
		want    bool
	}{
		{"any request", request, nil, true},
		{"path", request, []string{"path=/wp-*"}, true},
		{"other path", request, []string{"path=/admin"}, false},
		{"either path", request, []string{"path=/admin", "path=/wp-*"}, true},
		{"path and user agent", request, []string{"path=/wp-*", "user-agent=*sqlmap*"}, true},
		{"path and other user agent", request, []string{"path=/wp-*", "user-agent=*nmap*"}, false},
		{"method, query, and host", request, []string{"Method=get", "query=*b=2", "HOST=example.com*"}, true},
		{"second value of a header", request, []string{"x-test=two"}, true},
		{"missing header", request, []string{"cookie=*"}, false},
		{"username and password", request, []string{"username=admin", "password=secret"}, true},
		{"other username", request, []string{"username=root"}, false},
		{"no login", noLogin, []string{"username=*"}, false},
	}
	for _, tt := range tests {
		rule := &config.AlertRule{Type: config.AlertHTTPRequest}
		for _, match := range tt.matches {
			target, pattern, _ := strings.Cut(match, "=")
			rule.Matches = append(rule.Matches, config.RequestMatch{Target: target, Pattern: pattern})
		}
		if got := tt.request.matches(rule); got != tt.want {
			t.Errorf("%s: got match = %t, want %t", tt.name, got, tt.want)
		}
	}
	if request.matches(&config.AlertRule{Type: config.AlertConnection}) {
		t.Error("a request matched a rule for connections")
	}

	// The password and the query aren't included in the alert.
	request.Path = "/<a>\n"
	request.Type = config.HTTPS
	request.Port = 443
	msg, err := newAlertMessage(request.alert(&config.AlertRule{}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg.Text, "Request: GET /<a>\ufffd\n") || !strings.Contains(msg.HTML, "Request: GET /&lt;a&gt;\ufffd<") {
		t.Errorf("the request is wrong: %s\n%s", msg.Text, msg.HTML)
	}
	for _, text := range []string{msg.Text, msg.HTML} {
		for _, want := range []string{"User agent: Mozilla/5.0 sqlmap/1.9", "Username: admin", "Honeypot: HTTPS on port 443"} {
			if !strings.Contains(text, want) {
				t.Errorf("the alert doesn't have %q: %s", want, text)
			}
		}
		if strings.Contains(text, "secret") || strings.Contains(text, "b=2") {
			t.Errorf("the alert has the password or the query: %s", text)
		}
	}
}

// TestAlertLimits verifies which IPs and honeypots can cause an alert.
func TestAlertLimits(t *testing.T) {
	excludePath := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(excludePath, []byte("192.168.1.5\n203.0.113.5"), 0600); err != nil {
		t.Fatal(err)
	}
	network, err := config.ParseNetwork("203.0.113.0/24")
	if err != nil {
		t.Fatal(err)
	}
	networks := []config.Network{network}

	tests := []struct {
		name string
		rule config.AlertRule
		ip   string
		want bool
	}{
		{"any IP", config.AlertRule{}, "198.51.100.1", true},
		{"private IP", config.AlertRule{FromPrivate: true}, "192.168.1.10", true},
		{"private IPv4-mapped IP", config.AlertRule{FromPrivate: true}, "::ffff:192.168.1.10", true},
		{"link-local IP with a zone", config.AlertRule{FromPrivate: true}, "fe80::1%eth0", true},
		{"public IP when private", config.AlertRule{FromPrivate: true}, "203.0.113.1", false},
		{"IP in the network", config.AlertRule{FromIPs: networks}, "203.0.113.1", true},
		{"IP outside the network", config.AlertRule{FromIPs: networks}, "192.168.1.10", false},
		{"private IP with both", config.AlertRule{FromPrivate: true, FromIPs: networks}, "192.168.1.10", true},
		{"ignored IP", config.AlertRule{IgnoreIPs: networks}, "203.0.113.1", false},
		{"IP that isn't ignored", config.AlertRule{IgnoreIPs: networks}, "198.51.100.1", true},
		{"ignored IP in the network", config.AlertRule{FromIPs: networks, IgnoreIPs: networks}, "203.0.113.1", false},
		{"excluded IP", config.AlertRule{FromPrivate: true}, "192.168.1.5", false},
		{"excluded IP when included", config.AlertRule{FromPrivate: true, IncludeExcluded: true}, "192.168.1.5", true},
		{"excluded IP outside the network", config.AlertRule{FromPrivate: true, IncludeExcluded: true}, "203.0.113.5", false},
		{"chosen honeypot", config.AlertRule{Honeypots: []uint16{22, 2222}}, "198.51.100.1", true},
		{"other honeypot", config.AlertRule{Honeypots: []uint16{22}}, "198.51.100.1", false},
	}
	for _, tt := range tests {
		tt.rule.Type = config.AlertSSHLogin
		tt.rule.Enabled = true
		tdb := NewDB(config.ThreatFeed{Enabled: true, ExcludeListPath: excludePath})
		tdb.SetAlertRules([]config.AlertRule{tt.rule})
		tdb.checkEvent(SSHLogin{IP: netip.MustParseAddr(tt.ip), Port: 2222}, make(map[alertKey]time.Time))
		if got := len(tdb.alertQueue) == 1; got != tt.want {
			t.Errorf("%s: got alert = %t, want %t", tt.name, got, tt.want)
		}
	}
}

// TestSSHLoginAlert verifies what's included in an alert, and that it's safe to
// show.
func TestSSHLoginAlert(t *testing.T) {
	login := SSHLogin{
		IP:          netip.MustParseAddr("203.0.113.1"),
		Port:        2222,
		Username:    "a<b>\x1b\n" + strings.Repeat("x", 500),
		Password:    "secret",
		HasPassword: true,
	}
	msg, err := newAlertMessage(login.alert(&config.AlertRule{Name: "Test"}))
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"text": msg.Text, "HTML": msg.HTML} {
		username := "a<b>\ufffd\ufffdxx"
		if name == "HTML" {
			username = "a&lt;b&gt;\ufffd\ufffdxx"
		}
		if !strings.Contains(text, "Username: "+username) || !strings.Contains(text, "x…") || !strings.Contains(text, "2222") {
			t.Errorf("the %s is wrong: %s", name, text)
		}
		if strings.Contains(text, "secret") || strings.Contains(text, "hits") {
			t.Errorf("the %s has something it shouldn't: %s", name, text)
		}
	}
}
