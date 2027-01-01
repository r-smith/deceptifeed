package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/honeypot"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/notify"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// newConfigServer returns a webServer that uses a configuration file with two
// disabled honeypots.
func newConfigServer(t *testing.T) *webServer {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.xml")
	const text = `<config>
  <threatFeed><port>9000</port></threatFeed>
  <honeypotServers>
    <server type="http"><port>8080</port><rules><include target="path">^/admin</include></rules></server>
    <server type="tcp"><port>2323</port><prompts><prompt log="user">login: </prompt></prompts></server>
  </honeypotServers>
</config>`
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	db := threatfeed.NewDB(cfg.ThreatFeed)
	s := &webServer{db: db, honeypots: honeypot.NewManager(db, logmonitor.New()), notifier: notify.New(nil)}
	t.Cleanup(s.honeypots.StopAll)
	s.cfg.Store(cfg)
	return s
}

// submitHoneypot sends the form for the honeypot on the given port.
func submitHoneypot(s *webServer, port string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/config/honeypot/"+port, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetPathValue("port", port)
	w := httptest.NewRecorder()
	s.handleHoneypotSubmit(w, r)
	return w
}

// TestChangeHoneypot verifies that submitted settings are saved, and that other
// honeypots aren't changed.
func TestChangeHoneypot(t *testing.T) {
	s := newConfigServer(t)
	w := submitHoneypot(s, "8080", url.Values{
		"port":            {"8081"},
		"logInteractions": {"on"},
		"sessionTimeout":  {""},
		"errorCode":       {"403"},
		"headers":         {"Server: nginx\r\n\r\nX-Test: a: b\r\n"},
		"includeTarget":   {"path", "", "method"},
		"includeNegate":   {"false", "false", "true"},
		"includePattern":  {"^/admin", "", "^GET$"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
	}

	saved, err := config.Load(s.cfg.Load().FilePath)
	if err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]*config.Config{"saved": saved, "current": s.cfg.Load()} {
		srv, err := findHoneypot(cfg, "8081")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !srv.LogInteractions || srv.LogConnections || srv.ErrorCode != 403 {
			t.Errorf("%s: wrong settings: %+v", name, srv)
		}
		if srv.SessionTimeout != config.DefaultSessionTimeoutHTTP {
			t.Errorf("%s: got timeout %d, want the default", name, srv.SessionTimeout)
		}
		if len(srv.Headers) != 2 || srv.CustomHeaders["X-Test"] != "a: b" {
			t.Errorf("%s: wrong headers: %q", name, srv.Headers)
		}
		if rules := srv.Rules.Include; len(rules) != 2 || rules[0].Pattern != "^/admin" || rules[0].Negate || !rules[1].Negate {
			t.Errorf("%s: wrong rules: %+v", name, rules)
		}
		if other, err := findHoneypot(cfg, "2323"); err != nil || len(other.Prompts) != 1 {
			t.Errorf("%s: the other honeypot changed", name)
		}
	}
}

// TestChangeHoneypotErrors verifies that problems are shown in the form and
// nothing is saved.
func TestChangeHoneypotErrors(t *testing.T) {
	tests := []struct {
		name string
		port string
		form url.Values
		want string
	}{
		{"no port", "8080", url.Values{}, "between 1 and 65535"},
		{"port too high", "8080", url.Values{"port": {"65536"}}, "between 1 and 65535"},
		{"threat feed port", "8080", url.Values{"port": {"9000"}}, "used by the threat feed"},
		{"another honeypot's port", "8080", url.Values{"port": {"2323"}}, "used by another honeypot"},
		{"timeout too high", "8080", url.Values{"port": {"8080"}, "sessionTimeout": {"61"}}, "between 1 and 60"},
		{"negative timeout", "2323", url.Values{"port": {"2323"}, "sessionTimeout": {"-1"}}, "between 0 and 60"},
		{"error code", "8080", url.Values{"port": {"8080"}, "errorCode": {"99"}}, "between 200 and 599"},
		{"header", "8080", url.Values{"port": {"8080"}, "headers": {"nginx"}}, "must be a name and a value"},
		{"rule without a pattern", "8080", url.Values{"port": {"8080"}, "excludeTarget": {"path"}, "excludeNegate": {"false"}, "excludePattern": {""}}, "needs something to check and a pattern"},
		{"rule with a bad pattern", "8080", url.Values{"port": {"8080"}, "includeTarget": {"path"}, "includeNegate": {"false"}, "includePattern": {"(a"}}, "valid regular expression"},
		{"no header name", "8080", url.Values{"port": {"8080"}, "useProxy": {"on"}, "proxy": {"header"}}, "Enter the name of the header"},
		{"invalid proxy IP", "8080", url.Values{"port": {"8080"}, "useProxy": {"on"}, "proxy": {"protocol"}, "proxyIPs": {"my-proxy"}}, "&#39;my-proxy&#39; isn&#39;t an IP address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newConfigServer(t)
			path := s.cfg.Load().FilePath
			before, _ := os.ReadFile(path)

			w := submitHoneypot(s, tt.port, tt.form)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.want) {
				t.Errorf("got status %d without %q", w.Code, tt.want)
			}
			if after, _ := os.ReadFile(path); string(after) != string(before) {
				t.Error("the file was changed")
			}
		})
	}

	if w := submitHoneypot(newConfigServer(t), "1234", url.Values{"port": {"1234"}}); w.Code != http.StatusNotFound {
		t.Errorf("got status %d for a honeypot that doesn't exist, want %d", w.Code, http.StatusNotFound)
	}
}

// TestChangeProxy verifies that only the settings for the selected type of proxy
// are saved.
func TestChangeProxy(t *testing.T) {
	s := newConfigServer(t)
	tests := []struct {
		useProxy string
		proxy    string
		protocol bool
		header   string
		ips      string
	}{
		{"on", "protocol", true, "", "192.168.1.10\n198.51.100.0/24"},
		{"on", "header", false, "X-Real-Ip", "192.168.1.10\n198.51.100.0/24"},
		{"", "header", false, "", ""},
	}
	for _, tt := range tests {
		form := url.Values{"port": {"8080"}, "useProxy": {tt.useProxy}, "proxy": {tt.proxy}, "sourceIpHeader": {"X-Real-IP"}, "proxyIPs": {"192.168.1.10\r\n198.51.100.7/24\r\n"}}
		if w := submitHoneypot(s, "8080", form); w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d: %s", w.Code, http.StatusSeeOther, w.Body)
		}
		srv, err := findHoneypot(s.cfg.Load(), "8080")
		if err != nil {
			t.Fatal(err)
		}
		if srv.UseProxyProtocol != tt.protocol || srv.SourceIPHeader != tt.header || formatNetworks(srv.ProxyIPs) != tt.ips {
			t.Errorf("%s: wrong settings: %+v", tt.proxy, srv)
		}

		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.SetPathValue("port", "8080")
		w := httptest.NewRecorder()
		s.handleHoneypot(w, r)
		if body := w.Body.String(); !strings.Contains(body, "</html>") || !strings.Contains(body, `"`+tt.proxy+`" selected`) || !strings.Contains(body, ">"+tt.ips+"</textarea>") {
			t.Errorf("%s: the page is incomplete or doesn't have the saved settings: %s", tt.proxy, body)
		}
	}
}

// TestChangeLogFile verifies that a honeypot only keeps its own log file while
// that's turned on.
func TestChangeLogFile(t *testing.T) {
	s := newConfigServer(t)
	other := filepath.Join(t.TempDir(), "other.log")
	for _, tt := range []struct{ ownLogFile, want string }{{"on", other}, {"", ""}} {
		w := submitHoneypot(s, "2323", url.Values{"port": {"2323"}, "ownLogFile": {tt.ownLogFile}, "logPath": {other}})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("got status %d, want %d", w.Code, http.StatusSeeOther)
		}
		saved, err := config.Read(s.cfg.Load().FilePath)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := findHoneypot(saved, "2323")
		if err != nil {
			t.Fatal(err)
		}
		if srv.LogPath != tt.want {
			t.Errorf("ownLogFile = %q: got log file %q, want %q", tt.ownLogFile, srv.LogPath, tt.want)
		}
	}
}

// TestChangeKeyFile verifies that an SSH honeypot only keeps its own key file
// while that's turned on.
func TestChangeKeyFile(t *testing.T) {
	for _, tt := range []struct{ ownKeyFiles, want string }{{"on", "my.key"}, {"", ""}} {
		form := url.Values{"port": {"2222"}, "ownKeyFiles": {tt.ownKeyFiles}, "keyPath": {"my.key"}}
		r := httptest.NewRequest(http.MethodPost, "/config/honeypot/2222", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		srv := config.Server{Type: config.SSH, KeyPath: "old.key"}
		if err := parseHoneypot(r, &srv); err != nil {
			t.Fatal(err)
		}
		if srv.KeyPath != tt.want {
			t.Errorf("ownKeyFiles = %q: got %q, want %q", tt.ownKeyFiles, srv.KeyPath, tt.want)
		}
	}
}

// TestChangeCertificate verifies that only the settings for the selected type of
// certificate are kept.
func TestChangeCertificate(t *testing.T) {
	tests := []struct {
		certType, domain      string
		wantDomain, cert, key string
		ok                    bool
	}{
		{certSelfSigned, "honeypot.example.com", "", "", "", true},
		{certLetsEncrypt, " Honeypot.Example.com ", "honeypot.example.com", "", "", true},
		{certFiles, "honeypot.example.com", "", "my.crt", "my.key", true},
		{certLetsEncrypt, "", "", "", "", false},
		{certLetsEncrypt, "https://honeypot.example.com", "https://honeypot.example.com", "", "", false},
	}
	for _, tt := range tests {
		form := url.Values{"port": {"8443"}, "certType": {tt.certType}, "domain": {tt.domain}, "certPath": {"my.crt"}, "keyPath": {"my.key"}}
		r := httptest.NewRequest(http.MethodPost, "/config/honeypot/8443", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		const acmeURL = "https://acme.example.com"
		srv := config.Server{Type: config.HTTPS, Domain: "old.example.com", ACMEURL: acmeURL, CertPath: "old.crt", KeyPath: "old.key"}
		if err := parseHoneypot(r, &srv); (err == nil) != tt.ok {
			t.Errorf("%s with domain %q: got error %v", tt.certType, tt.domain, err)
		}
		if srv.Domain != tt.wantDomain || srv.CertPath != tt.cert || srv.KeyPath != tt.key {
			t.Errorf("%s with domain %q: got %q, %q and %q, want %q, %q and %q", tt.certType, tt.domain, srv.Domain, srv.CertPath, srv.KeyPath, tt.wantDomain, tt.cert, tt.key)
		}
		if srv.ACMEURL != acmeURL {
			t.Errorf("%s with domain %q: the ACME URL was changed to %q", tt.certType, tt.domain, srv.ACMEURL)
		}
	}
}

// TestCertStates verifies that only enabled honeypots with a domain are waiting
// for a certificate.
func TestCertStates(t *testing.T) {
	cfg := &config.Config{Servers: []config.Server{
		{Type: config.HTTPS, Port: 8441, Enabled: true, Domain: "honeypot.example.com"},
		{Type: config.HTTPS, Port: 8442, Enabled: false, Domain: "honeypot.example.com"},
		{Type: config.HTTPS, Port: 8443, Enabled: true},
	}}
	requesting, problems := certStates(cfg)
	if !requesting[8441] || requesting[8442] || requesting[8443] {
		t.Errorf("got honeypots %v requesting a certificate, want only 8441", requesting)
	}
	if len(problems) != 0 {
		t.Errorf("got problems %v, want none", problems)
	}
}

// TestSSHVersionString verifies that SSH version strings are checked.
func TestSSHVersionString(t *testing.T) {
	for _, tt := range []struct {
		banner string
		valid  bool
	}{
		{"", true},
		{"SSH-2.0-OpenSSH_9.9", true},
		{" SSH-2.0-dropbear ", true},
		{"SSH-2.0-", false},
		{"OpenSSH_9.9", false},
		{"ssh-2.0-OpenSSH_9.9", false},
	} {
		form := url.Values{"port": {"22"}, "banner": {tt.banner}}
		r := httptest.NewRequest(http.MethodPost, "/config/honeypot/22", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		srv := config.Server{Type: config.SSH}
		if err := parseHoneypot(r, &srv); (err == nil) != tt.valid {
			t.Errorf("%q: got error %v, want valid = %v", tt.banner, err, tt.valid)
		}
		if want := strings.TrimSpace(tt.banner); srv.Banner != want {
			t.Errorf("%q: got banner %q, want %q", tt.banner, srv.Banner, want)
		}
	}
}

// TestCreatedFiles verifies that automatically created files are only listed once
// they exist.
func TestCreatedFiles(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{FilePath: filepath.Join(dir, "config.xml")}
	if err := os.Mkdir(filepath.Join(dir, "certs"), 0755); err != nil {
		t.Fatal(err)
	}
	cert := filepath.Join(dir, "certs", "honeypot-https-443.crt")
	key := filepath.Join(dir, "certs", "honeypot-https-443.key")
	srv := &config.Server{Type: config.HTTPS, Port: 443}

	if got := createdFiles(cfg, srv); got != "" {
		t.Errorf("got %q before the files exist", got)
	}
	if err := os.WriteFile(key, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if got, want := createdFiles(cfg, srv), cert+"\n"+key; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestChangePrompts verifies that TCP prompts are saved, and that line breaks
// are shown as \n in the form.
func TestChangePrompts(t *testing.T) {
	s := newConfigServer(t)
	w := submitHoneypot(s, "2323", url.Values{
		"port":       {"2323"},
		"promptText": {`\nUsername: `, "", "Password: "},
		"promptLog":  {"username", "", "none"},
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d, want %d", w.Code, http.StatusSeeOther)
	}
	srv, err := findHoneypot(s.cfg.Load(), "2323")
	if err != nil {
		t.Fatal(err)
	}
	want := []config.Prompt{{Text: `\nUsername: `, Log: "username"}, {Text: "Password: ", Log: "none"}}
	if !slices.Equal(srv.Prompts, want) {
		t.Errorf("got prompts %q, want %q", srv.Prompts, want)
	}

	w = httptest.NewRecorder()
	s.showHoneypot(w, httptest.NewRequest(http.MethodGet, "/", nil), config.Server{Type: config.TCP, Banner: "a\r\nb\nc"}, nil)
	if !strings.Contains(w.Body.String(), `value="a\nb\nc"`) {
		t.Error(`line breaks aren't shown as \n`)
	}
}

// TestAddAndDeleteHoneypot verifies a honeypot can be added and deleted.
func TestAddAndDeleteHoneypot(t *testing.T) {
	s := newConfigServer(t)
	send := func(handler http.HandlerFunc, target string, port string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetPathValue("port", port)
		w := httptest.NewRecorder()
		handler(w, r)
		return w
	}

	// Problems are shown in the form and nothing is added.
	for target, want := range map[string]int{
		"/config/honeypot/new?type=ssh":  http.StatusBadRequest,
		"/config/honeypot/new?type=nope": http.StatusNotFound,
	} {
		if w := send(s.handleNewHoneypotSubmit, target, "", url.Values{"port": {"2323"}}); w.Code != want {
			t.Errorf("%s: got status %d, want %d", target, w.Code, want)
		}
	}
	if got := len(s.cfg.Load().Servers); got != 2 {
		t.Fatalf("got %d honeypots, want 2", got)
	}

	if w := send(s.handleNewHoneypotSubmit, "/config/honeypot/new?type=ssh", "", url.Values{"port": {"2222"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d after adding, want %d", w.Code, http.StatusSeeOther)
	}
	if srv, err := findHoneypot(s.cfg.Load(), "2222"); err != nil || srv.Type != config.SSH {
		t.Error("the honeypot wasn't added")
	}

	if w := send(s.handleDeleteHoneypot, "/config/honeypot/2222/delete", "2222", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("got status %d after deleting, want %d", w.Code, http.StatusSeeOther)
	}
	if _, err := findHoneypot(s.cfg.Load(), "2222"); err == nil {
		t.Error("the honeypot wasn't deleted")
	}
	if got := len(s.cfg.Load().Servers); got != 2 {
		t.Errorf("got %d honeypots after deleting, want 2", got)
	}
	if w := send(s.handleDeleteHoneypot, "/config/honeypot/2222/delete", "2222", nil); w.Code != http.StatusNotFound {
		t.Errorf("got status %d after deleting again, want %d", w.Code, http.StatusNotFound)
	}
}
