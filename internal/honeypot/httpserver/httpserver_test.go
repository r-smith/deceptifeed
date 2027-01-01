package httpserver

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// newTestServer returns the config for a honeypot on an unused port. Log
// entries are sent to the returned channel.
func newTestServer(t *testing.T, serverType config.ServerType) (*config.Server, <-chan []byte) {
	t.Helper()

	// Find an unused port.
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	monitor := logmonitor.New()
	return &config.Server{
		Type:            serverType,
		Port:            uint16(port),
		LogConnections:  true,
		LogInteractions: true,
		SessionTimeout:  5,
		Logger:          slog.New(slog.NewJSONHandler(monitor, nil)),
	}, monitor.Channel
}

// waitForLog waits for the next log entry and checks that it contains want.
func waitForLog(t *testing.T, logs <-chan []byte, want string) {
	t.Helper()

	select {
	case entry := <-logs:
		if !strings.Contains(string(entry), want) {
			t.Errorf("log entry = %s, want it to contain %q", entry, want)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("no log entry containing %q", want)
	}
}

// connect opens a connection to the honeypot and waits for it to be accepted.
func connect(t *testing.T, srv *config.Server, logs <-chan []byte) net.Conn {
	t.Helper()

	addr := fmt.Sprintf("127.0.0.1:%d", srv.Port)
	var conn net.Conn
	var err error
	if srv.Type == config.HTTPS {
		conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.Dial("tcp", addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	waitForLog(t, logs, `"connection"`)
	return conn
}

func TestStartAndStop(t *testing.T) {
	for _, serverType := range []config.ServerType{config.HTTP, config.HTTPS} {
		t.Run(serverType.String(), func(t *testing.T) {
			srv, logs := newTestServer(t, serverType)
			srv.HomePagePath = "." // Serve files from this folder.
			feed := threatfeed.NewDB(config.ThreatFeed{})

			honeypot, err := Start(srv, feed)
			if err != nil {
				t.Fatal(err)
			}

			// Stop the honeypot in the middle of a request.
			conn := connect(t, srv, logs)
			fmt.Fprint(conn, "GET /fs.go HTTP/1.1\r\n")
			if err := honeypot.Close(); err != nil {
				t.Fatal(err)
			}

			// New connections must be refused.
			if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", srv.Port)); err == nil {
				c.Close()
				t.Error("honeypot accepted a connection after it was stopped")
			}

			// The open request must still be answered and logged.
			fmt.Fprint(conn, "Host: localhost\r\n\r\n")
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}
			if !resp.Close {
				t.Error("connection was kept open after the honeypot was stopped")
			}
			waitForLog(t, logs, "/fs.go")

			// The honeypot must be able to start again on the same port.
			honeypot, err = Start(srv, feed)
			if err != nil {
				t.Fatal(err)
			}
			defer honeypot.Close()
			connect(t, srv, logs)
		})
	}
}

// TestDomain verifies that a saved certificate for the honeypot's domain is used.
func TestDomain(t *testing.T) {
	const domain = "honeypot.example.com"
	folder := t.TempDir()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		DNSNames:     []string{domain},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]*pem.Block{
		domain + ".crt": {Type: "CERTIFICATE", Bytes: der},
		domain + ".key": {Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)},
	} {
		if err := os.WriteFile(filepath.Join(folder, name), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}

	srv, logs := newTestServer(t, config.HTTPS)
	srv.Domain = domain
	srv.CertPath = filepath.Join(folder, "self-signed.crt")
	srv.KeyPath = filepath.Join(folder, "self-signed.key")
	honeypot, err := Start(srv, threatfeed.NewDB(config.ThreatFeed{}))
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()

	conn := connect(t, srv, logs).(*tls.Conn)
	if err := conn.ConnectionState().PeerCertificates[0].VerifyHostname(domain); err != nil {
		t.Error(err)
	}
}

func TestStartErrors(t *testing.T) {
	feed := threatfeed.NewDB(config.ThreatFeed{})

	t.Run("port in use", func(t *testing.T) {
		srv, _ := newTestServer(t, config.HTTP)
		honeypot, err := Start(srv, feed)
		if err != nil {
			t.Fatal(err)
		}
		defer honeypot.Close()

		if second, err := Start(srv, feed); err == nil {
			second.Close()
			t.Error("two honeypots started on the same port")
		}
	})

	t.Run("invalid certificate", func(t *testing.T) {
		srv, _ := newTestServer(t, config.HTTPS)
		dir := t.TempDir()
		srv.CertPath = filepath.Join(dir, "cert.pem")
		srv.KeyPath = filepath.Join(dir, "key.pem")
		for _, path := range []string{srv.CertPath, srv.KeyPath} {
			if err := os.WriteFile(path, []byte("not a certificate"), 0600); err != nil {
				t.Fatal(err)
			}
		}

		if honeypot, err := Start(srv, feed); err == nil {
			honeypot.Close()
			t.Error("honeypot started with an invalid certificate")
		}
	})
}

// TestLogThreatfeed verifies that log entries record whether the request was
// reported to the threatfeed.
func TestLogThreatfeed(t *testing.T) {
	srv, logs := newTestServer(t, config.HTTP)
	srv.LogConnections = false
	srv.ReportInteractions = true
	srv.SourceIPHeader = "X-Real-Ip"
	srv.Rules.Exclude = []config.Rule{{Target: "Path", Re: regexp.MustCompile("^/ignored$")}}

	honeypot, err := Start(srv, threatfeed.NewDB(config.ThreatFeed{Enabled: true}))
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()

	for path, want := range map[string]string{
		"/reported": `"threatfeed":true`,
		"/ignored":  `"threatfeed":false`,
	} {
		r, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", srv.Port, path), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("X-Real-Ip", "203.0.113.5")
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		waitForLog(t, logs, want)
	}
}

// TestProxyIPs verifies that the header is only used if it's from a proxy, and
// that other IPs in the header aren't reported to the threatfeed.
func TestProxyIPs(t *testing.T) {
	const client = "203.0.113.5"
	tests := []struct {
		name    string
		proxy   string
		header  string
		wantLog string
		want    bool
	}{
		{"no proxy IPs", "", client, `"source_ip":"203.0.113.5","proxy_ip":"127.0.0.1","proxy_parsed":true`, true},
		{"from a proxy", "127.0.0.0/8", client, `"source_ip":"203.0.113.5","proxy_ip":"127.0.0.1","proxy_parsed":true`, true},
		{"not from a proxy", "192.0.2.1", client, `"source_ip":"127.0.0.1","proxy_ip":"127.0.0.1","proxy_parsed":false,"proxy_error":"header X-Real-Ip from an IP that isn't a proxy"`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, logs := newTestServer(t, config.HTTP)
			srv.ReportConnections = true
			srv.SourceIPHeader = "X-Real-Ip"
			if tt.proxy != "" {
				network, err := config.ParseNetwork(tt.proxy)
				if err != nil {
					t.Fatal(err)
				}
				srv.ProxyIPs = []config.Network{network}
			}
			feed := threatfeed.NewDB(config.ThreatFeed{Enabled: true})
			honeypot, err := Start(srv, feed)
			if err != nil {
				t.Fatal(err)
			}
			defer honeypot.Close()

			conn := connect(t, srv, logs)
			fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: example.com\r\nX-Real-Ip: %s\r\n\r\n", tt.header)
			waitForLog(t, logs, tt.wantLog)
			if got := len(feed.Snapshot(threatfeed.Options{})) == 1; got != tt.want {
				t.Errorf("client is in the threat feed = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestAllRequestsHandled verifies that requests with unusual paths and methods
// are logged and reported like any other request.
func TestAllRequestsHandled(t *testing.T) {
	tests := []struct {
		request string
		wantLog string
	}{
		{"GET /a/../b", `"method":"GET","path":"/a/../b"`},
		{"GET //a", `"method":"GET","path":"//a"`},
		{"POST //a", `"method":"POST","path":"//a"`},
		{"GET http://example.com", `"method":"GET","path":""`},
		{"CONNECT example.com:443", `"method":"CONNECT","path":""`},
		{"OPTIONS *", `"method":"OPTIONS","path":"*"`},
	}

	for _, test := range tests {
		t.Run(test.request, func(t *testing.T) {
			srv, logs := newTestServer(t, config.HTTP)
			srv.ReportInteractions = true
			srv.SourceIPHeader = "X-Real-Ip"
			feed := threatfeed.NewDB(config.ThreatFeed{Enabled: true})

			honeypot, err := Start(srv, feed)
			if err != nil {
				t.Fatal(err)
			}
			defer honeypot.Close()

			conn := connect(t, srv, logs)
			fmt.Fprintf(conn, "%s HTTP/1.1\r\nHost: example.com\r\nX-Real-Ip: 203.0.113.5\r\n\r\n", test.request)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusNotFound)
			}
			waitForLog(t, logs, test.wantLog)
			if n := len(feed.Snapshot(threatfeed.Options{})); n != 1 {
				t.Errorf("threat feed has %d IPs, want 1", n)
			}
		})
	}
}

// TestHeaderLimit verifies that requests with large headers are only accepted
// up to the limit.
func TestHeaderLimit(t *testing.T) {
	tests := []struct {
		name string
		size int
		want int
	}{
		{"under the limit", maxHeaderBytes / 2, http.StatusNotFound},
		{"over the limit", maxHeaderBytes * 2, http.StatusRequestHeaderFieldsTooLarge},
	}

	for _, serverType := range []config.ServerType{config.HTTP, config.HTTPS} {
		srv, _ := newTestServer(t, serverType)
		honeypot, err := Start(srv, threatfeed.NewDB(config.ThreatFeed{}))
		if err != nil {
			t.Fatal(err)
		}
		defer honeypot.Close()

		client := &http.Client{Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}}
		for _, tt := range tests {
			t.Run(serverType.String()+" "+tt.name, func(t *testing.T) {
				r, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s://127.0.0.1:%d/a", serverType, srv.Port), nil)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("X-Test", strings.Repeat("a", tt.size))
				resp, err := client.Do(r)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != tt.want {
					t.Errorf("status = %d, want %d", resp.StatusCode, tt.want)
				}
			})
		}
	}
}

// TestErrorPage verifies that the custom error page is served for every path
// that isn't found.
func TestErrorPage(t *testing.T) {
	const page = "<html>Page not found</html>"
	pagePath := filepath.Join(t.TempDir(), "error.html")
	if err := os.WriteFile(pagePath, []byte(page), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		home      string
		errorPage string
		path      string
		want      string
	}{
		{"default home page", "", pagePath, "/missing", page},
		{"path ends in index.html", "", pagePath, "/missing/index.html", page},
		{"path has dots", "", pagePath, "/missing/../other", page},
		{"home page is a file", pagePath, pagePath, "/missing/../other", page},
		{"home page is a folder", ".", pagePath, "/missing/../other", page},
		{"no error page", "", "", "/missing", ""},
		{"error page doesn't exist", "", pagePath + ".missing", "/missing", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, logs := newTestServer(t, config.HTTP)
			srv.HomePagePath = tt.home
			srv.ErrorPagePath = tt.errorPage
			srv.ErrorCode = http.StatusForbidden
			honeypot, err := Start(srv, threatfeed.NewDB(config.ThreatFeed{}))
			if err != nil {
				t.Fatal(err)
			}
			defer honeypot.Close()

			conn := connect(t, srv, logs)
			fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", tt.path)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != srv.ErrorCode {
				t.Errorf("status = %d, want %d", resp.StatusCode, srv.ErrorCode)
			}
			if string(body) != tt.want {
				t.Errorf("body = %q, want %q", body, tt.want)
			}
		})
	}
}

// TestConnectionAlert verifies that a connection causes one alert, and which IP
// it has if the honeypot is behind a proxy.
func TestConnectionAlert(t *testing.T) {
	const direct, client = "127.0.0.1", "203.0.113.5"
	tests := []struct {
		name        string
		serverType  config.ServerType
		header      string
		sendRequest bool
		want        string
	}{
		{"request", config.HTTP, "", true, direct},
		{"no request", config.HTTP, "", false, direct},
		{"request through a proxy", config.HTTP, "X-Real-Ip", true, client},
		{"request without the header", config.HTTP, "X-Test", true, direct},
		{"no request behind a proxy", config.HTTP, "X-Real-Ip", false, direct},
		{"no request behind a proxy with HTTPS", config.HTTPS, "X-Real-Ip", false, direct},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, _ := newTestServer(t, tt.serverType)
			srv.LogConnections = false
			srv.SourceIPHeader = tt.header

			settings := config.ThreatFeed{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "feed.csv")}
			feed := threatfeed.NewDB(settings)
			feed.SetAlertRules([]config.AlertRule{{ID: "test", Type: config.AlertConnection, Enabled: true, QuietMinutes: 60}})
			reports := feed.Start(nil)

			honeypot, err := Start(srv, feed)
			if err != nil {
				t.Fatal(err)
			}
			defer honeypot.Close()
			conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", srv.Port))
			if err != nil {
				t.Fatal(err)
			}
			if tt.sendRequest {
				fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: test\r\nX-Real-Ip: %s\r\n\r\n", client)
				if _, err := conn.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
			}
			conn.Close()

			deadline := time.Now().Add(5 * time.Second)
			for len(reports.Alerts()) == 0 && time.Now().Before(deadline) {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond) // Leave time for a second alert.
			alerts := reports.Alerts()
			if len(alerts) != 1 || alerts[0].IP.String() != tt.want {
				t.Errorf("got alerts %+v, want one from %s", alerts, tt.want)
			}
		})
	}
}

// TestRequestAlert verifies that a request can cause an alert, even if the
// honeypot doesn't log it or report it to the threatfeed.
func TestRequestAlert(t *testing.T) {
	srv, _ := newTestServer(t, config.HTTP)
	srv.LogInteractions = false
	srv.SourceIPHeader = "X-Real-Ip"

	settings := config.ThreatFeed{Enabled: true, DatabasePath: filepath.Join(t.TempDir(), "feed.csv")}
	feed := threatfeed.NewDB(settings)
	feed.SetAlertRules([]config.AlertRule{{
		ID:           "test",
		Type:         config.AlertHTTPRequest,
		Enabled:      true,
		QuietMinutes: 60,
		Matches: []config.RequestMatch{
			{Target: "method", Pattern: "POST"},
			{Target: "path", Pattern: "/test*"},
			{Target: "query", Pattern: "a=1"},
			{Target: "host", Pattern: "example.com"},
			{Target: "x-test", Pattern: "yes"},
			{Target: "username", Pattern: "admin"},
			{Target: "password", Pattern: "secret"},
		},
	}})
	reports := feed.Start(nil)

	honeypot, err := Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()

	// The first request doesn't have the right password.
	for i, password := range []string{"other", "secret"} {
		r, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/test/%d?a=1", srv.Port, i), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "example.com"
		r.Header.Set("X-Real-Ip", "203.0.113.5")
		r.Header.Set("X-Test", "yes")
		r.SetBasicAuth("admin", password)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}

	deadline := time.Now().Add(5 * time.Second)
	for len(reports.Alerts()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	alerts := reports.Alerts()
	if len(alerts) != 1 || alerts[0].IP.String() != "203.0.113.5" || alerts[0].Data["path"] != "/test/1" || alerts[0].Data["port"] != srv.Port {
		t.Errorf("got alerts %+v, want one for /test/1", alerts)
	}
}
