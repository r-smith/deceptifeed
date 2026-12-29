package sshserver

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
	"golang.org/x/crypto/ssh"
)

// newTestServer returns the config for a honeypot on an unused port. Log
// entries are sent to the returned channel.
func newTestServer(t *testing.T) (*config.Server, <-chan []byte) {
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
		Type:            config.SSH,
		Port:            uint16(port),
		LogInteractions: true,
		SessionTimeout:  5,
		Logger:          slog.New(slog.NewJSONHandler(monitor, nil)),
	}, monitor.Channel
}

// clientConn is a connection that reads through a buffer.
type clientConn struct {
	net.Conn
	r *bufio.Reader
}

func (c clientConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// connect opens a connection to the honeypot and waits for it to respond.
func connect(t *testing.T, srv *config.Server) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", srv.Port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	// Peek so the response is still available to the SSH client.
	r := bufio.NewReader(conn)
	if got, err := r.Peek(8); err != nil || string(got) != "SSH-2.0-" {
		t.Fatalf("response = %q (%v), want an SSH server", got, err)
	}
	return clientConn{conn, r}
}

func TestStartAndStop(t *testing.T) {
	srv, logs := newTestServer(t)
	feed := threatfeed.NewDB(config.ThreatFeed{})

	honeypot, err := Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}

	// Stop the honeypot while a client is connected.
	conn := connect(t, srv)
	if err := honeypot.Close(); err != nil {
		t.Fatal(err)
	}

	// New connections must be refused.
	if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", srv.Port)); err == nil {
		c.Close()
		t.Error("honeypot accepted a connection after it was stopped")
	}

	// A login attempt on the open connection must still be logged.
	go ssh.NewClientConn(conn, "", &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})
	select {
	case entry := <-logs:
		if !strings.Contains(string(entry), "hunter2") {
			t.Errorf("log entry = %s, want it to contain %q", entry, "hunter2")
		}
	case <-time.After(5 * time.Second):
		t.Error("login attempt was not logged")
	}

	// The honeypot must be able to start again on the same port.
	honeypot, err = Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()
	connect(t, srv)
}

// TestLoginAlert verifies that a login can cause an alert, even if the honeypot
// doesn't log it or report it to the threatfeed.
func TestLoginAlert(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.LogInteractions = false

	dir := t.TempDir()
	settings := config.ThreatFeed{Enabled: true, DatabasePath: filepath.Join(dir, "feed.csv")}
	settings.Reporting.HistoryPath = filepath.Join(dir, "reports.json")
	rules := []config.AlertRule{{
		ID:           "test",
		Type:         config.AlertSSHLogin,
		Enabled:      true,
		QuietMinutes: 60,
		Usernames:    []string{"root"},
		Passwords:    []string{"hunter*"},
	}}
	feed := threatfeed.NewDB(settings)
	feed.SetAlertRules(rules)
	reports := feed.Start(nil)

	honeypot, err := Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()
	go ssh.NewClientConn(connect(t, srv), "", &ssh.ClientConfig{
		User:            "root",
		Auth:            []ssh.AuthMethod{ssh.Password("hunter2")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	})

	deadline := time.Now().Add(5 * time.Second)
	for len(reports.Alerts()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	alerts := reports.Alerts()
	if len(alerts) != 1 || alerts[0].Data["username"] != "root" || alerts[0].Data["port"] != srv.Port {
		t.Errorf("got alerts %+v, want one for root on port %d", alerts, srv.Port)
	}
}

func TestStartErrors(t *testing.T) {
	feed := threatfeed.NewDB(config.ThreatFeed{})

	t.Run("port in use", func(t *testing.T) {
		srv, _ := newTestServer(t)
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

	t.Run("invalid key", func(t *testing.T) {
		srv, _ := newTestServer(t)
		srv.KeyPath = filepath.Join(t.TempDir(), "ssh.key")
		if err := os.WriteFile(srv.KeyPath, []byte("not a key"), 0600); err != nil {
			t.Fatal(err)
		}

		if honeypot, err := Start(srv, feed); err == nil {
			honeypot.Close()
			t.Error("honeypot started with an invalid key")
		}
	})
}
