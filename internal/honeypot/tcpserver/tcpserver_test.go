package tcpserver

import (
	"bufio"
	"fmt"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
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
		Type:            config.TCP,
		Port:            uint16(port),
		Banner:          "Welcome\\n",
		LogInteractions: true,
		SessionTimeout:  5,
		Logger:          slog.New(slog.NewJSONHandler(monitor, nil)),
	}, monitor.Channel
}

// connect opens a connection to the honeypot and waits for its banner.
func connect(t *testing.T, srv *config.Server) net.Conn {
	t.Helper()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", srv.Port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	banner, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if banner != "Welcome\r\n" {
		t.Fatalf("banner = %q, want %q", banner, "Welcome\r\n")
	}
	return conn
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

	// The open connection must still be logged.
	fmt.Fprintln(conn, "hello")
	select {
	case entry := <-logs:
		if !strings.Contains(string(entry), "hello") {
			t.Errorf("log entry = %s, want it to contain %q", entry, "hello")
		}
	case <-time.After(5 * time.Second):
		t.Error("open connection was not logged")
	}

	// The honeypot must be able to start again on the same port.
	honeypot, err = Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()
	connect(t, srv)
}

func TestStartPortInUse(t *testing.T) {
	srv, _ := newTestServer(t)
	feed := threatfeed.NewDB(config.ThreatFeed{})

	honeypot, err := Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()

	if second, err := Start(srv, feed); err == nil {
		second.Close()
		t.Error("two honeypots started on the same port")
	}
}

// TestConnectionAlert verifies that connecting causes an alert, even if nothing
// is sent or logged.
func TestConnectionAlert(t *testing.T) {
	srv, _ := newTestServer(t)
	srv.LogConnections = false

	dir := t.TempDir()
	settings := config.ThreatFeed{Enabled: true, DatabasePath: filepath.Join(dir, "feed.csv")}
	settings.Reporting.HistoryPath = filepath.Join(dir, "reports.json")
	feed := threatfeed.NewDB(settings)
	feed.SetAlertRules([]config.AlertRule{{ID: "test", Type: config.AlertConnection, Enabled: true, QuietMinutes: 60}})
	reports := feed.Start(nil)

	honeypot, err := Start(srv, feed)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()
	connect(t, srv)

	deadline := time.Now().Add(5 * time.Second)
	for len(reports.Alerts()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	alerts := reports.Alerts()
	if len(alerts) != 1 || alerts[0].Data["honeypot"] != "TCP" || alerts[0].Data["port"] != srv.Port {
		t.Errorf("got alerts %+v, want one for port %d", alerts, srv.Port)
	}
}
