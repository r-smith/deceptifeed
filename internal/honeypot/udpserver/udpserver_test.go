package udpserver

import (
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
)

// newTestServer returns the config for a honeypot on an unused port. Log
// entries are sent to the returned channel.
func newTestServer(t *testing.T) (*config.Server, <-chan []byte) {
	t.Helper()

	// Find an unused port.
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	conn.Close()

	monitor := logmonitor.New()
	return &config.Server{
		Type:   config.UDP,
		Port:   uint16(port),
		Logger: slog.New(slog.NewJSONHandler(monitor, nil)),
	}, monitor.Channel
}

// send sends a packet to the honeypot.
func send(t *testing.T, srv *config.Server, data string) {
	t.Helper()

	conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", srv.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}
}

func TestStartAndStop(t *testing.T) {
	srv, logs := newTestServer(t)

	// The second pass checks that the honeypot can start again on the same
	// port.
	for _, data := range []string{"first", "second"} {
		honeypot, err := Start(srv)
		if err != nil {
			t.Fatal(err)
		}

		send(t, srv, data)
		select {
		case entry := <-logs:
			if !strings.Contains(string(entry), data) {
				t.Errorf("log entry = %s, want it to contain %q", entry, data)
			}
		case <-time.After(5 * time.Second):
			t.Error("packet was not logged")
		}

		if err := honeypot.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStartPortInUse(t *testing.T) {
	srv, _ := newTestServer(t)

	honeypot, err := Start(srv)
	if err != nil {
		t.Fatal(err)
	}
	defer honeypot.Close()

	if second, err := Start(srv); err == nil {
		second.Close()
		t.Error("two honeypots started on the same port")
	}
}
