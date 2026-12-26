package honeypot

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// newTestServer returns the config for a honeypot on an unused port.
func newTestServer(t *testing.T, serverType config.ServerType) config.Server {
	t.Helper()

	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	return config.Server{
		Type:           serverType,
		Enabled:        true,
		Port:           uint16(l.Addr().(*net.TCPAddr).Port),
		SessionTimeout: 5,
	}
}

// newTestManager returns a Manager that stops its honeypots when the test ends.
func newTestManager(t *testing.T) *Manager {
	t.Helper()

	m := NewManager(threatfeed.NewDB(config.ThreatFeed{}), logmonitor.New())
	t.Cleanup(m.StopAll)
	return m
}

// apply applies the given settings and checks which honeypots are listening.
func apply(t *testing.T, m *Manager, servers []config.Server) {
	t.Helper()

	if err := m.Apply(servers); err != nil {
		t.Fatal(err)
	}
	for _, srv := range servers {
		if got := isListening(srv); got != srv.Enabled {
			t.Errorf("%s: listening = %v, want %v", srv.Type, got, srv.Enabled)
		}
	}
}

// isListening returns whether a honeypot is using its port.
func isListening(srv config.Server) bool {
	addr := fmt.Sprintf(":%d", srv.Port)
	if srv.Type == config.UDP {
		conn, err := net.ListenPacket("udp", addr)
		if err != nil {
			return true
		}
		conn.Close()
		return false
	}

	l, err := net.Listen("tcp", addr)
	if err != nil {
		return true
	}
	l.Close()
	return false
}

// TestApply verifies honeypots can be started, disabled, moved to another port,
// and removed.
func TestApply(t *testing.T) {
	for _, serverType := range []config.ServerType{config.HTTP, config.HTTPS, config.SSH, config.TCP, config.UDP} {
		t.Run(serverType.String(), func(t *testing.T) {
			m := newTestManager(t)
			srv := newTestServer(t, serverType)
			apply(t, m, []config.Server{srv})

			srv.Enabled = false
			apply(t, m, []config.Server{srv})

			srv.Enabled = true
			apply(t, m, []config.Server{srv})

			moved := srv
			moved.Port = newTestServer(t, serverType).Port
			apply(t, m, []config.Server{moved})
			if isListening(srv) {
				t.Error("still listening on the old port")
			}

			apply(t, m, nil)
			if isListening(moved) {
				t.Error("still listening after it was removed")
			}
		})
	}
}

// TestApplyKeepsUnchanged verifies that only honeypots with new settings are
// restarted.
func TestApplyKeepsUnchanged(t *testing.T) {
	m := newTestManager(t)
	changed := newTestServer(t, config.TCP)
	unchanged := newTestServer(t, config.TCP)
	unchanged.Prompts = []config.Prompt{{Text: "\\nlogin: "}}
	apply(t, m, []config.Server{changed, unchanged})
	before := [...]io.Closer{m.running[changed.Port].Closer, m.running[unchanged.Port].Closer}

	changed.Banner = "hello"
	apply(t, m, []config.Server{changed, unchanged})
	if m.running[changed.Port].Closer == before[0] {
		t.Error("the changed honeypot wasn't restarted")
	}
	if m.running[unchanged.Port].Closer != before[1] {
		t.Error("the unchanged honeypot was restarted")
	}
}

// TestApplyError verifies that a honeypot that can't start doesn't affect the
// others.
func TestApplyError(t *testing.T) {
	m := newTestManager(t)
	good := newTestServer(t, config.TCP)
	bad := newTestServer(t, config.TCP)

	// Use the port so the honeypot can't.
	l, err := net.Listen("tcp", fmt.Sprintf(":%d", bad.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if err := m.Apply([]config.Server{bad, good}); err == nil {
		t.Error("got no error for a port that's in use")
	}
	if !isListening(good) || m.Count() != 1 {
		t.Errorf("got %d running honeypots, want 1", m.Count())
	}

	// It starts the next time, once the port is free.
	l.Close()
	apply(t, m, []config.Server{bad, good})
}

// TestApplyLogPath verifies a honeypot logs to its new file after the log path
// changes.
func TestApplyLogPath(t *testing.T) {
	m := newTestManager(t)
	srv := newTestServer(t, config.TCP)
	srv.LogConnections = true

	for _, name := range []string{"first.log", "second.log"} {
		srv.LogPath = filepath.Join(t.TempDir(), name)
		apply(t, m, []config.Server{srv})
		data, err := os.ReadFile(srv.LogPath)
		for range 100 {
			if len(data) > 0 {
				break
			}
			conn, dialErr := net.Dial("tcp", fmt.Sprintf("localhost:%d", srv.Port))
			if dialErr != nil {
				t.Fatal(dialErr)
			}
			conn.Close()
			time.Sleep(10 * time.Millisecond)
			data, err = os.ReadFile(srv.LogPath)
		}
		if err != nil || len(data) == 0 {
			t.Errorf("nothing was logged to %s", name)
		}
	}
	m.StopAll()
}
