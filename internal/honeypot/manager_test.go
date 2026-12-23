package honeypot

import (
	"fmt"
	"log/slog"
	"net"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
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
		Port:           uint16(l.Addr().(*net.TCPAddr).Port),
		SessionTimeout: 5,
		Logger:         slog.New(slog.DiscardHandler),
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

func TestManager(t *testing.T) {
	m := NewManager(threatfeed.NewDB(config.ThreatFeed{}))
	defer m.StopAll()

	// Start one honeypot of each type.
	servers := []config.Server{}
	for _, serverType := range []config.ServerType{config.HTTP, config.HTTPS, config.SSH, config.TCP, config.UDP} {
		srv := newTestServer(t, serverType)
		if err := m.Start(srv); err != nil {
			t.Fatalf("%s: %v", serverType, err)
		}
		if !isListening(srv) {
			t.Errorf("%s: honeypot is not listening after Start", serverType)
		}
		servers = append(servers, srv)
	}

	// Stop and restart each one. The others must keep running.
	for i, srv := range servers {
		if err := m.Stop(srv.Port); err != nil {
			t.Errorf("%s: %v", srv.Type, err)
		}
		for j, other := range servers {
			if want := i != j; isListening(other) != want {
				t.Errorf("%s: listening = %v after stopping %s", other.Type, !want, srv.Type)
			}
		}
		if err := m.Start(srv); err != nil {
			t.Errorf("%s: %v", srv.Type, err)
		}
	}

	m.StopAll()
	for _, srv := range servers {
		if isListening(srv) {
			t.Errorf("%s: honeypot is still listening after StopAll", srv.Type)
		}
	}
}

func TestManagerErrors(t *testing.T) {
	m := NewManager(threatfeed.NewDB(config.ThreatFeed{}))
	defer m.StopAll()

	srv := newTestServer(t, config.TCP)
	if err := m.Stop(srv.Port); err == nil {
		t.Error("stopped a honeypot that isn't running")
	}
	if err := m.Start(srv); err != nil {
		t.Fatal(err)
	}

	// A second honeypot must not replace the first, even if it's a different
	// type.
	srv.Type = config.UDP
	if err := m.Start(srv); err == nil {
		t.Error("started two honeypots on the same port")
	}
	srv.Type = config.TCP
	if err := m.Stop(srv.Port); err != nil {
		t.Error(err)
	}
	if isListening(srv) {
		t.Error("the first honeypot is still listening")
	}
}
