package web

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// freePort returns a port that isn't in use.
func freePort(t *testing.T) uint16 {
	t.Helper()
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

// TestChangeListener verifies that the port and HTTPS can be changed while the
// server is running.
func TestChangeListener(t *testing.T) {
	dir := t.TempDir()
	feed := config.ThreatFeed{
		Port:     freePort(t),
		CertPath: filepath.Join(dir, "test.crt"),
		KeyPath:  filepath.Join(dir, "test.key"),
	}
	s := &webServer{
		handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }),
		failed:  make(chan struct{}),
	}
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	get := func(scheme string, port uint16) bool {
		resp, err := client.Get(scheme + "://localhost:" + strconv.Itoa(int(port)))
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode == http.StatusOK
	}
	change := func() {
		t.Helper()
		l, err := s.listen(feed)
		if err != nil {
			t.Fatal(err)
		}
		s.serve(l)
	}
	t.Cleanup(func() {
		s.current.srv.Close()
		s.current.TCPListener.Close()
	})

	change()
	if !get("http", feed.Port) {
		t.Fatal("no answer after starting")
	}

	// Same port.
	for range 3 {
		feed.EnableTLS = true
		change()
		if !get("https", feed.Port) || get("http", feed.Port) {
			t.Fatal("HTTPS wasn't turned on")
		}
		feed.EnableTLS = false
		change()
		if !get("http", feed.Port) || get("https", feed.Port) {
			t.Fatal("HTTPS wasn't turned off")
		}
	}

	// New port.
	oldPort := feed.Port
	feed.Port = freePort(t)
	change()
	if !get("http", feed.Port) {
		t.Error("no answer on the new port")
	}
	if get("http", oldPort) {
		t.Error("the old port is still open")
	}

	// A port that's in use is an error, and the current port keeps working.
	busy, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	taken := feed
	taken.Port = uint16(busy.Addr().(*net.TCPAddr).Port)
	if _, err := s.listen(taken); err == nil {
		t.Error("got no error for a port that's in use")
	}
	if !get("http", feed.Port) {
		t.Error("no answer after an error")
	}
}

func TestConfigAddress(t *testing.T) {
	tests := []struct {
		name string
		host string
		tls  bool // Before the change.
		port uint16
		want string
	}{
		{"HTTPS on", "192.0.2.1:9000", false, 9000, "https://192.0.2.1:9000/config"},
		{"HTTPS on and new port", "feed.example.com:9000", false, 9443, "https://feed.example.com:9443/config"},
		{"HTTPS off", "192.0.2.1:9000", true, 9000, "http://192.0.2.1:9000/config"},
		{"published on another port", "192.0.2.1:7000", false, 9000, "https://192.0.2.1:7000/config"},
		{"default port", "192.0.2.1", false, 9000, "https://192.0.2.1:80/config"},
		{"IPv6 with the default port", "[2001:db8::1]", true, 9000, "http://[2001:db8::1]:443/config"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &http.Request{Host: tt.host}
			if tt.tls {
				r.TLS = &tls.ConnectionState{}
			}
			before := config.ThreatFeed{Port: 9000, EnableTLS: tt.tls}
			after := config.ThreatFeed{Port: tt.port, EnableTLS: !tt.tls}
			if got := configAddress(r, before, after); got != tt.want {
				t.Errorf("got %s, want %s", got, tt.want)
			}
		})
	}
}
