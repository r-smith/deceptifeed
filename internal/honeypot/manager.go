package honeypot

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"reflect"
	"sync"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/honeypot/httpserver"
	"github.com/r-smith/deceptifeed/internal/honeypot/sshserver"
	"github.com/r-smith/deceptifeed/internal/honeypot/tcpserver"
	"github.com/r-smith/deceptifeed/internal/honeypot/udpserver"
	"github.com/r-smith/deceptifeed/internal/logmonitor"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// Manager starts, stops, and keeps track of honeypots.
type Manager struct {
	// feed is the threatfeed that honeypots report to.
	feed *threatfeed.DB

	// mu protects access to logs and running.
	mu   sync.Mutex
	logs logs

	// running stores the running honeypots by port number.
	running map[uint16]runningHoneypot

	// failed stores why honeypots couldn't start, by port number.
	failed map[uint16]error
}

// runningHoneypot is a honeypot that was started with the given settings.
// Closing it stops the honeypot.
type runningHoneypot struct {
	io.Closer
	settings config.Server
}

// NewManager returns a Manager for honeypots that report to the given
// threatfeed. Everything the honeypots log is also sent to the monitor.
func NewManager(feed *threatfeed.DB, monitor *logmonitor.Monitor) *Manager {
	return &Manager{
		feed:    feed,
		logs:    logs{monitor: monitor, loggers: make(map[string]*slog.Logger)},
		running: make(map[uint16]runningHoneypot),
		failed:  make(map[uint16]error),
	}
}

// Apply makes the running honeypots match the given settings. Honeypots that
// were removed, disabled, or changed are stopped. Then, all enabled honeypots
// that aren't running are started. Honeypots that haven't changed keep running.
//
// Apply returns an error if any honeypot can't start. The others still start.
func (m *Manager) Apply(servers []config.Server) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	enabled := make(map[uint16]config.Server)
	for _, srv := range servers {
		if srv.Enabled {
			enabled[srv.Port] = srv
		}
	}

	for port, h := range m.running {
		if srv, ok := enabled[port]; !ok || !reflect.DeepEqual(srv, h.settings) {
			_ = h.Close()
			delete(m.running, port)
			console.Info(component(h.settings.Type), "Honeypot stopped on port %d", port)
		}
	}

	clear(m.failed)
	var errs []error
	for _, srv := range servers {
		if _, ok := m.running[srv.Port]; ok || !srv.Enabled {
			continue
		}
		h, err := m.start(srv)
		if err != nil {
			console.Error(component(srv.Type), "Couldn't start the honeypot on port %d: %v", srv.Port, err)
			m.failed[srv.Port] = err
			errs = append(errs, fmt.Errorf("couldn't start honeypot on port %d: %w", srv.Port, err))
			continue
		}
		m.running[srv.Port] = runningHoneypot{Closer: h, settings: srv}
	}
	return errors.Join(errs...)
}

// start starts a honeypot and returns a Closer that stops it.
func (m *Manager) start(srv config.Server) (io.Closer, error) {
	logger, err := m.logs.logger(srv)
	if err != nil {
		return nil, err
	}
	srv.Logger = logger

	switch srv.Type {
	case config.HTTP, config.HTTPS:
		return httpserver.Start(&srv, m.feed)
	case config.SSH:
		return sshserver.Start(&srv, m.feed)
	case config.TCP:
		return tcpserver.Start(&srv, m.feed)
	case config.UDP:
		return udpserver.Start(&srv)
	default:
		return nil, fmt.Errorf("unknown honeypot type: %d", srv.Type)
	}
}

// Count returns the number of running honeypots.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.running)
}

// Failed returns why honeypots couldn't start, by port number.
func (m *Manager) Failed() map[uint16]error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return maps.Clone(m.failed)
}

// StopAll stops all running honeypots and closes their log files.
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for port, h := range m.running {
		_ = h.Close()
		delete(m.running, port)
	}
	m.logs.close()
}

// component returns the console label for a honeypot type.
func component(t config.ServerType) console.Component {
	switch t {
	case config.SSH:
		return console.SSH
	case config.TCP:
		return console.TCP
	case config.UDP:
		return console.UDP
	default:
		return console.HTTP
	}
}
