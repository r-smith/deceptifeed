package honeypot

import (
	"fmt"
	"io"
	"sync"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/honeypot/httpserver"
	"github.com/r-smith/deceptifeed/internal/honeypot/sshserver"
	"github.com/r-smith/deceptifeed/internal/honeypot/tcpserver"
	"github.com/r-smith/deceptifeed/internal/honeypot/udpserver"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// Manager starts, stops, and keeps track of honeypots.
type Manager struct {
	// feed is the threatfeed that honeypots report to.
	feed *threatfeed.DB

	// mu protects access to running.
	mu sync.Mutex

	// running stores the running honeypots by port number. Closing a honeypot
	// stops it.
	running map[uint16]io.Closer
}

// NewManager returns a Manager for honeypots that report to the given
// threatfeed.
func NewManager(feed *threatfeed.DB) *Manager {
	return &Manager{
		feed:    feed,
		running: make(map[uint16]io.Closer),
	}
}

// Start starts a honeypot. It logs and returns an error if the honeypot can't
// start. It also returns an error if another honeypot is running on the same
// port.
func (m *Manager) Start(srv config.Server) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.running[srv.Port]; ok {
		return fmt.Errorf("another honeypot is running on port %d", srv.Port)
	}

	var h io.Closer
	var err error
	var component console.Component
	switch srv.Type {
	case config.HTTP, config.HTTPS:
		component = console.HTTP
		h, err = httpserver.Start(&srv, m.feed)
	case config.SSH:
		component = console.SSH
		h, err = sshserver.Start(&srv, m.feed)
	case config.TCP:
		component = console.TCP
		h, err = tcpserver.Start(&srv, m.feed)
	case config.UDP:
		component = console.UDP
		h, err = udpserver.Start(&srv)
	}
	if err != nil {
		console.Error(component, "Failed to start honeypot on port %d: %v", srv.Port, err)
		return err
	}

	m.running[srv.Port] = h
	return nil
}

// Stop stops the honeypot running on the given port. It returns an error if
// there isn't one.
func (m *Manager) Stop(port uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	h, ok := m.running[port]
	if !ok {
		return fmt.Errorf("no honeypot is running on port %d", port)
	}

	delete(m.running, port)
	return h.Close()
}

// StopAll stops all running honeypots.
func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for port, h := range m.running {
		_ = h.Close()
		delete(m.running, port)
	}
}
