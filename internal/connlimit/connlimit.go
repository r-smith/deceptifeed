// Package connlimit limits how many connections a honeypot can have open.
package connlimit

import (
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r-smith/deceptifeed/internal/console"
)

const (
	// maxOpen is the maximum number of open connections for each honeypot.
	maxOpen = 5000

	// warningInterval is how long to wait before logging the same warning again.
	warningInterval = 10 * time.Minute
)

// Listener wraps a net.Listener to limit how many connections can be open. New
// connections are closed while it's full.
type Listener struct {
	net.Listener
	component console.Component
	max       int64
	open      atomic.Int64

	// lastWarning is only used by Accept.
	lastWarning time.Time
}

// New returns a Listener for a honeypot. The component is used for logging to
// the console.
func New(l net.Listener, component console.Component) *Listener {
	return &Listener{Listener: l, component: component, max: maxOpen}
}

// Accept waits for and returns the next connection to the listener. It must not
// be called by more than one goroutine at a time.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		tcpConn := c.(*net.TCPConn)
		if l.open.Load() >= l.max {
			l.warn()

			// Close it without waiting for the client.
			_ = tcpConn.SetLinger(0)
			_ = tcpConn.Close()
			continue
		}

		l.open.Add(1)
		return &conn{TCPConn: tcpConn, open: &l.open}, nil
	}
}

// warn logs that the honeypot is full, unless it was logged recently.
func (l *Listener) warn() {
	if time.Since(l.lastWarning) < warningInterval {
		return
	}
	l.lastWarning = time.Now()

	port := l.Addr().(*net.TCPAddr).Port
	console.Warning(l.component, "The honeypot on port %d has %d open connections, so new ones are being closed", port, l.max)
}

// conn is an open connection that's counted by a Listener.
type conn struct {
	*net.TCPConn
	open      *atomic.Int64
	closeOnce sync.Once
}

// Close closes the connection and makes room for another one.
func (c *conn) Close() error {
	err := c.TCPConn.Close()
	c.closeOnce.Do(func() { c.open.Add(-1) })
	return err
}
