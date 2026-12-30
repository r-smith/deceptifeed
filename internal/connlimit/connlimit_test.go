package connlimit

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/console"
)

// TestLimit verifies that new connections are closed while the listener is full,
// and accepted again once there's room.
func TestLimit(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := New(inner, console.TCP)
	l.max = 2
	defer l.Close()

	accepted := make(chan net.Conn)
	go func() {
		defer close(accepted)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()

	dial := func() (net.Conn, error) {
		c, err := net.Dial("tcp", l.Addr().String())
		if err == nil {
			t.Cleanup(func() { c.Close() })
		}
		return c, err
	}
	accept := func() net.Conn {
		t.Helper()
		if _, err := dial(); err != nil {
			t.Fatal(err)
		}
		select {
		case c := <-accepted:
			t.Cleanup(func() { c.Close() })
			return c
		case <-time.After(5 * time.Second):
			t.Fatal("the connection wasn't accepted")
			return nil
		}
	}
	reject := func() {
		t.Helper()
		c, err := dial()
		if err != nil {
			return // It was closed before the client finished connecting.
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("the connection wasn't closed: %v", err)
		}
	}

	first := accept()
	accept()
	reject()
	reject()

	// Closing one twice only makes room for one more.
	first.Close()
	first.Close()
	accept()
	reject()

	if got := l.open.Load(); got != 2 {
		t.Errorf("got %d open connections, want 2", got)
	}
}
