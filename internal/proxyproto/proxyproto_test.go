package proxyproto

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// v2Header builds a Proxy Protocol v2 header.
func v2Header(command, family byte, data string) string {
	size := len(data)
	return string(v2Signature) + string([]byte{command, family, byte(size >> 8), byte(size)}) + data
}

// connect sends data to a Proxy Protocol listener from a new client, closes
// the client, and returns the accepted connection.
func connect(t *testing.T, data string) *Conn {
	t.Helper()

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Write([]byte(data)); err != nil {
		t.Fatal(err)
	}

	conn, err := (&Listener{Listener: l, IsTrusted: netip.Addr.IsLoopback}).Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.(*Conn)
}

// remoteIP returns the IP address from a connection's RemoteAddr.
func remoteIP(conn net.Conn) string {
	return conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap().String()
}

func TestValidHeaders(t *testing.T) {
	const (
		ports  = "\x30\x39\x00\x50"
		ipv4   = "\xcb\x00\x71\x05" + "\xc6\x33\x64\x01" + ports // From 203.0.113.5
		ipv6   = "\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05"
		ipv6x2 = ipv6 + ipv6 + ports // From 2001:db8::5
	)

	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"v1 IPv4", "PROXY TCP4 203.0.113.5 198.51.100.1 12345 80\r\n", "203.0.113.5"},
		{"v1 IPv6", "PROXY TCP6 2001:db8::5 2001:db8::1 12345 80\r\n", "2001:db8::5"},
		{"v1 IPv4 written as IPv6", "PROXY TCP6 ::ffff:203.0.113.5 ::ffff:198.51.100.1 12345 80\r\n", "203.0.113.5"},
		{"v2 IPv4", v2Header(0x21, 0x11, ipv4), "203.0.113.5"},
		{"v2 IPv6", v2Header(0x21, 0x21, ipv6x2), "2001:db8::5"},
		{"v2 with extra data", v2Header(0x21, 0x11, ipv4+"\x04\x00\x03abc"), "203.0.113.5"},
		{"v2 health check from the proxy", v2Header(0x20, 0x00, ""), "127.0.0.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := connect(t, tt.header+"hello")

			if _, err := conn.ProxyData(); err != nil {
				t.Fatal(err)
			}
			if got := remoteIP(conn); got != tt.want {
				t.Errorf("client IP = %s, want %s", got, tt.want)
			}

			// Everything after the header must still be readable.
			got, err := io.ReadAll(conn)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != "hello" {
				t.Errorf("data after the header = %q, want %q", got, "hello")
			}
		})
	}
}

// When a header is invalid, the connection's own IP must be used.
func TestInvalidHeaders(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string // Text expected in the error.
	}{
		{"nothing sent", "", "failed to read"},
		{"no header", "GET / HTTP/1.1\r\n\r\n", "invalid or missing"},
		{"v1 invalid IP", "PROXY TCP4 203.0.113.999 198.51.100.1 12345 80\r\n", "invalid proxy v1 source"},
		{"v1 IPv6 address marked as IPv4", "PROXY TCP4 2001:db8::5 2001:db8::1 12345 80\r\n", "mismatch"},
		{"v1 missing ports", "PROXY TCP4 203.0.113.5 198.51.100.1\r\n", "invalid proxy v1 header"},
		{"v1 missing carriage return", "PROXY TCP4 203.0.113.5 198.51.100.1 12345 80\n", "missing CRLF"},
		{"v1 too long", "PROXY TCP4 " + strings.Repeat("1", 200) + "\r\n", "108-byte limit"},
		{"v1 cut off", "PROXY TCP4 203.0.113.5", "can't read"},
		{"v2 unknown version", v2Header(0x31, 0x11, strings.Repeat("\x01", 12)), "command or version"},
		{"v2 unknown address type", v2Header(0x21, 0x31, strings.Repeat("\x01", 12)), "address family"},
		{"v2 too short for the address", v2Header(0x21, 0x21, strings.Repeat("\x01", 12)), "too short"},
		{"v2 too long", v2Header(0x21, 0x11, strings.Repeat("\x01", 497)), "512-byte limit"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := connect(t, tt.header)

			ip, err := conn.ProxyData()
			if err == nil {
				t.Fatal("header was accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
			if ip.IsValid() {
				t.Errorf("got client IP %s from an invalid header", ip)
			}
			if got := remoteIP(conn); got != "127.0.0.1" {
				t.Errorf("client IP = %s, want 127.0.0.1", got)
			}
		})
	}
}

// addrConn is a connection with a fixed remote address.
type addrConn struct {
	net.Conn
	remote netip.AddrPort
}

func (c addrConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.remote) }

// Headers are only used when they're from a trusted proxy.
func TestTrustedProxy(t *testing.T) {
	tests := []struct {
		proxy   string
		want    string
		wantErr error
	}{
		{"192.168.1.10:5000", "203.0.113.5", nil},
		{"198.51.100.20:5000", "198.51.100.20", ErrNotTrusted},
	}

	for _, tt := range tests {
		t.Run(tt.proxy, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			go client.Write([]byte("PROXY TCP4 203.0.113.5 198.51.100.1 12345 80\r\n"))

			raw := addrConn{Conn: server, remote: netip.MustParseAddrPort(tt.proxy)}
			conn := &Conn{Conn: raw, r: bufio.NewReader(raw), isTrusted: netip.Addr.IsPrivate}
			defer conn.Close()

			if got := remoteIP(conn); got != tt.want {
				t.Errorf("client IP = %s, want %s", got, tt.want)
			}
			if _, err := conn.ProxyData(); err != tt.wantErr {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
