package eventdata

import (
	"crypto/tls"
	"log/slog"
	"net"
	"net/netip"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/proxyproto"
)

// Connection describes network metadata for incoming honeypot connections.
type Connection struct {
	// SourceIP is the client IP address interacting with the honeypot. When
	// the honeypot is configured to run behind a proxy and the proxy header is
	// successfully parsed, this field contains the client IP extracted from
	// the header.
	SourceIP netip.Addr

	// ServerIP is the IP address of the honeypot server that accepted the
	// connection.
	ServerIP netip.Addr

	// ServerPort is the TCP or UDP port of the honeypot server that received
	// the connection.
	ServerPort uint16

	// ProxyIP is the IP address of the upstream proxy that forwarded the
	// connection to the honeypot. It is only set when the honeypot is
	// configured to run behind a proxy.
	ProxyIP netip.Addr

	// ProxyParsed indicates whether a client IP was successfully extracted
	// from a proxy header.
	ProxyParsed bool

	// ProxyError describes any error encountered while parsing a proxy header.
	// It is only set when parsing fails.
	ProxyError string
}

// FromConn returns the details of a client connection. If the connection uses
// Proxy Protocol, this includes the results of parsing the proxy header.
func FromConn(conn net.Conn) Connection {
	c := Connection{}

	// Record the connection's endpoints.
	if addr, ok := conn.LocalAddr().(*net.TCPAddr); ok {
		c.ServerIP = addr.AddrPort().Addr().Unmap()
		c.ServerPort = addr.AddrPort().Port()
	}
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		c.SourceIP = addr.AddrPort().Addr().Unmap()
	}

	// For TLS connections, get the underlying connection.
	if tlsConn, ok := conn.(*tls.Conn); ok {
		conn = tlsConn.NetConn()
	}

	// If the connection is Proxy Protocol wrapped, extract the metadata.
	if pconn, ok := conn.(*proxyproto.Conn); ok {
		// Record the proxy's IP.
		if rawAddr, ok := pconn.Conn.RemoteAddr().(*net.TCPAddr); ok {
			c.ProxyIP = rawAddr.AddrPort().Addr().Unmap()
		}

		// Record the parsing results.
		if extractedIP, err := pconn.ProxyData(); err == nil && extractedIP.IsValid() {
			c.ProxyParsed = true
		} else if err != nil {
			c.ProxyError = err.Error()
		}
	}

	return c
}

// LogAttrs returns the connection details as structured log fields. Proxy
// fields are included when the honeypot is configured to run behind a proxy.
// reported is whether the event was reported to the threatfeed.
func (c *Connection) LogAttrs(srv *config.Server, reported bool) []slog.Attr {
	d := make([]slog.Attr, 0, 9)
	d = append(d,
		slog.Any("source_ip", c.SourceIP),
	)
	if srv.UseProxyProtocol || srv.SourceIPHeader != "" {
		d = append(d,
			slog.Any("proxy_ip", c.ProxyIP),
			slog.Bool("proxy_parsed", c.ProxyParsed),
			slog.String("proxy_error", c.ProxyError),
		)
	}
	d = append(d,
		slog.Any("server_ip", c.ServerIP),
		slog.Uint64("server_port", uint64(c.ServerPort)),
		slog.String("server_name", config.Hostname),
		slog.Bool("threatfeed", reported),
	)
	return d
}
