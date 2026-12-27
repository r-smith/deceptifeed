package udpserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// Start launches a passive UDP honeypot that listens on the specified port. It
// records incoming packet data, but does not respond. The server is invisible
// to network scanners.
//
// Because UDP is connectionless and prone to IP spoofing, source IP addresses
// are considered unreliable. For this reason, the UDP server does not
// integrate with the threatfeed.
//
// Start returns once the honeypot is listening. Close the returned io.Closer to
// stop the honeypot.
func Start(srv *config.Server) (io.Closer, error) {
	// Start the UDP server.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(srv.Port), IP: nil})
	if err != nil {
		return nil, err
	}
	console.Info(console.UDP, "Honeypot running on port %d", srv.Port)

	go serve(conn, srv)
	return conn, nil
}

// serve logs incoming packets until the connection is closed.
func serve(conn *net.UDPConn, srv *config.Server) {
	// Store the server's local IP for logging.
	srvIP := config.GetHostIP()

	// Reusable buffer to store incoming data.
	buf := make([]byte, 2048)

	// Listen for and capture incoming UDP packets.
	for {
		n, udpAddr, err := conn.ReadFromUDP(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			continue
		}

		// UDP packet received. Capture the data and source IP address.
		capturedData := string(buf[:n])
		srcIP := udpAddr.AddrPort().Addr().Unmap()

		// Log the received data. Because the source IP may be spoofed, an
		// "[unverified]" tag is added.
		go func(data string, ip netip.Addr, port uint16) {
			srv.Logger.LogAttrs(context.Background(), slog.LevelInfo, "udp",
				slog.String("source_ip", ip.String()+" [unverified]"),
				slog.Bool("source_ip_verified", false),
				slog.String("server_ip", srvIP),
				slog.Int("server_port", int(port)),
				slog.String("server_name", config.Hostname),
				slog.Bool("threatfeed", false),
				slog.Group("event_details",
					slog.String("data", data),
				),
			)

			// Print to the console.
			console.Debug(console.UDP, "%s → %q", ip, strings.TrimSpace(data))
		}(capturedData, srcIP, srv.Port)
	}
}
