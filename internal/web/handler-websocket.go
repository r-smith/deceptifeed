package web

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"github.com/r-smith/deceptifeed/internal/console"
	"golang.org/x/net/websocket"
)

// maxRecentMessages is the maximum number of recent log messages to store.
const maxRecentMessages = 100

// wsClient represents a single WebSocket client with a dedicated channel.
type wsClient struct {
	conn *websocket.Conn
	send chan string
}

var (
	// wsMu protects access to wsClient and wsRecentMessages.
	wsMu sync.Mutex

	// wsClients holds the connected WebSocket clients.
	wsClients = make(map[*wsClient]struct{})

	// wsRecentMessages stores the most recent log messages.
	wsRecentMessages = make([]string, 0, maxRecentMessages*1.5)
)

// handleLiveIndex serves a web page that displays honeypot log data in
// real-time through a WebSocket connection.
func handleLiveIndex(w http.ResponseWriter, r *http.Request) {
	_ = parsedTemplates.ExecuteTemplate(w, "live.html", "live")
}

// broadcastLogsToClients receives honeypot log data through the given channel.
// When log data is received, the data is sent to all connected WebSocket
// clients. It also stores recent log data in a cache for newly connected
// clients.
func broadcastLogsToClients(logs <-chan []byte) {
	var clientsBuf []*wsClient

	for msg := range logs {
		m := string(msg)

		wsMu.Lock()
		// Update recent message cache.
		wsRecentMessages = append(wsRecentMessages, m)
		if len(wsRecentMessages) > maxRecentMessages {
			wsRecentMessages = wsRecentMessages[1:]
		}

		// Add clients to buffer (first reset it, but keep the capacity).
		clientsBuf = clientsBuf[:0]
		for c := range wsClients {
			clientsBuf = append(clientsBuf, c)
		}
		wsMu.Unlock()

		// Broadcast to clients.
		for _, c := range clientsBuf {
			select {
			case c.send <- m:
			default:
				// Drop messages for slow clients.
			}
		}
	}
}

// checkOrigin verifies that a WebSocket connection was opened from the
// threatfeed's own web interface.
func checkOrigin(c *websocket.Config, r *http.Request) error {
	origin, err := websocket.Origin(c, r)
	if err != nil {
		return err
	}
	if origin == nil || !strings.EqualFold(origin.Host, r.Host) {
		return errors.New("origin not allowed")
	}
	c.Origin = origin
	return nil
}

// handleWebSocket establishes and maintains WebSocket connections.
func (s *webServer) handleWebSocket(ws *websocket.Conn) {
	// Restrict access to private and link-local IP addresses.
	host, _, err := net.SplitHostPort(ws.Request().RemoteAddr)
	if err != nil {
		_ = ws.Close()
		return
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || (!addr.IsPrivate() && !addr.IsLoopback() && !addr.IsLinkLocalUnicast()) {
		_ = ws.Close()
		return
	}

	// Initialize client.
	client := &wsClient{
		conn: ws,
		send: make(chan string, 32),
	}

	// Register client and copy current message cache.
	wsMu.Lock()
	wsClients[client] = struct{}{}
	count := len(wsClients)
	recent := append([]string(nil), wsRecentMessages...)
	wsMu.Unlock()
	console.Debug(console.Feed, "%s connected to websocket live feed (connections: %d)", host, count)

	// Ensure cleanup.
	defer func() {
		wsMu.Lock()
		delete(wsClients, client)
		count = len(wsClients)
		wsMu.Unlock()
		_ = ws.Close()
		console.Debug(console.Feed, "%s disconnected from websocket live feed (connections: %d)", host, count)
	}()

	// Signal the goroutine below to stop when the client disconnects.
	done := make(chan struct{})
	defer close(done)

	// Goroutine to send messages to the client. Stops if a send fails.
	go func() {
		// Push initial cached messages.
		for _, msg := range append(recent, "---end---") {
			if err := websocket.Message.Send(client.conn, msg); err != nil {
				return
			}
		}

		// Read from the 'send' channel and push to the WebSocket.
		for {
			select {
			case msg := <-client.send:
				// Disconnect if the user logged out or their login expired.
				if !s.isLoggedIn(ws.Request()) {
					_ = ws.Close()
					return
				}
				if err := websocket.Message.Send(client.conn, msg); err != nil {
					return
				}
			case <-done:
				return
			}
		}
	}()

	// Block here to keep connection alive / wait for client to disconnect.
	var message string
	for {
		if err := websocket.Message.Receive(ws, &message); err != nil {
			// Connection lost or closed.
			break
		}
	}
}
