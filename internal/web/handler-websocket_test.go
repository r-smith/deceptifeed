package web

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"golang.org/x/net/websocket"
)

// TestLiveLogout verifies that the live view stops receiving log entries after
// logging out.
func TestLiveLogout(t *testing.T) {
	s := &webServer{auth: newAuth(filepath.Join(t.TempDir(), authFileName))}
	s.cfg.Store(&config.Config{})
	server := httptest.NewServer(s.newHandler(nil))
	defer server.Close()

	logs := make(chan []byte)
	defer close(logs)
	go broadcastLogsToClients(logs)

	// Open the live view while logged in.
	session := s.auth.newSession()
	cfg, err := websocket.NewConfig(strings.Replace(server.URL, "http", "ws", 1)+"/live-ws", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Header.Set("Cookie", (&http.Cookie{Name: sessionCookie, Value: session}).String())
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	if err := ws.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// receive returns the next message.
	receive := func() (string, error) {
		var message string
		err := websocket.Message.Receive(ws, &message)
		return message, err
	}

	// Skip the recent log entries, which are sent first.
	for {
		message, err := receive()
		if err != nil {
			t.Fatal(err)
		}
		if message == "---end---" {
			break
		}
	}

	logs <- []byte("first")
	if message, err := receive(); err != nil || message != "first" {
		t.Fatalf("got %q and error %v, want the log entry", message, err)
	}

	s.auth.endSession(session)
	logs <- []byte("second")
	if message, err := receive(); err == nil {
		t.Errorf("got %q after logging out", message)
	}
}
