package notify

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"slices"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// mailServer is a mail server that accepts one connection.
type mailServer struct {
	n        config.Notification // The settings for sending to this server.
	received chan string         // Everything the client sent.
}

// newMailServer starts a mail server that supports the given extensions.
func newMailServer(t *testing.T, extensions ...string) mailServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })

	s := mailServer{
		n: config.Notification{
			Type:     config.NotificationEmail,
			From:     "Déceptifeed <deceptifeed@example.com>",
			To:       []string{"it@example.com", "Help desk <helpdesk@example.com>"},
			Server:   "127.0.0.1",
			Port:     uint16(l.Addr().(*net.TCPAddr).Port),
			Security: config.MailNoTLS,
		},
		received: make(chan string, 1),
	}
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		s.received <- serve(conn, extensions)
	}()
	return s
}

// serve answers a client and returns everything the client sent.
func serve(conn net.Conn, extensions []string) string {
	var received strings.Builder
	in := bufio.NewReader(conn)
	reply := func(format string, args ...any) { fmt.Fprintf(conn, format+"\r\n", args...) }
	read := func() string {
		line, err := in.ReadString('\n')
		if err != nil {
			return ""
		}
		received.WriteString(line)
		return strings.TrimRight(line, "\r\n")
	}

	reply("220 ready")
	for {
		line := read()
		command, _, _ := strings.Cut(line, " ")
		switch command {
		case "":
			return received.String()
		case "EHLO":
			reply("250-mail.example.com")
			for _, extension := range extensions {
				reply("250-%s", extension)
			}
			reply("250 OK")
		case "AUTH":
			if line == "AUTH LOGIN" {
				reply("334 %s", base64.StdEncoding.EncodeToString([]byte("Username:")))
				read()
				reply("334 %s", base64.StdEncoding.EncodeToString([]byte("Password:")))
				read()
			}
			reply("235 OK")
		case "RCPT":
			if strings.Contains(line, "unknown@") {
				reply("550 no such user")
			} else {
				reply("250 OK")
			}
		case "DATA":
			reply("354 go ahead")
			for read() != "." {
			}
			reply("250 OK")
		case "QUIT":
			reply("221 bye")
		default:
			reply("250 OK")
		}
	}
}

// TestSendEmail verifies the contents of an email and who it's sent to.
func TestSendEmail(t *testing.T) {
	s := newMailServer(t)
	const subject = "Alert: 1,000 hits – SSH"
	body := "Line one\n.\nLine = two é " + strings.Repeat("x", 200) + "\n"
	if err := SendEmail(s.n, Message{Subject: subject, Text: body}); err != nil {
		t.Fatal(err)
	}

	received := <-s.received
	for _, want := range []string{"MAIL FROM:<deceptifeed@example.com>", "RCPT TO:<it@example.com>", "RCPT TO:<helpdesk@example.com>"} {
		if !strings.Contains(received, want) {
			t.Errorf("the client didn't send %q", want)
		}
	}

	_, data, _ := strings.Cut(received, "DATA\r\n")
	data, _, _ = strings.Cut(data, "\r\n.\r\n")
	msg, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject")); err != nil || got != subject {
		t.Errorf("got subject %q, want %q: %v", got, subject, err)
	}
	if to, err := msg.Header.AddressList("To"); err != nil || len(to) != 2 {
		t.Errorf("got %d addresses, want 2: %v", len(to), err)
	}
	if from, err := msg.Header.AddressList("From"); err != nil || from[0].Name != "Déceptifeed" {
		t.Errorf("wrong from address: %v, %v", from, err)
	}

	// The extra dot is added when sending, and removed by the mail server.
	got, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
	text := strings.ReplaceAll(string(got), "\r\n", "\n")
	if text = strings.Replace(text, "\n..\n", "\n.\n", 1); err != nil || strings.TrimSpace(text) != strings.TrimSpace(body) {
		t.Errorf("got body %q, want %q: %v", text, body, err)
	}
}

// TestHTMLEmail verifies that an email has both the plain text and HTML
// versions.
func TestHTMLEmail(t *testing.T) {
	address := &mail.Address{Address: "it@example.com"}
	email := newEmail(address, []*mail.Address{address}, Message{Subject: "Test", Text: "Text é", HTML: "<p>HTML é</p>"})
	msg, err := mail.ReadMessage(bytes.NewReader(email))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" {
		t.Fatalf("got type %q: %v", mediaType, err)
	}

	parts := multipart.NewReader(msg.Body, params["boundary"])
	for _, want := range []struct{ mediaType, body string }{
		{"text/plain; charset=utf-8", "Text é"},
		{"text/html; charset=utf-8", "<p>HTML é</p>"},
	} {
		part, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(part)
		if err != nil || part.Header.Get("Content-Type") != want.mediaType || string(body) != want.body {
			t.Errorf("got %q with type %q, want %+v: %v", body, part.Header.Get("Content-Type"), want, err)
		}
	}
	if _, err := parts.NextPart(); err != io.EOF {
		t.Errorf("got %v after the last part, want EOF", err)
	}
}

// TestLogIn verifies the login methods, including with a blank password.
func TestLogIn(t *testing.T) {
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tests := []struct {
		name      string
		extension string
		password  string
		want      string
	}{
		{"PLAIN", "AUTH LOGIN PLAIN", "secret", "AUTH PLAIN " + encode("\x00user\x00secret") + "\r\n"},
		{"LOGIN", "AUTH NTLM LOGIN", "secret", "AUTH LOGIN\r\n" + encode("user") + "\r\n" + encode("secret") + "\r\n"},
		{"blank password", "AUTH PLAIN", "", "AUTH PLAIN " + encode("\x00user\x00") + "\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newMailServer(t, tt.extension)
			s.n.Username, s.n.Password.Value = "user", tt.password
			if err := SendEmail(s.n, Message{Subject: "Test", Text: "Test"}); err != nil {
				t.Fatal(err)
			}
			if received := <-s.received; !strings.Contains(received, tt.want) {
				t.Errorf("got %q, want %q", received, tt.want)
			}
		})
	}
}

// TestSendEmailErrors verifies that problems are reported, and that nothing is
// sent if the connection should be encrypted but can't be.
func TestSendEmailErrors(t *testing.T) {
	tests := []struct {
		name       string
		extensions []string
		change     func(*config.Notification)
		want       string
	}{
		{"no STARTTLS", []string{"AUTH PLAIN"}, func(n *config.Notification) { n.Security = config.MailStartTLS }, "doesn't support STARTTLS"},
		{"no TLS", nil, func(n *config.Notification) { n.Security = config.MailTLS }, "doesn't use TLS"},
		{"no login", nil, func(n *config.Notification) {}, "doesn't accept a username"},
		{"other login", []string{"AUTH NTLM"}, func(n *config.Notification) {}, "only supports NTLM"},
		{"unknown address", []string{"AUTH PLAIN"}, func(n *config.Notification) { n.To = append(n.To, "unknown@example.com") }, "rejected unknown@example.com: 550"},
		{"unreadable password", nil, func(n *config.Notification) { n.Password.Encrypted = true }, "can't be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newMailServer(t, tt.extensions...)
			s.n.Username, s.n.Password.Value = "user", "secret"
			tt.change(&s.n)
			err := SendEmail(s.n, Message{Subject: "Test", Text: "Test"})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got error %v, want %q", err, tt.want)
			}
			if s.n.Password.Encrypted {
				return
			}
			received := <-s.received
			if slices.Contains([]string{"no STARTTLS", "no TLS"}, tt.name) && (strings.Contains(received, "AUTH") || strings.Contains(received, "DATA")) {
				t.Errorf("sent without encryption: %q", received)
			}
		})
	}
}
