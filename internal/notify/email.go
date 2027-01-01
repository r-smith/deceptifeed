package notify

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// emailTimeout is how long sending an email can take.
const emailTimeout = 20 * time.Second

// SendEmail sends an email using the settings of a notification.
func SendEmail(n config.Notification, msg Message) error {
	if n.Password.Encrypted {
		return errors.New("the saved password can't be read")
	}
	if n.ClientSecret.Encrypted {
		return errors.New("the saved client secret can't be read")
	}
	from, err := mail.ParseAddress(n.From)
	if err != nil {
		return fmt.Errorf("invalid from address: %w", err)
	}
	var to []*mail.Address
	for _, address := range n.To {
		parsed, err := mail.ParseAddress(address)
		if err != nil {
			return fmt.Errorf("invalid address '%s': %w", address, err)
		}
		to = append(to, parsed)
	}
	email := newEmail(from, to, msg)

	if n.Type == config.NotificationMicrosoft365 {
		return sendMicrosoft365(n, from.Address, email)
	}
	client, err := connect(n)
	if err != nil {
		return err
	}
	defer client.Close()

	if err := client.Mail(from.Address); err != nil {
		return fmt.Errorf("the server rejected the from address: %w", err)
	}
	for _, address := range to {
		if err := client.Rcpt(address.Address); err != nil {
			return fmt.Errorf("the server rejected %s: %w", address.Address, err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(email); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("the server rejected the email: %w", err)
	}

	// The email is already accepted, so an error here doesn't matter.
	_ = client.Quit()
	return nil
}

// connect connects to the mail server and logs in if there's a username.
func connect(n config.Notification) (*smtp.Client, error) {
	address := net.JoinHostPort(n.Server, strconv.Itoa(int(n.Port)))
	tlsConfig := &tls.Config{ServerName: n.Server}
	deadline := time.Now().Add(emailTimeout)

	dialer := net.Dialer{Deadline: deadline}
	conn, err := dialer.Dial("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("couldn't connect: %w", err)
	}
	_ = conn.SetDeadline(deadline)

	if n.Security == config.MailTLS {
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsConn.Handshake(); err != nil {
			_ = conn.Close()
			if _, ok := errors.AsType[tls.RecordHeaderError](err); ok {
				return nil, fmt.Errorf("%s doesn't use TLS, but it might use STARTTLS", address)
			}
			return nil, fmt.Errorf("couldn't start TLS: %w", err)
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, n.Server)
	if err != nil {
		_ = conn.Close()
		if errors.Is(err, os.ErrDeadlineExceeded) && n.Security != config.MailTLS {
			return nil, fmt.Errorf("%s didn't respond, but it might use TLS", address)
		}
		return nil, fmt.Errorf("unexpected response from %s: %w", address, err)
	}
	if err := logIn(client, n, tlsConfig); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

// logIn introduces Deceptifeed to the mail server, starts encryption if it's
// using STARTTLS, and logs in if there's a username.
func logIn(client *smtp.Client, n config.Notification, tlsConfig *tls.Config) error {
	// Some mail servers don't accept the default name, which is "localhost".
	if name, err := os.Hostname(); err == nil && name != "" {
		if err := client.Hello(name); err != nil {
			return err
		}
	}

	if n.Security == config.MailStartTLS {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("the server doesn't support STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("couldn't start TLS: %w", err)
		}
	}

	if n.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return errors.New("the server doesn't accept a username and password")
		}
		if err := client.Auth(&passwordAuth{username: n.Username, password: n.Password.Value}); err != nil {
			return fmt.Errorf("couldn't log in: %w", err)
		}
	}
	return nil
}

// passwordAuth logs in to a mail server with a username and password. Unlike
// smtp.PlainAuth, it supports the LOGIN method and connections without TLS.
type passwordAuth struct {
	username string
	password string

	// answers are sent one at a time, when the server asks for them.
	answers []string
}

// Start chooses a login method that the server supports.
func (a *passwordAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	switch {
	case slices.Contains(server.Auth, "PLAIN"):
		return "PLAIN", []byte("\x00" + a.username + "\x00" + a.password), nil
	case slices.Contains(server.Auth, "LOGIN"):
		a.answers = []string{a.username, a.password}
		return "LOGIN", nil, nil
	default:
		return "", nil, fmt.Errorf("the server only supports %s", strings.Join(server.Auth, ", "))
	}
}

// Next answers a question from the server.
func (a *passwordAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if len(a.answers) == 0 {
		return nil, errors.New("unexpected question from the server")
	}
	answer := a.answers[0]
	a.answers = a.answers[1:]
	return []byte(answer), nil
}

// newEmail returns an email with its headers, ready to send.
func newEmail(from *mail.Address, to []*mail.Address, msg Message) []byte {
	recipients := make([]string, len(to))
	for i, address := range to {
		recipients[i] = address.String()
	}
	domain := from.Address[strings.LastIndex(from.Address, "@")+1:]

	var email bytes.Buffer
	header := func(name string, value string) { fmt.Fprintf(&email, "%s: %s\r\n", name, value) }
	content := func(mediaType string, text string) {
		header("Content-Type", mediaType+"; charset=utf-8")
		header("Content-Transfer-Encoding", "quoted-printable")
		email.WriteString("\r\n")
		w := quotedprintable.NewWriter(&email)
		_, _ = w.Write([]byte(text))
		_ = w.Close()
	}

	header("Date", time.Now().Format(time.RFC1123Z))
	header("From", from.String())
	header("To", strings.Join(recipients, ",\r\n "))
	header("Subject", mime.QEncoding.Encode("utf-8", msg.Subject))
	header("Message-ID", "<"+rand.Text()+"@"+domain+">")
	header("Auto-Submitted", "auto-generated")
	header("MIME-Version", "1.0")
	if msg.HTML == "" {
		content("text/plain", msg.Text)
		return email.Bytes()
	}

	// Email clients show the last version that they support.
	boundary := rand.Text()
	header("Content-Type", "multipart/alternative; boundary="+boundary)
	fmt.Fprintf(&email, "\r\n--%s\r\n", boundary)
	content("text/plain", msg.Text)
	fmt.Fprintf(&email, "\r\n--%s\r\n", boundary)
	content("text/html", msg.HTML)
	fmt.Fprintf(&email, "\r\n--%s--\r\n", boundary)
	return email.Bytes()
}
