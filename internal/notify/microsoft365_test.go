package notify

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// microsoftNotification returns a notification that sends to a test server
// instead of Microsoft's.
func microsoftNotification(t *testing.T, handler http.Handler) config.Notification {
	t.Helper()
	server := httptest.NewServer(handler)
	loginURL, graphURL := microsoftLoginURL, microsoftGraphURL
	microsoftLoginURL, microsoftGraphURL = server.URL, server.URL
	t.Cleanup(func() {
		server.Close()
		microsoftLoginURL, microsoftGraphURL = loginURL, graphURL
	})

	return config.Notification{
		Type:         config.NotificationMicrosoft365,
		From:         "Deceptifeed <deceptifeed@example.com>",
		To:           []string{"it@example.com", "helpdesk@example.com"},
		TenantID:     "tenant",
		ClientID:     "client",
		ClientSecret: config.Secret{Value: "s3cret&="},
	}
}

// TestSendMicrosoft365 verifies signing in and what's sent.
func TestSendMicrosoft365(t *testing.T) {
	var email string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tenant/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		want := map[string]string{"grant_type": "client_credentials", "client_id": "client", "client_secret": "s3cret&=", "scope": microsoftGraphURL + "/.default"}
		for name, value := range want {
			if got := r.PostFormValue(name); got != value {
				t.Errorf("got %s %q, want %q", name, got, value)
			}
		}
		_, _ = io.WriteString(w, `{"token_type": "Bearer", "expires_in": 3599, "access_token": "abc"}`)
	})
	mux.HandleFunc("POST /v1.0/users/deceptifeed@example.com/sendMail", func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer abc" {
			t.Errorf("got authorization %q", got)
		}
		if got := r.Header.Get("Content-Type"); got != "text/plain" {
			t.Errorf("got content type %q", got)
		}
		data, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, r.Body))
		if err != nil {
			t.Error(err)
		}
		email = string(data)
		w.WriteHeader(http.StatusAccepted)
	})

	n := microsoftNotification(t, mux)
	if err := SendEmail(n, Message{Subject: "Test alert", Text: "Plain version", HTML: "<p>HTML version</p>"}); err != nil {
		t.Fatal(err)
	}
	msg, err := mail.ReadMessage(strings.NewReader(email))
	if err != nil {
		t.Fatal(err)
	}
	if got := msg.Header.Get("Subject"); got != "Test alert" {
		t.Errorf("got subject %q", got)
	}
	if to, err := msg.Header.AddressList("To"); err != nil || len(to) != 2 || to[1].Address != "helpdesk@example.com" {
		t.Errorf("got recipients %v: %v", to, err)
	}
	for _, want := range []string{"Plain version", "<p>HTML version</p>"} {
		if !strings.Contains(email, want) {
			t.Errorf("the email doesn't have %q: %s", want, email)
		}
	}
}

// TestSendMicrosoft365Errors verifies that problems are reported, without the
// client secret.
func TestSendMicrosoft365Errors(t *testing.T) {
	const token = `{"access_token": "abc"}`
	tests := []struct {
		name        string
		loginStatus int
		login       string
		sendStatus  int
		send        string
		want        string
	}{
		{"expired secret", 401, `{"error": "invalid_client", "error_description": "AADSTS7000222: The provided client secret keys are expired. Trace ID: 123 Timestamp: 456"}`, 0, "",
			"Microsoft 365 sign-in failed: The client secret has expired. Create a new one in the app registration's Certificates & secrets. (AADSTS7000222)"},
		{"other error", 400, `{"error": "invalid_request", "error_description": "AADSTS900144: The request body\r\nis wrong.\r\nTrace ID: 123\r\nTimestamp: 456"}`, 0, "",
			"Microsoft 365 sign-in failed: AADSTS900144: The request body is wrong. (HTTP 400)"},
		{"not JSON", 503, "<html>", 0, "", "Microsoft 365 sign-in failed: Service Unavailable (HTTP 503)"},
		{"no permission", 200, token, 403, `{"error": {"code": "ErrorAccessDenied", "message": "Access is denied."}}`,
			"Microsoft 365 didn't send the email: The app isn't allowed to send as this mailbox. Check that it has the Mail.Send application permission, with admin consent. (ErrorAccessDenied)"},
		{"too many emails", 200, token, 429, "", "Microsoft 365 didn't send the email: The app is sending too often."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("POST /tenant/", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.loginStatus)
				_, _ = io.WriteString(w, tt.login)
			})
			mux.HandleFunc("POST /v1.0/", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.sendStatus)
				_, _ = io.WriteString(w, tt.send)
			})
			n := microsoftNotification(t, mux)
			err := SendEmail(n, Message{Subject: "Test", Text: "Test"})
			if err == nil || err.Error() != tt.want {
				t.Errorf("got error %q, want %q", err, tt.want)
			}
		})
	}

	n := microsoftNotification(t, http.NotFoundHandler())
	microsoftLoginURL = "http://127.0.0.1:1"
	err := SendEmail(n, Message{Subject: "Test", Text: "Test"})
	if err == nil || !strings.Contains(err.Error(), "couldn't connect to 127.0.0.1:1") || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("got error %q", err)
	}
}
