package notify

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// received is a request that was sent to a test server.
type received struct {
	header http.Header
	body   string
}

// newWebhook returns a notification of the given type that sends to a test
// server, and what the server receives. The server answers with the given status
// and text.
func newWebhook(t *testing.T, notificationType config.NotificationType, status int, answer string) (config.Notification, *received) {
	t.Helper()
	var got received
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		got = received{r.Header, string(body)}
		if status >= 300 && status < 400 {
			w.Header().Set("Location", "/other")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(server.Close)
	return config.Notification{Type: notificationType, URL: config.Secret{Value: server.URL + "/s3cret"}}, &got
}

// TestSendWebhook verifies what's sent to each service.
func TestSendWebhook(t *testing.T) {
	msg := Message{
		Subject: "Deceptifeed alert: Test from 192.0.2.1",
		Text:    "Test\n\nUsername: <!channel> & *@everyone*\nDetected: today\n",
		HTML:    "<p>Not used</p>",
	}
	tests := []struct {
		notificationType config.NotificationType
		want             string
	}{
		{config.NotificationSlack, `{"text": "*Deceptifeed alert: Test from 192.0.2.1*\nUsername: &lt;!channel&gt; &amp; *@everyone*\nDetected: today",
			"unfurl_links": false, "unfurl_media": false}`},
		{config.NotificationDiscord, `{"content": "**Deceptifeed alert: Test from 192.0.2.1**\nUsername: <!channel\\> & \\*@everyone\\*\nDetected: today",
			"allowed_mentions": {"parse": []}, "flags": 4}`},
		{config.NotificationTeams, `{"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": {
			"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.2", "msteams": {"width": "Full"}, "body": [
				{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "Deceptifeed alert: Test from 192.0.2.1", "weight": "Bolder", "size": "Medium"}]},
				{"type": "RichTextBlock", "inlines": [{"type": "TextRun", "text": "Username: <!channel> & *@everyone*\nDetected: today"}]}]}}]}`},
	}
	for _, tt := range tests {
		t.Run(string(tt.notificationType), func(t *testing.T) {
			n, got := newWebhook(t, tt.notificationType, http.StatusOK, "ok")
			if err := SendNow(n, msg); err != nil {
				t.Fatal(err)
			}
			if got.header.Get("Content-Type") != "application/json" || normalize(t, got.body) != normalize(t, tt.want) {
				t.Errorf("got %s, want %s", got.body, tt.want)
			}
		})
	}
}

// normalize returns JSON in the same format, so it can be compared.
func normalize(t *testing.T, text string) string {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatalf("%v: %s", err, text)
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestSendNtfy verifies the message, the title, and the access token.
func TestSendNtfy(t *testing.T) {
	titles := []string{"Test alert", "Título " + strings.Repeat("é", 100)}
	for _, title := range titles {
		n, got := newWebhook(t, config.NotificationNtfy, http.StatusOK, "{}")
		if err := SendNow(n, Message{Subject: title, Text: "One\nTwo é\n"}); err != nil {
			t.Fatal(err)
		}
		decoded, err := new(mime.WordDecoder).DecodeHeader(got.header.Get("Title"))
		if err != nil || decoded != title {
			t.Errorf("got title %q, want %q", decoded, title)
		}
		if got.body != "One\nTwo é" || got.header.Get("Authorization") != "" {
			t.Errorf("got %q with authorization %q", got.body, got.header.Get("Authorization"))
		}
	}

	n, got := newWebhook(t, config.NotificationNtfy, http.StatusOK, "{}")
	n.Token = config.Secret{Value: "tk_abc"}
	if err := SendNow(n, Message{Subject: "Test", Text: "Test"}); err != nil {
		t.Fatal(err)
	}
	if auth := got.header.Get("Authorization"); auth != "Bearer tk_abc" {
		t.Errorf("got authorization %q", auth)
	}
}

// TestSendJSON verifies the values and the headers that are sent as JSON.
func TestSendJSON(t *testing.T) {
	n, got := newWebhook(t, config.NotificationJSON, http.StatusOK, "")
	msg := Message{Subject: "Test alert", Text: "One <a>\nTwo\n", Data: map[string]any{"type": "alert", "count": 1}}
	if err := SendNow(n, msg); err != nil {
		t.Fatal(err)
	}
	hostname, err := json.Marshal(config.Hostname)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"type": "alert", "title": "Test alert", "message": "One <a>\nTwo", "hostname": ` + string(hostname) + `, "count": 1}`
	if got.header.Get("Content-Type") != "application/json" || normalize(t, got.body) != normalize(t, want) {
		t.Errorf("got %s, want %s", got.body, want)
	}

	n.Headers = []config.Header{{Name: "X-Id", Secret: config.Secret{Value: "one"}}, {Name: "X-Secret", Secret: config.Secret{Value: "two"}}}
	if err := SendNow(n, msg); err != nil {
		t.Fatal(err)
	}
	if id, secret := got.header.Get("X-Id"), got.header.Get("X-Secret"); id != "one" || secret != "two" {
		t.Errorf("got header values %q and %q", id, secret)
	}
	n.Headers[1].Encrypted = true
	if err := SendNow(n, msg); err == nil {
		t.Error("no error for headers that can't be read")
	}
}

// TestSendWebhookLong verifies that a long message is cut short.
func TestSendWebhookLong(t *testing.T) {
	n, got := newWebhook(t, config.NotificationDiscord, http.StatusNoContent, "")
	if err := SendNow(n, Message{Subject: "Test", Text: strings.Repeat("é", 3000)}); err != nil {
		t.Fatal(err)
	}
	var body struct{ Content string }
	if err := json.Unmarshal([]byte(got.body), &body); err != nil {
		t.Fatal(err)
	}
	if length := len(body.Content); length > maxDiscordText || length < maxDiscordText-3 || !strings.HasSuffix(body.Content, "é...") {
		t.Errorf("got %d bytes, want about %d", length, maxDiscordText)
	}
}

// TestSendWebhookErrors verifies the errors, and that they don't have the URL.
func TestSendWebhookErrors(t *testing.T) {
	tests := []struct {
		name             string
		notificationType config.NotificationType
		status           int
		answer           string
		want             string
	}{
		{"deleted", config.NotificationDiscord, 404, `{"message": "Unknown Webhook", "code": 10015}`, "Discord didn't accept the message: The webhook wasn't found. It may have been removed, or the URL is wrong. (HTTP 404)"},
		{"Slack code", config.NotificationSlack, 403, "action_prohibited", "Slack didn't accept the message: A Slack admin has restricted this webhook. (HTTP 403)"},
		{"wrong Teams workflow", config.NotificationTeams, 401, "", "Microsoft Teams didn't accept the message: Access was denied. Check that the URL is complete, and that the workflow"},
		{"ntfy sign-in", config.NotificationNtfy, 403, `{"code": 40301, "http": 403, "error": "forbidden"}`, "ntfy didn't accept the message: Access was denied. If the topic needs an access token"},
		{"other error", config.NotificationTeams, 400, `{"error": {"code": "BadRequest", "message": "Invalid JSON"}}`, "Microsoft Teams didn't accept the message: Invalid JSON (HTTP 400)"},
		{"web page", config.NotificationDiscord, 502, "<html>Bad</html>", "Discord didn't accept the message: Bad Gateway (HTTP 502)"},
		{"redirect", config.NotificationSlack, 302, "", "Slack didn't accept the message: It redirected to another address."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, _ := newWebhook(t, tt.notificationType, tt.status, tt.answer)
			if err := SendNow(n, Message{Subject: "Test", Text: "Test"}); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("got error %q, want %q", err, tt.want)
			}
		})
	}

	n := config.Notification{Type: config.NotificationSlack, URL: config.Secret{Value: "http://127.0.0.1:1/s3cret"}}
	if err := SendNow(n, Message{}); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Errorf("got error %q", err)
	}
	n.URL.Encrypted = true
	if err := SendNow(n, Message{}); err == nil || err.Error() != "the saved URL can't be read" {
		t.Errorf("got error %q for a URL that can't be read", err)
	}
}
