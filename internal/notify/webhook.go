package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// webhookTimeout is how long sending to a webhook can take.
const webhookTimeout = 20 * time.Second

// These are the longest messages to send, in bytes. Longer ones are cut short.
const (
	maxWebhookText = 4000
	maxDiscordText = 2000
)

// object is a JSON object.
type object = map[string]any

// sendWebhook sends a message to a webhook URL. Messages can have text from anyone
// who connects to a honeypot, so they're sent in a way that can't mention people
// or show previews of links.
func sendWebhook(n config.Notification, msg Message) error {
	if n.URL.Encrypted {
		return errors.New("the saved URL can't be read")
	}
	if n.Token.Encrypted {
		return errors.New("the saved access token can't be read")
	}
	if slices.ContainsFunc(n.Headers, func(h config.Header) bool { return h.Encrypted }) {
		return errors.New("the saved headers can't be read")
	}

	title, text := msg.Subject, webhookText(msg)
	switch n.Type {
	case config.NotificationSlack:
		text = "*" + escapeSlack(title) + "*\n" + escapeSlack(text)
		return postJSON(n, "Slack", object{
			"text":         shorten(text, maxWebhookText),
			"unfurl_links": false,
			"unfurl_media": false,
		})
	case config.NotificationTeams:
		return postJSON(n, "Microsoft Teams", teamsCard(title, shorten(text, maxWebhookText)))
	case config.NotificationDiscord:
		text = "**" + escapeDiscord(title) + "**\n" + escapeDiscord(text)
		return postJSON(n, "Discord", object{
			"content":          shorten(text, maxDiscordText),
			"allowed_mentions": object{"parse": []string{}},
			"flags":            1 << 2, // Don't show previews of links.
		})
	case config.NotificationNtfy:
		// A long title is encoded as several lines, but a header can only have one.
		title = strings.ReplaceAll(mime.BEncoding.Encode("utf-8", title), "\r\n", "")
		header := http.Header{"Content-Type": {"text/plain; charset=utf-8"}, "Title": {title}}
		if n.Token.Value != "" {
			header.Set("Authorization", "Bearer "+n.Token.Value)
		}
		return post(n.URL.Value, "ntfy", header, []byte(shorten(text, maxWebhookText)))
	case config.NotificationJSON:
		body := object{"title": title, "message": text, "hostname": config.Hostname}
		maps.Copy(body, msg.Data)
		return postJSON(n, "The server", body)
	default:
		return fmt.Errorf("unknown notification type '%s'", n.Type)
	}
}

// webhookText returns the text of a message. The heading is left out if it's
// already in the subject.
func webhookText(msg Message) string {
	text := strings.TrimSpace(msg.Text)
	if heading, rest, found := strings.Cut(text, "\n\n"); found && strings.Contains(msg.Subject, heading) {
		return rest
	}
	return text
}

// teamsCard returns a message as an Adaptive Card. Its text is never formatted.
func teamsCard(title string, text string) object {
	block := func(run object) object { return object{"type": "RichTextBlock", "inlines": []object{run}} }
	return object{
		"type": "message",
		"attachments": []object{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": object{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
				"type":    "AdaptiveCard",
				"version": "1.2",
				"body": []object{
					block(object{"type": "TextRun", "text": title, "weight": "Bolder", "size": "Medium"}),
					block(object{"type": "TextRun", "text": text}),
				},
				"msteams": object{"width": "Full"},
			},
		}},
	}
}

// escapeSlack escapes the characters that Slack uses for mentions and links.
func escapeSlack(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// escapeDiscord escapes the characters that Discord uses for formatting.
func escapeDiscord(text string) string {
	var b strings.Builder
	for _, r := range text {
		if strings.ContainsRune("\\*_~`|>#[]", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// shorten cuts text that's longer than limit bytes.
func shorten(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	// This can cut a character in half, so remove what's left of it.
	return strings.ToValidUTF8(text[:limit-3], "") + "..."
}

// postJSON sends a JSON object to a notification's webhook URL.
func postJSON(n config.Notification, service string, body object) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	header := http.Header{"Content-Type": {"application/json"}}
	for _, h := range n.Headers {
		header.Set(h.Name, h.Value)
	}
	return post(n.URL.Value, service, header, data)
}

// post sends a request to a webhook. Errors never have the address, since anyone
// who knows it can use the webhook.
func post(address string, service string, header http.Header, body []byte) error {
	r, err := http.NewRequest(http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return errors.New("the URL isn't valid")
	}
	r.Header = header

	client := http.Client{
		Timeout: webhookTimeout,
		// Only send to the address that was entered.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(r)
	if err != nil {
		if urlErr, ok := errors.AsType[*url.Error](err); ok {
			err = urlErr.Err
		}
		return fmt.Errorf("couldn't connect to %s: %w", r.URL.Host, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 300 {
		return nil
	}
	const maxSize = 16 << 10
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxSize))
	return webhookError(service, resp.StatusCode, responseMessage(data))
}

// responseMessage returns the error message in a response. It's blank if there
// isn't one. Each service uses a different format.
func responseMessage(data []byte) string {
	var result struct {
		Message string `json:"message"` // Discord, and many others.
		Error   any    `json:"error"`   // ntfy uses text. Teams uses an object.
	}
	if err := json.Unmarshal(data, &result); err != nil {
		// Slack uses plain text. Ignore anything else, like a web page.
		const maxLength = 200
		if text := strings.TrimSpace(string(data)); len(text) <= maxLength && !strings.HasPrefix(text, "<") {
			return text
		}
		return ""
	}
	switch e := result.Error.(type) {
	case string:
		return e
	case map[string]any:
		message, _ := e["message"].(string)
		return message
	default:
		return result.Message
	}
}

// slackErrors has explanations for the errors that Slack returns.
var slackErrors = map[string]string{
	"action_prohibited":   "A Slack admin has restricted this webhook.",
	"channel_is_archived": "The channel is archived.",
	"channel_not_found":   "The channel doesn't exist anymore.",
}

// webhookError returns the error to show for a response from a service.
func webhookError(service string, status int, message string) error {
	isDenied := status == http.StatusUnauthorized || status == http.StatusForbidden

	var explanation string
	switch {
	case service == "Slack" && slackErrors[message] != "":
		explanation = slackErrors[message]
	case status < 400:
		explanation = "It redirected to another address. Check that the URL is correct."
	case status == http.StatusNotFound:
		explanation = "The webhook wasn't found. It may have been removed, or the URL is wrong."
	case isDenied && service == "ntfy":
		explanation = "Access was denied. If the topic needs an access token, check that it's correct."
	case isDenied && service == "Microsoft Teams":
		explanation = `Access was denied. Check that the URL is complete, and that the workflow was created from the "Send webhook alerts to a channel" template.`
	case isDenied:
		explanation = "Access was denied. Check that the URL is complete."
	case status == http.StatusTooManyRequests:
		explanation = "Too many messages were sent."
	case message != "":
		explanation = message
	default:
		explanation = http.StatusText(status)
	}
	return fmt.Errorf("%s didn't accept the message: %s (HTTP %d)", service, explanation, status)
}
