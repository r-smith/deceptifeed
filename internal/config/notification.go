package config

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// NotificationType is a way to send notifications.
type NotificationType string

const (
	NotificationEmail        NotificationType = "email"        // Email, using a mail server.
	NotificationMicrosoft365 NotificationType = "microsoft365" // Email, using Microsoft 365.

	// These use a webhook URL.
	NotificationSlack   NotificationType = "slack"
	NotificationTeams   NotificationType = "teams"
	NotificationDiscord NotificationType = "discord"
	NotificationNtfy    NotificationType = "ntfy"
	NotificationJSON    NotificationType = "json" // Any other program or service.
)

// IsWebhook returns whether notifications are sent to a webhook URL.
func (t NotificationType) IsWebhook() bool {
	switch t {
	case NotificationSlack, NotificationTeams, NotificationDiscord, NotificationNtfy, NotificationJSON:
		return true
	default:
		return false
	}
}

// Label returns the name to show in the web UI.
func (t NotificationType) Label() string {
	switch t {
	case NotificationEmail:
		return "Email"
	case NotificationMicrosoft365:
		return "Email (Microsoft 365)"
	case NotificationSlack:
		return "Slack"
	case NotificationTeams:
		return "Microsoft Teams"
	case NotificationDiscord:
		return "Discord"
	case NotificationJSON:
		return "JSON"
	default:
		return string(t)
	}
}

// These are the choices for how the connection to a mail server is encrypted.
const (
	MailTLS      = "tls"      // Encrypted from the start.
	MailStartTLS = "starttls" // Switches to encryption after connecting.
	MailNoTLS    = "none"
)

// Notification defines where notifications are sent.
type Notification struct {
	// ID identifies the notification. It never changes, unlike the name.
	ID      string           `xml:"id,attr"`
	Type    NotificationType `xml:"type,attr"`
	Name    string           `xml:"name"`
	Enabled bool             `xml:"enabled"`

	// These are used by email, with either type.
	From string   `xml:"from,omitempty"`
	To   []string `xml:"to,omitempty"`

	// These are used by NotificationEmail. The username and password are
	// optional.
	Server   string `xml:"server,omitempty"`
	Port     uint16 `xml:"port,omitempty"`
	Security string `xml:"security,omitempty"`
	Username string `xml:"username,omitempty"`
	Password Secret `xml:"password"`

	// These are used by NotificationMicrosoft365. They're for an app registration
	// in Microsoft Entra that's allowed to send email.
	TenantID     string `xml:"tenantID,omitempty"`
	ClientID     string `xml:"clientID,omitempty"`
	ClientSecret Secret `xml:"clientSecret"`

	// ClientSecretExpires is the date that the client secret expires, such as
	// 2028-11-23. It's optional, and only used for reminders.
	ClientSecretExpires string `xml:"clientSecretExpires,omitempty"`

	// URL is the webhook URL. Anyone who knows it can use it, so it's a secret.
	URL Secret `xml:"url"`

	// Token is an access token for NotificationNtfy. It's optional.
	Token Secret `xml:"token"`

	// Headers are HTTP headers to send with NotificationJSON, such as an API key.
	// They're optional.
	Headers []Header `xml:"header"`
}

// Header is an HTTP header. Its value is a secret.
type Header struct {
	Name string `xml:"name,attr"`
	Secret
}

// MarshalXML is a custom marshaler for the Header struct. It adds the name to
// the secret.
func (h Header) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "name"}, Value: h.Name})
	return h.Secret.MarshalXML(e, start)
}

// SecretReminderDays is how many days before a client secret expires to send a
// reminder.
const SecretReminderDays = 7

// SecretDaysLeft returns how many days are left until the client secret expires.
// It's negative if it already expired. It returns false if there's no date.
func (n Notification) SecretDaysLeft() (int, bool) {
	expires, err := time.Parse(time.DateOnly, n.ClientSecretExpires)
	if err != nil {
		return 0, false
	}
	// Use UTC for both dates, so every day has 24 hours.
	year, month, day := time.Now().Date()
	today := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	return int(expires.Sub(today).Hours() / 24), true
}

// SecretExpiry describes when the client secret expires, such as "expires in 7
// days". It's blank if that's not soon, or if there's no date.
func (n Notification) SecretExpiry() string {
	days, ok := n.SecretDaysLeft()
	switch {
	case !ok || days > SecretReminderDays:
		return ""
	case days > 1:
		return fmt.Sprintf("expires in %d days", days)
	case days == 1:
		return "expires tomorrow"
	case days == 0:
		return "expires today"
	default:
		return "has expired"
	}
}

// URLHost returns the server in the webhook URL.
func (n Notification) URLHost() string {
	u, err := url.Parse(n.URL.Value)
	if err != nil || n.URL.Encrypted {
		return ""
	}
	return u.Host
}

// HeadersEncrypted returns whether any of the headers can't be decrypted.
func (n Notification) HeadersEncrypted() bool {
	return slices.ContainsFunc(n.Headers, func(h Header) bool { return h.Encrypted })
}

// secrets returns the settings that are encrypted in the configuration file.
func (n *Notification) secrets() []*Secret {
	secrets := []*Secret{&n.Password, &n.ClientSecret, &n.URL, &n.Token}
	for i := range n.Headers {
		secrets = append(secrets, &n.Headers[i].Secret)
	}
	return secrets
}

// DeleteNotification deletes the notification with the given ID, and removes it
// from everything that uses it.
func (c *Config) DeleteNotification(id string) {
	c.Notifications = slices.DeleteFunc(c.Notifications, func(n Notification) bool { return n.ID == id })

	reporting := &c.ThreatFeed.Reporting
	lists := []*[]string{&reporting.Daily.Notify, &reporting.Weekly.Notify}
	for i := range c.Alerts.Rules {
		lists = append(lists, &c.Alerts.Rules[i].Notify)
	}
	for _, ids := range lists {
		*ids = slices.DeleteFunc(*ids, func(other string) bool { return other == id })
	}
}

// validateNotifications returns an error if any notifications have settings
// that can't be used.
func validateNotifications(notifications []Notification) error {
	var errs []error
	seenIDs := make(map[string]bool)

	for i, n := range notifications {
		if n.ID == "" {
			errs = append(errs, fmt.Errorf("notification #%d needs an id", i+1))
		} else if seenIDs[n.ID] {
			errs = append(errs, fmt.Errorf("notification #%d has the same id as another notification (%s)", i+1, n.ID))
		}
		seenIDs[n.ID] = true

		switch n.Type {
		case NotificationEmail:
			if !slices.Contains([]string{MailTLS, MailStartTLS, MailNoTLS}, n.Security) {
				errs = append(errs, fmt.Errorf("invalid <security> for notification #%d: '%s'; use '%s', '%s', or '%s'", i+1, n.Security, MailTLS, MailStartTLS, MailNoTLS))
			}
		case NotificationMicrosoft365:
			if n.TenantID == "" || n.ClientID == "" {
				errs = append(errs, fmt.Errorf("notification #%d needs a <tenantID> and a <clientID>", i+1))
			}
			if _, err := time.Parse(time.DateOnly, n.ClientSecretExpires); err != nil && n.ClientSecretExpires != "" {
				errs = append(errs, fmt.Errorf("invalid <clientSecretExpires> for notification #%d: '%s'; use a date like 2028-11-23", i+1, n.ClientSecretExpires))
			}
		case NotificationSlack, NotificationTeams, NotificationDiscord, NotificationNtfy, NotificationJSON:
			if !n.URL.Encrypted && !IsWebURL(n.URL.Value) {
				errs = append(errs, fmt.Errorf("invalid <url> for notification #%d; it must start with https:// or http://", i+1))
			}
			for _, header := range n.Headers {
				if !IsHeaderName(header.Name) || header.Value == "" {
					errs = append(errs, fmt.Errorf("invalid <header> for notification #%d: '%s'; it must have a name and a value", i+1, header.Name))
				}
			}
		default:
			errs = append(errs, fmt.Errorf("invalid type for notification #%d: '%s'", i+1, n.Type))
		}
	}
	return errors.Join(errs...)
}

// IsWebURL returns whether text is a complete http or https address.
func IsWebURL(text string) bool {
	u, err := url.Parse(text)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

// IsHeaderName returns whether text can be the name of an HTTP header.
func IsHeaderName(text string) bool {
	const allowed = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	return text != "" && strings.Trim(text, allowed) == ""
}
