package config

import (
	"errors"
	"fmt"
	"slices"
)

// NotificationType is a way to send notifications.
type NotificationType string

const (
	NotificationEmail        NotificationType = "email"        // Email, using a mail server.
	NotificationMicrosoft365 NotificationType = "microsoft365" // Email, using Microsoft 365.
)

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
}

// secrets returns the settings that are encrypted in the configuration file.
func (n *Notification) secrets() []*Secret {
	return []*Secret{&n.Password, &n.ClientSecret}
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
		default:
			errs = append(errs, fmt.Errorf("invalid type for notification #%d: '%s'", i+1, n.Type))
		}
	}
	return errors.Join(errs...)
}
