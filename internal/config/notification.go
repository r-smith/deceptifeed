package config

import (
	"errors"
	"fmt"
	"slices"
)

// NotificationType is a way to send notifications.
type NotificationType string

const NotificationEmail NotificationType = "email"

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

	// These are used by email notifications. The username and password are
	// optional.
	From     string   `xml:"from,omitempty"`
	To       []string `xml:"to,omitempty"`
	Server   string   `xml:"server,omitempty"`
	Port     uint16   `xml:"port,omitempty"`
	Security string   `xml:"security,omitempty"`
	Username string   `xml:"username,omitempty"`
	Password Secret   `xml:"password"`
}

// DeleteNotification deletes the notification with the given ID, and removes it
// from everything that uses it.
func (c *Config) DeleteNotification(id string) {
	c.Notifications = slices.DeleteFunc(c.Notifications, func(n Notification) bool { return n.ID == id })

	reporting := &c.ThreatFeed.Reporting
	lists := []*[]string{&reporting.Daily.Notify, &reporting.Weekly.Notify}
	for i := range reporting.Alerts.Rules {
		lists = append(lists, &reporting.Alerts.Rules[i].Notify)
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

		if n.Type != NotificationEmail {
			errs = append(errs, fmt.Errorf("invalid type for notification #%d: '%s'", i+1, n.Type))
			continue
		}
		switch n.Security {
		case MailTLS, MailStartTLS, MailNoTLS:
		default:
			errs = append(errs, fmt.Errorf("invalid <security> for notification #%d: '%s'; use '%s', '%s', or '%s'", i+1, n.Security, MailTLS, MailStartTLS, MailNoTLS))
		}
	}
	return errors.Join(errs...)
}
