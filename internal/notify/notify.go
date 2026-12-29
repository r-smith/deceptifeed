// Package notify sends notifications.
package notify

import (
	"slices"
	"sync/atomic"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// Message is the content of a notification.
type Message struct {
	Subject string
	Text    string
	HTML    string // Optional. Email clients that can't show it use Text.
}

// Notifier sends messages to the notifications in the configuration.
type Notifier struct {
	notifications atomic.Pointer[[]config.Notification]
}

// New returns a Notifier that sends to the given notifications.
func New(notifications []config.Notification) *Notifier {
	n := &Notifier{}
	n.Apply(notifications)
	return n
}

// Apply changes the notifications to use.
func (n *Notifier) Apply(notifications []config.Notification) {
	n.notifications.Store(&notifications)
}

// Send sends a message to the enabled notifications with the given IDs. It
// doesn't wait for the message to be sent.
func (n *Notifier) Send(ids []string, msg Message) {
	for _, notification := range *n.notifications.Load() {
		if !notification.Enabled || !slices.Contains(ids, notification.ID) {
			continue
		}
		go func() {
			if err := SendEmail(notification, msg); err != nil {
				console.Error(console.Notify, "Couldn't send '%s' to %s: %v", msg.Subject, notification.Name, err)
				return
			}
			console.Info(console.Notify, "Sent '%s' to %s", msg.Subject, notification.Name)
		}()
	}
}
