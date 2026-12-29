// Package notify sends notifications.
package notify

import (
	"maps"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// retryDelays are the waits between attempts to send a message, about a day in
// total. They're long because some mail servers lock an account after several
// failed logins.
var retryDelays = []time.Duration{
	5 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
	8 * time.Hour,
	12 * time.Hour,
}

// Message is the content of a notification.
type Message struct {
	Subject string
	Text    string
	HTML    string // Optional. Email clients that can't show it use Text.
}

// Notifier sends messages to the notifications in the configuration.
type Notifier struct {
	send func(config.Notification, Message) error

	mu            sync.Mutex
	notifications []config.Notification
	failed        map[string]error // Notifications that couldn't be sent, by ID.
}

// New returns a Notifier that sends to the given notifications.
func New(notifications []config.Notification) *Notifier {
	return &Notifier{
		send:          SendEmail,
		notifications: notifications,
		failed:        make(map[string]error),
	}
}

// Apply changes the notifications to use. The last error is cleared for any
// that were changed.
func (n *Notifier) Apply(notifications []config.Notification) {
	n.mu.Lock()
	defer n.mu.Unlock()

	old := n.notifications
	n.notifications = notifications
	for _, notification := range old {
		if !n.isCurrent(notification) {
			delete(n.failed, notification.ID)
		}
	}
}

// Failed returns the last error for each notification that couldn't be sent, by
// ID.
func (n *Notifier) Failed() map[string]error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return maps.Clone(n.failed)
}

// SetResult records whether a message was sent, for Failed. It's ignored if the
// notification's settings were changed since then.
func (n *Notifier) SetResult(notification config.Notification, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if !n.isCurrent(notification) {
		return
	}
	if err != nil {
		n.failed[notification.ID] = err
	} else {
		delete(n.failed, notification.ID)
	}
}

// isCurrent returns whether a notification has the same settings as the one in
// use. The caller must hold the lock.
func (n *Notifier) isCurrent(notification config.Notification) bool {
	return slices.ContainsFunc(n.notifications, func(current config.Notification) bool {
		return reflect.DeepEqual(current, notification)
	})
}

// enabled returns the notifications with the given IDs that are turned on.
func (n *Notifier) enabled(ids ...string) []config.Notification {
	n.mu.Lock()
	defer n.mu.Unlock()

	var found []config.Notification
	for _, notification := range n.notifications {
		if notification.Enabled && slices.Contains(ids, notification.ID) {
			found = append(found, notification)
		}
	}
	return found
}

// Send sends a message to the enabled notifications with the given IDs. It
// doesn't wait for the message to be sent.
func (n *Notifier) Send(ids []string, msg Message) {
	for _, notification := range n.enabled(ids...) {
		go n.deliver(notification, msg)
	}
}

// deliver sends a message to a notification. If it can't be sent, it tries again
// later with the current settings, unless the notification was deleted or turned
// off.
func (n *Notifier) deliver(notification config.Notification, msg Message) {
	for attempt := 0; ; attempt++ {
		err := n.send(notification, msg)
		n.SetResult(notification, err)
		if err == nil {
			console.Info(console.Notify, "Sent '%s' to %s", msg.Subject, notification.Name)
			return
		}
		if attempt == len(retryDelays) {
			console.Error(console.Notify, "Gave up sending '%s' to %s: %v", msg.Subject, notification.Name, err)
			return
		}

		delay := retryDelays[attempt]
		next := time.Now().Add(delay).Format("3:04 PM")
		console.Error(console.Notify, "Couldn't send '%s' to %s, trying again at %s: %v", msg.Subject, notification.Name, next, err)
		time.Sleep(delay)

		current := n.enabled(notification.ID)
		if len(current) == 0 {
			return
		}
		notification = current[0]
	}
}
