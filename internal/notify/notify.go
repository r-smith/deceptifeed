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

// retryDelays are the waits after each failed attempt to send. The last one is
// repeated. They're long because some mail servers lock an account after several
// failed logins.
var retryDelays = []time.Duration{
	5 * time.Minute,
	30 * time.Minute,
	time.Hour,
}

const (
	// maxAge is how long to keep trying to send a message.
	maxAge = 24 * time.Hour

	// maxWaiting is the maximum number of messages waiting to be sent to a
	// notification.
	maxWaiting = 100
)

// Message is the content of a notification.
type Message struct {
	Subject string
	Text    string
	HTML    string // Optional. Email clients that can't show it use Text.

	// Data has more values to send with NotificationJSON. It must have a "type",
	// which says what the message is for.
	Data map[string]any
}

// waitingMessage is a message that hasn't been sent yet.
type waitingMessage struct {
	Message
	added time.Time
}

// Notifier sends messages to the notifications in the configuration.
type Notifier struct {
	send func(config.Notification, Message) error

	mu            sync.Mutex
	notifications []config.Notification
	failed        map[string]error // Notifications that couldn't be sent, by ID.

	// waiting has the messages to send to each notification, by ID. There's an
	// entry for as long as deliver is running for that notification.
	waiting map[string][]waitingMessage
}

// New returns a Notifier that sends to the given notifications.
func New(notifications []config.Notification) *Notifier {
	return &Notifier{
		send:          SendNow,
		notifications: notifications,
		failed:        make(map[string]error),
		waiting:       make(map[string][]waitingMessage),
	}
}

// SendNow sends a message using the settings of a notification. It waits for the
// message to be sent, and doesn't try again.
func SendNow(n config.Notification, msg Message) error {
	switch n.Type {
	case config.NotificationEmail, config.NotificationMicrosoft365:
		return SendEmail(n, msg)
	default:
		return sendWebhook(n, msg)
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

// Send sends a message to the enabled notifications with the given IDs. It
// doesn't wait for the message to be sent.
func (n *Notifier) Send(ids []string, msg Message) {
	n.mu.Lock()
	defer n.mu.Unlock()

	for _, notification := range n.notifications {
		id := notification.ID
		if !notification.Enabled || !slices.Contains(ids, id) {
			continue
		}

		messages, isRunning := n.waiting[id]
		if len(messages) >= maxWaiting {
			console.Error(console.Msg, "Didn't send '%s' to %s: too many messages are waiting", msg.Subject, notification.Name)
			continue
		}
		n.waiting[id] = append(messages, waitingMessage{msg, time.Now()})
		if !isRunning {
			go n.deliver(id)
		}
	}
}

// deliver sends the messages waiting for a notification, one at a time. If a
// message can't be sent, it waits before trying again.
func (n *Notifier) deliver(id string) {
	failures := 0
	for {
		notification, msg, ok := n.next(id)
		if !ok {
			return
		}

		err := n.send(notification, msg)
		n.SetResult(notification, err)
		if err == nil {
			console.Info(console.Msg, "Sent '%s' to %s", msg.Subject, notification.Name)
			n.removeFirst(id)
			failures = 0
			continue
		}

		delay := retryDelays[min(failures, len(retryDelays)-1)]
		failures++
		next := time.Now().Add(delay).Format("3:04 PM")
		console.Error(console.Msg, "Couldn't send '%s' to %s, trying again at %s: %v", msg.Subject, notification.Name, next, err)
		time.Sleep(delay)
	}
}

// next returns the next message for a notification, with the notification's
// current settings. Messages that are too old are skipped. It returns false if
// there's nothing to send, or if the notification was deleted or turned off.
func (n *Notifier) next(id string) (config.Notification, Message, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()

	i := slices.IndexFunc(n.notifications, func(notification config.Notification) bool {
		return notification.ID == id && notification.Enabled
	})
	if i != -1 {
		notification := n.notifications[i]
		for _, msg := range n.waiting[id] {
			if time.Since(msg.added) < maxAge {
				return notification, msg.Message, true
			}
			console.Error(console.Msg, "Gave up sending '%s' to %s", msg.Subject, notification.Name)
			n.waiting[id] = n.waiting[id][1:]
		}
	}
	delete(n.waiting, id)
	return config.Notification{}, Message{}, false
}

// removeFirst removes the first message waiting for a notification.
func (n *Notifier) removeFirst(id string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.waiting[id] = n.waiting[id][1:]
}
