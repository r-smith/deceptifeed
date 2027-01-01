package notify

import (
	"fmt"
	"slices"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// reminderHour is when to check each day.
const reminderHour = 9

// StartReminders reminds about client secrets that expire soon. It checks when
// it's started, then once a day. It never returns.
func (n *Notifier) StartReminders() {
	n.remind(true)
	for {
		time.Sleep(time.Until(nextReminderCheck(time.Now())))
		n.remind(false)
	}
}

// nextReminderCheck returns the time of the next daily check. If it's almost that
// time, it's the next day, in case the last check was early.
func nextReminderCheck(now time.Time) time.Time {
	next := time.Date(now.Year(), now.Month(), now.Day(), reminderHour, 0, 0, 0, now.Location())
	if now.After(next.Add(-time.Minute)) {
		next = next.AddDate(0, 0, 1)
	}
	return next
}

// remind sends a reminder for each client secret that expires in 7 days. The
// first check includes any that expire sooner.
func (n *Notifier) remind(isFirst bool) {
	n.mu.Lock()
	notifications := slices.Clone(n.notifications)
	n.mu.Unlock()

	for _, notification := range notifications {
		days, ok := notification.SecretDaysLeft()
		if !ok || !notification.Enabled || days > config.SecretReminderDays || (days < config.SecretReminderDays && !isFirst) {
			continue
		}

		expiry := notification.SecretExpiry()
		console.Warning(console.Msg, "The Microsoft 365 client secret for %s %s", notification.Name, expiry)

		// A client secret that expired can't send the reminder.
		if days >= 0 {
			n.Send([]string{notification.ID}, newReminder(notification, expiry))
		}
	}
}

// newReminder returns the email for a client secret that expires soon.
func newReminder(n config.Notification, expiry string) Message {
	const text = `The Microsoft 365 client secret for the %q notification %s.

Create a new client secret for the app registration in Microsoft Entra. Then open the notification in Deceptifeed, and enter the new client secret and its expiry date.

Expiry date: %s
Tenant ID: %s
Client ID: %s

Sent by Deceptifeed on %s
`
	return Message{
		Subject: "Deceptifeed: Microsoft 365 client secret " + expiry,
		Text:    fmt.Sprintf(text, n.Name, expiry, n.ClientSecretExpires, n.TenantID, n.ClientID, config.Hostname),
		Data:    map[string]any{"type": "reminder"},
	}
}
