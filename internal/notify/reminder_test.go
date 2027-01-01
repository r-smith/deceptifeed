package notify

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestReminders verifies when a reminder is sent for each client secret.
func TestReminders(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		expires := func(days int) string { return time.Now().AddDate(0, 0, days).Format(time.DateOnly) }
		n := New([]config.Notification{
			{ID: "expired", Enabled: true, ClientSecretExpires: expires(-1)},
			{ID: "3 days", Enabled: true, ClientSecretExpires: expires(3)},
			{ID: "7 days", Enabled: true, ClientSecretExpires: expires(7)},
			{ID: "8 days", Enabled: true, ClientSecretExpires: expires(8)},
			{ID: "off", ClientSecretExpires: expires(7)},
			{ID: "no date", Enabled: true},
		})
		sent := make(chan string, 10)
		n.send = func(notification config.Notification, msg Message) error {
			sent <- notification.ID + ": " + msg.Subject
			return nil
		}
		check := func(isFirst bool, want ...string) {
			t.Helper()
			n.remind(isFirst)
			synctest.Wait()
			var got []string
			for len(sent) > 0 {
				got = append(got, <-sent)
			}
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		}

		const subject = "Deceptifeed: Microsoft 365 client secret expires in "
		check(true, "3 days: "+subject+"3 days", "7 days: "+subject+"7 days")
		time.Sleep(24 * time.Hour)
		check(false, "8 days: "+subject+"7 days")
		time.Sleep(24 * time.Hour)
		check(false)
	})
}

// TestReminderMessage verifies what's in a reminder.
func TestReminderMessage(t *testing.T) {
	n := config.Notification{Name: "IT team", TenantID: "tenant", ClientID: "client", ClientSecret: config.Secret{Value: "s3cret"}, ClientSecretExpires: "2028-11-23"}
	msg := newReminder(n, "expires in 7 days")
	for _, want := range []string{`"IT team" notification expires in 7 days`, "Expiry date: 2028-11-23", "Tenant ID: tenant", "Client ID: client"} {
		if !strings.Contains(msg.Text, want) {
			t.Errorf("the reminder doesn't have %q: %s", want, msg.Text)
		}
	}
	if strings.Contains(msg.Text, "s3cret") {
		t.Errorf("the reminder has the client secret: %s", msg.Text)
	}
}

// TestNextReminderCheck verifies the time of the next daily check.
func TestNextReminderCheck(t *testing.T) {
	day := func(day int, hour int, minute int, second int) time.Time {
		return time.Date(2026, time.December, day, hour, minute, second, 0, time.Local)
	}
	tests := []struct {
		now  time.Time
		want time.Time
	}{
		{day(10, 3, 0, 0), day(10, 9, 0, 0)},
		{day(10, 8, 59, 59), day(11, 9, 0, 0)},
		{day(10, 9, 0, 0), day(11, 9, 0, 0)},
		{day(31, 20, 0, 0), day(32, 9, 0, 0)},
	}
	for _, tt := range tests {
		if got := nextReminderCheck(tt.now); !got.Equal(tt.want) {
			t.Errorf("at %v: got %v, want %v", tt.now, got, tt.want)
		}
	}
}
