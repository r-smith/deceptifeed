package notify

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestSend verifies that a message is only sent to the chosen notifications,
// and not to any that are off.
func TestSend(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := make(chan string, 10)
		n := New(nil)
		n.send = func(notification config.Notification, msg Message) error {
			sent <- notification.ID + ": " + msg.Subject
			return nil
		}
		n.Apply([]config.Notification{
			{ID: "chosen", Enabled: true},
			{ID: "off"},
			{ID: "other", Enabled: true},
		})

		n.Send([]string{"chosen", "off", "deleted"}, Message{Subject: "Test"})
		synctest.Wait()
		close(sent)
		var got []string
		for s := range sent {
			got = append(got, s)
		}
		if !slices.Equal(got, []string{"chosen: Test"}) {
			t.Errorf("sent to %v, want only the chosen notification", got)
		}
	})
}

// TestRetry verifies that a message is sent again after a failure, using the
// current settings.
func TestRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		n := New([]config.Notification{{ID: "abc", Enabled: true, Server: "wrong"}})
		n.send = func(notification config.Notification, _ Message) error {
			attempts++
			if notification.Server == "wrong" {
				return errors.New("test error")
			}
			return nil
		}

		n.Send([]string{"abc"}, Message{})
		synctest.Wait()
		if attempts != 1 || n.Failed()["abc"] == nil {
			t.Fatalf("got %d attempts and error %v, want 1 attempt and an error", attempts, n.Failed()["abc"])
		}

		// The error is cleared when the settings change.
		n.Apply([]config.Notification{{ID: "abc", Enabled: true, Server: "wrong"}})
		if n.Failed()["abc"] == nil {
			t.Error("the error was cleared, but the settings are the same")
		}
		n.Apply([]config.Notification{{ID: "abc", Enabled: true, Server: "right"}})
		if err := n.Failed()["abc"]; err != nil {
			t.Errorf("got error %v after changing the settings", err)
		}

		time.Sleep(24 * time.Hour)
		synctest.Wait()
		if attempts != 2 || len(n.Failed()) != 0 {
			t.Errorf("got %d attempts and errors %v, want 2 attempts and no errors", attempts, n.Failed())
		}
	})
}

// TestStopRetrying verifies that sending is given up after about a day, or if
// the notification is turned off.
func TestStopRetrying(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		n := New([]config.Notification{{ID: "abc", Enabled: true}})
		n.send = func(config.Notification, Message) error {
			attempts++
			return errors.New("test error")
		}

		n.Send([]string{"abc"}, Message{})
		time.Sleep(7 * 24 * time.Hour)
		synctest.Wait()
		if want := len(retryDelays) + 1; attempts != want {
			t.Errorf("got %d attempts, want %d", attempts, want)
		}

		attempts = 0
		n.Send([]string{"abc"}, Message{})
		synctest.Wait()
		n.Apply([]config.Notification{{ID: "abc"}})
		time.Sleep(7 * 24 * time.Hour)
		synctest.Wait()
		if attempts != 1 {
			t.Errorf("got %d attempts after turning it off, want 1", attempts)
		}
	})
}
