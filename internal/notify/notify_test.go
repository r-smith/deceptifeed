package notify

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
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
		if attempts != 26 { // Mostly once an hour.
			t.Errorf("got %d attempts, want 26", attempts)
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

// TestQueue verifies that messages to the same notification are sent one at a
// time and in order, and that they're all sent when a mail server is back.
func TestQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var isDown, isSending atomic.Bool
		isDown.Store(true)
		var attempts atomic.Int32
		var sent []string
		n := New([]config.Notification{{ID: "abc", Enabled: true}})
		n.send = func(_ config.Notification, msg Message) error {
			attempts.Add(1)
			if isSending.Swap(true) {
				t.Error("two messages were sent at the same time")
			}
			time.Sleep(time.Second)
			isSending.Store(false)
			if isDown.Load() {
				return errors.New("test error")
			}
			sent = append(sent, msg.Subject)
			return nil
		}

		// The first message is old enough to be skipped by the time the server is
		// back.
		n.Send([]string{"abc"}, Message{Subject: "old"})
		time.Sleep(20 * time.Hour)
		synctest.Wait()
		attempts.Store(0)
		n.Send([]string{"abc"}, Message{Subject: "one"})
		n.Send([]string{"abc"}, Message{Subject: "two"})
		n.Send([]string{"abc"}, Message{Subject: "three"})
		time.Sleep(5 * time.Hour)
		synctest.Wait()
		if got := attempts.Load(); got != 5 {
			t.Errorf("got %d attempts in 5 hours, want 5", got)
		}

		isDown.Store(false)
		time.Sleep(2 * time.Hour)
		synctest.Wait()
		if want := []string{"one", "two", "three"}; !slices.Equal(sent, want) {
			t.Errorf("sent %v, want %v", sent, want)
		}
	})
}

// TestTooManyWaiting verifies the limit for the number of waiting messages, and
// that it's separate for each notification.
func TestTooManyWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		sent := make(map[string]int)
		n := New([]config.Notification{{ID: "slow", Enabled: true}, {ID: "other", Enabled: true}})
		n.send = func(notification config.Notification, _ Message) error {
			time.Sleep(time.Second)
			mu.Lock()
			defer mu.Unlock()
			sent[notification.ID]++
			return nil
		}

		for range maxWaiting + 50 {
			n.Send([]string{"slow"}, Message{})
		}
		n.Send([]string{"other"}, Message{})
		time.Sleep(time.Hour)
		synctest.Wait()
		if sent["slow"] != maxWaiting || sent["other"] != 1 {
			t.Errorf("got %v, want %d for slow and 1 for other", sent, maxWaiting)
		}

		// More can be sent after that.
		n.Send([]string{"slow"}, Message{})
		time.Sleep(time.Hour)
		synctest.Wait()
		if sent["slow"] != maxWaiting+1 {
			t.Errorf("got %d messages, want %d", sent["slow"], maxWaiting+1)
		}
	})
}
