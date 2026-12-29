package notify

import (
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestSend verifies that a message is only sent to the chosen notifications,
// and not to any that are off.
func TestSend(t *testing.T) {
	chosen, off, other := newMailServer(t), newMailServer(t), newMailServer(t)
	chosen.n.ID, chosen.n.Enabled = "chosen", true
	off.n.ID, off.n.Enabled = "off", false
	other.n.ID, other.n.Enabled = "other", true

	n := New(nil)
	n.Apply([]config.Notification{chosen.n, off.n, other.n})
	n.Send([]string{"chosen", "off", "deleted"}, Message{Subject: "Test subject", Text: "Test"})

	select {
	case received := <-chosen.received:
		if !strings.Contains(received, "Test subject") {
			t.Errorf("the message wasn't sent: %q", received)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was sent to the chosen notification")
	}
	select {
	case <-off.received:
		t.Error("sent to a notification that's off")
	case <-other.received:
		t.Error("sent to a notification that wasn't chosen")
	case <-time.After(100 * time.Millisecond):
	}
}
