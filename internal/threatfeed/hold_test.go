package threatfeed

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/notify"
)

// testNotifier records when each message was sent.
type testNotifier struct {
	start time.Time
	mu    sync.Mutex
	sent  []string
}

func (n *testNotifier) Send(_ []string, msg notify.Message) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.sent = append(n.sent, time.Since(n.start).String()+" "+msg.Subject)
}

// take returns what was sent since the last time it was called.
func (n *testNotifier) take() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	sent := n.sent
	n.sent = nil
	slices.Sort(sent) // Different rules can send at the same time.
	return sent
}

// TestHoldAlerts verifies when alerts are sent, and which ones are sent
// together.
func TestHoldAlerts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tdb := NewDB(config.ThreatFeed{Enabled: true})
		tdb.SetAlertRules([]config.AlertRule{
			{ID: "a", Notify: []string{"abc"}},
			{ID: "b", Notify: []string{"abc"}},
			{ID: "off"},
		})
		notifier := &testNotifier{start: time.Now()}
		tdb.notifier = notifier
		rpt := newReporter(tdb)

		alert := func(ruleID string, count int) {
			for range count {
				rpt.notifyAlert(Alert{
					RuleID:    ruleID,
					Name:      ruleID,
					Timestamp: time.Now(),
					IP:        netip.MustParseAddr("203.0.113.1"),
				})
			}
		}
		// check waits until the given time, then compares what was sent since the
		// last check.
		check := func(at time.Duration, want ...string) {
			t.Helper()
			time.Sleep(time.Until(notifier.start.Add(at)))
			synctest.Wait()
			if got := notifier.take(); !slices.Equal(got, want) {
				t.Errorf("at %v: got %q, want %q", at, got, want)
			}
		}

		// The first one is sent right away. Rules are separate.
		alert("a", 5)
		alert("b", 1)
		alert("off", 5)
		check(30*time.Second, "0s Deceptifeed alert: a from 203.0.113.1", "0s Deceptifeed alert: b from 203.0.113.1")

		// The rest are sent after 1 minute.
		alert("a", 1)
		check(2*time.Minute, "1m0s Deceptifeed alert: a (5 alerts)")

		// The next hold is 15 minutes, even if there weren't any in the first one.
		alert("a", 2)
		alert("b", 1)
		check(15 * time.Minute)
		check(17*time.Minute, "16m0s Deceptifeed alert: a (2 alerts)", "16m0s Deceptifeed alert: b from 203.0.113.1")

		// After that, it's every 30 minutes.
		alert("a", 3)
		check(47*time.Minute, "46m0s Deceptifeed alert: a (3 alerts)")
		alert("a", 1)
		check(77*time.Minute, "1h16m0s Deceptifeed alert: a from 203.0.113.1")

		// It starts over once there weren't any.
		check(107 * time.Minute)
		alert("a", 2)
		check(109*time.Minute, "1h47m0s Deceptifeed alert: a from 203.0.113.1", "1h48m0s Deceptifeed alert: a from 203.0.113.1")

		// Nothing is sent if the rule was deleted.
		alert("a", 5)
		tdb.SetAlertRules(nil)
		check(24 * time.Hour)
	})
}

// TestHeldAlertsMessage verifies the email for alerts that are sent together,
// and that only some of them are listed if there are too many.
func TestHeldAlertsMessage(t *testing.T) {
	tdb := NewDB(config.ThreatFeed{Enabled: true})
	tdb.SetAlertRules([]config.AlertRule{{ID: "a", Notify: []string{"abc"}}})
	rpt := newReporter(tdb)
	rpt.held["a"] = &heldAlerts{}

	start := time.Date(2026, time.December, 29, 21, 5, 0, 0, time.Local)
	for i := range maxHeld + 12 {
		rpt.notifyAlert(Alert{
			RuleID:    "a",
			Name:      "Logins & <more>",
			Timestamp: start.Add(time.Duration(i) * time.Second),
			IP:        netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}),
			Category:  alertSSHLogin,
			Data:      map[string]any{"username": "<root>", "port": 22},
		})
	}
	msg, err := newAlertsMessage(*rpt.held["a"])
	if err != nil {
		t.Fatal(err)
	}

	if want := "on December 29, 2026 at 9:05 PM"; (heldAlerts{Alerts: []Alert{{Timestamp: start}}, Last: start}).Period() != want {
		t.Errorf("the period for a single minute isn't %q", want)
	}
	if want := "Deceptifeed alert: Logins & <more> (112 alerts)"; msg.Subject != want {
		t.Errorf("got subject %q, want %q", msg.Subject, want)
	}
	for _, text := range []string{msg.Text, msg.HTML} {
		for _, want := range []string{"112 alerts on December 29, 2026 from 9:05 PM to 9:06 PM", "203.0.113.0", "203.0.113.99", "and 12 more", "Sent by Deceptifeed"} {
			if !strings.Contains(text, want) {
				t.Errorf("the email doesn't have %q: %s", want, text)
			}
		}
		if strings.Contains(text, "203.0.113.100") {
			t.Errorf("the email lists more than %d alerts", maxHeld)
		}
	}
	if !strings.Contains(msg.Text, "Tried to log in as <root>") || !strings.Contains(msg.HTML, "Tried to log in as &lt;root&gt;") || !strings.Contains(msg.HTML, "Logins &amp; &lt;more&gt;") {
		t.Errorf("the text isn't shown correctly: %s\n%s", msg.Text, msg.HTML)
	}
}
