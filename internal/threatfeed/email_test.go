package threatfeed

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestReportMessage verifies the emails for the daily and weekly reports.
func TestReportMessage(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.5")
	report := Report{
		Timestamp:    time.Date(2026, time.December, 28, 9, 0, 0, 0, time.Local),
		FeedSize:     1,
		Hits:         42,
		MostHits:     []ipScore{{IP: ip, Count: 42}},
		OldestActive: []ipScore{{IP: ip, Count: 1}},
	}

	tests := []struct {
		interval reportInterval
		subject  string
		period   string
	}{
		{daily, "Deceptifeed daily report for December 28, 2026", "24 hours"},
		{weekly, "Deceptifeed weekly report for December 28, 2026", "7 days"},
	}
	for _, tt := range tests {
		msg, err := newReportMessage(tt.interval, report)
		if err != nil {
			t.Fatal(err)
		}
		if msg.Subject != tt.subject {
			t.Errorf("got subject %q, want %q", msg.Subject, tt.subject)
		}
		for _, text := range []string{msg.Text, msg.HTML} {
			for _, want := range []string{tt.period, "42 hits", "203.0.113.5", "1 day", "1 entry", "Sent by Deceptifeed"} {
				if !strings.Contains(text, want) {
					t.Errorf("the %s report doesn't have %q: %s", tt.interval, want, text)
				}
			}
		}
	}
}
