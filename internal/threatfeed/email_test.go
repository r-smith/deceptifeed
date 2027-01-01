package threatfeed

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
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

// TestFailedLoginsMessage verifies the email for failed logins.
func TestFailedLoginsMessage(t *testing.T) {
	rule := &config.AlertRule{Name: "Failed web UI logins"}
	alert := newFailedLoginsAlert(rule, netip.MustParseAddr("192.168.1.50"), 3, 2*time.Minute)
	msg, err := newAlertMessage(alert)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Deceptifeed alert: Failed web UI logins from 192.168.1.50"; msg.Subject != want {
		t.Errorf("got subject %q, want %q", msg.Subject, want)
	}
	for _, text := range []string{msg.Text, msg.HTML} {
		if !strings.Contains(text, "Entered the wrong password 3 times in 2 minutes") || strings.Contains(text, "hits") {
			t.Errorf("the email is wrong: %s", text)
		}
	}
}

// TestAlertMessage verifies the email for an alert.
func TestAlertMessage(t *testing.T) {
	alert := Alert{
		Timestamp: time.Date(2026, time.December, 28, 14, 5, 0, 0, time.Local),
		IP:        netip.MustParseAddr("203.0.113.5"),
		Name:      "Scans & <probes>",
		Data:      map[string]any{"hits": 50, "duration": "2m0s"},
	}
	msg, err := newAlertMessage(alert)
	if err != nil {
		t.Fatal(err)
	}
	if want := "Deceptifeed alert: Scans & <probes> from 203.0.113.5"; msg.Subject != want {
		t.Errorf("got subject %q, want %q", msg.Subject, want)
	}
	for _, text := range []string{msg.Text, msg.HTML} {
		for _, want := range []string{"IP address: 203.0.113.5", "50 hits in 2 minutes", "December 28, 2026 at 2:05 PM", "Sent by Deceptifeed"} {
			if !strings.Contains(text, want) {
				t.Errorf("the alert doesn't have %q: %s", want, text)
			}
		}
	}
	if !strings.Contains(msg.Text, "Scans & <probes>") || !strings.Contains(msg.HTML, "Scans &amp; &lt;probes&gt;") {
		t.Errorf("the name isn't shown correctly: %s\n%s", msg.Text, msg.HTML)
	}
}

// TestMessageData verifies the values for alerts and reports that are sent as
// JSON.
func TestMessageData(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.5")
	now := time.Date(2026, time.December, 28, 14, 5, 0, 0, time.UTC)
	alert := Alert{Timestamp: now, IP: ip, Category: alertConnection, RuleID: "abc", Name: "Test", Data: map[string]any{"honeypot": "SSH", "port": 22}}
	alerts, err := newAlertsMessage(heldAlerts{Alerts: []Alert{alert}, Count: 1})
	if err != nil {
		t.Fatal(err)
	}
	report, err := newReportMessage(daily, Report{Timestamp: now, FeedSize: 5, NewIPs: 1, ActiveIPs: 2, Hits: 3, MostHits: []ipScore{{IP: ip, Count: 3}}})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		got  map[string]any
		want string
	}{
		{alerts.Data, `{"alerts":[{"data":{"honeypot":"SSH","port":22},"ip":"203.0.113.5","name":"Test","timestamp":"2026-12-28T14:05:00Z","type":"connection"}],"count":1,"type":"alert"}`},
		{report.Data, `{"interval":"daily","report":{"timestamp":"2026-12-28T14:05:00Z","feed_size":5,"new_ips":1,"active_ips":2,"hits":3,"most_hits":[{"ip":"203.0.113.5","count":3}]},"type":"report"}`},
	}
	for _, tt := range tests {
		got, err := json.Marshal(tt.got)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != tt.want {
			t.Errorf("got %s, want %s", got, tt.want)
		}
	}
}
