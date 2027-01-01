package threatfeed

import (
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

func TestAlertDuration(t *testing.T) {
	tests := []struct {
		elapsed time.Duration
		want    string
	}{
		{0, "less than a minute"},
		{59 * time.Second, "less than a minute"},
		{time.Minute, "1 minute"},
		{89 * time.Second, "1 minute"},
		{90 * time.Second, "2 minutes"},
		{18*time.Minute + 37*time.Second, "19 minutes"},
		{time.Hour, "60 minutes"},
	}
	for _, tt := range tests {
		alert := newExcessiveHitsAlert(&config.AlertRule{}, netip.MustParseAddr("203.0.113.1"), 1000, tt.elapsed)
		if got := alert.Duration(); got != tt.want {
			t.Errorf("%v: got %q, want %q", tt.elapsed, got, tt.want)
		}
	}
}

// TestAlertRules verifies when each rule creates an alert.
func TestAlertRules(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		settings := config.ThreatFeed{Enabled: true}
		rules := []config.AlertRule{
			{ID: "first", Type: config.AlertExcessiveHits, Enabled: true, Hits: 1, Minutes: 60, QuietMinutes: 180},
			{ID: "fast", Type: config.AlertExcessiveHits, Enabled: true, Hits: 3, Minutes: 5, QuietMinutes: 60},
			{ID: "slow", Type: config.AlertExcessiveHits, Enabled: true, Hits: 4, Minutes: 60, QuietMinutes: 10},
			{ID: "off", Type: config.AlertExcessiveHits, Hits: 1, Minutes: 5, QuietMinutes: 5},
		}
		tdb := NewDB(settings)
		tdb.SetAlertRules(rules)

		// check adds hits from an IP, a minute apart, and compares the rules that
		// created an alert.
		check := func(name string, ip string, hits int, want ...string) {
			t.Helper()
			var got []string
			for range hits {
				tdb.Update(netip.MustParseAddr(ip))
				for len(tdb.alertQueue) > 0 {
					got = append(got, (<-tdb.alertQueue).RuleID)
				}
				time.Sleep(time.Minute)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: got alerts %v, want %v", name, got, want)
			}
		}

		const ip, other = "203.0.113.1", "203.0.113.2"
		check("two hits", ip, 2, "first")
		check("another IP", other, 1, "first")
		check("third hit", ip, 1, "fast")
		check("fourth hit", ip, 1, "slow")
		check("still active", ip, 200)

		// Each rule has its own quiet time.
		time.Sleep(20 * time.Minute)
		check("back after 20 minutes", ip, 5, "slow")
		time.Sleep(70 * time.Minute)
		check("back after 70 minutes", ip, 5, "fast", "slow")
		time.Sleep(200 * time.Minute)
		check("back after 200 minutes", ip, 5, "first", "fast", "slow")

		// The hits after the first one are too far apart to reach the other limits.
		check("another IP again", other, 1, "first")
		for range 5 {
			time.Sleep(25 * time.Minute)
			check("slow hits", other, 1)
		}
	})
}

// TestFailedLoginAlerts verifies when wrong web UI passwords cause an alert.
func TestFailedLoginAlerts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tdb := NewDB(config.ThreatFeed{Enabled: true})
		tdb.SetAlertRules([]config.AlertRule{
			{ID: "logins", Name: "Failed web UI logins", Type: config.AlertFailedLogins, Enabled: true, Hits: 3, Minutes: 15, QuietMinutes: 60},
			{ID: "off", Type: config.AlertFailedLogins, Hits: 1, Minutes: 15, QuietMinutes: 60},
			{ID: "hits", Type: config.AlertExcessiveHits, Enabled: true, Hits: 1, Minutes: 15, QuietMinutes: 60},
		})

		// check enters wrong passwords, a minute apart, and compares the alerts.
		check := func(name string, ip string, attempts int, want ...string) {
			t.Helper()
			var got []string
			for range attempts {
				tdb.FailedLogin(netip.MustParseAddr(ip))
				for len(tdb.alertQueue) > 0 {
					alert := <-tdb.alertQueue
					got = append(got, alert.RuleID+": "+alert.Activity())
				}
				time.Sleep(time.Minute)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: got alerts %q, want %q", name, got, want)
			}
		}

		const alert = "logins: Entered the wrong password 3 times in 2 minutes"
		check("two attempts", "192.168.1.10", 2)
		check("another IP", "192.168.1.20", 2)
		check("third attempt", "::ffff:192.168.1.10", 1, "logins: Entered the wrong password 3 times in 4 minutes")
		check("still trying", "192.168.1.10", 100)
		time.Sleep(61 * time.Minute)
		check("back after an hour", "192.168.1.10", 3, alert)

		// The count starts over if the attempts are too far apart.
		check("two attempts", "192.168.1.30", 2)
		time.Sleep(15 * time.Minute)
		check("too far apart", "192.168.1.30", 2)
		check("third attempt", "192.168.1.30", 1, alert)

		// Old IPs are removed, and nothing is added to the threat feed.
		time.Sleep(25 * time.Hour)
		check("a day later", "192.168.1.40", 1)
		if len(tdb.failedLogins) != 1 || len(tdb.entries) != 0 {
			t.Errorf("got %d IPs with failed logins and %d in the threat feed, want 1 and 0", len(tdb.failedLogins), len(tdb.entries))
		}
	})
}
