package threatfeed

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestApply verifies that new settings are used right away.
func TestApply(t *testing.T) {
	dir := t.TempDir()
	settings := config.ThreatFeed{
		Enabled:           true,
		IsPrivateIncluded: true,
		DatabasePath:      filepath.Join(dir, "old.csv"),
		ExcludeListPath:   filepath.Join(dir, "old.txt"),
	}
	tdb := NewDB(settings)
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "10.0.0.1"} {
		tdb.Update(netip.MustParseAddr(ip))
	}
	if got := len(tdb.Snapshot(Options{})); got != 3 {
		t.Fatalf("got %d IPs, want 3", got)
	}

	// The new exclude list is older than the current one.
	excludePath := filepath.Join(dir, "new.txt")
	if err := os.WriteFile(excludePath, []byte("203.0.113.2\n"), 0644); err != nil {
		t.Fatal(err)
	}
	lastYear := time.Now().AddDate(-1, 0, 0)
	if err := os.Chtimes(excludePath, lastYear, lastYear); err != nil {
		t.Fatal(err)
	}

	settings.IsPrivateIncluded = false
	settings.DatabasePath = filepath.Join(dir, "new.csv")
	settings.ExcludeListPath = excludePath
	tdb.Apply(settings)

	got := tdb.Snapshot(Options{})
	if len(got) != 1 || got[0].IP.String() != "203.0.113.1" {
		t.Errorf("got %v, want only 203.0.113.1", got)
	}
	data, err := os.ReadFile(settings.DatabasePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "203.0.113.1") {
		t.Error("the threatfeed wasn't saved to the new file")
	}

	// Without an exclude list, nothing is excluded.
	settings.ExcludeListPath = ""
	tdb.Apply(settings)
	if got := len(tdb.Snapshot(Options{})); got != 2 {
		t.Errorf("got %d IPs without an exclude list, want 2", got)
	}
}

// TestApplyReportTime verifies that new report times are used without waiting
// for the old ones.
func TestApplyReportTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var settings config.ThreatFeed
		settings.Reporting.Daily.Hour = start.Add(9 * time.Hour).Hour()
		settings.Reporting.Weekly.Hour = settings.Reporting.Daily.Hour
		settings.Reporting.Weekly.Weekday = start.AddDate(0, 0, 3).Weekday()
		tdb := NewDB(settings)
		tdb.reporter = newReporter(tdb)

		var daily, weekly time.Duration
		go func() {
			tdb.reporter.waitForDaily()
			daily = time.Since(start)
		}()
		go func() {
			tdb.reporter.waitForWeekly()
			weekly = time.Since(start)
		}()
		synctest.Wait()

		settings.Reporting.Daily.Hour = start.Add(2 * time.Hour).Hour()
		settings.Reporting.Weekly.Hour = settings.Reporting.Daily.Hour
		settings.Reporting.Weekly.Weekday = start.AddDate(0, 0, 1).Weekday()
		tdb.Apply(settings)

		time.Sleep(10 * 24 * time.Hour)
		synctest.Wait()
		if daily > 2*time.Hour {
			t.Errorf("daily report ran after %v, want 2h or less", daily)
		}
		if weekly > 26*time.Hour {
			t.Errorf("weekly report ran after %v, want 26h or less", weekly)
		}
		if daily == 0 || weekly == 0 {
			t.Error("a report didn't run")
		}
	})
}
