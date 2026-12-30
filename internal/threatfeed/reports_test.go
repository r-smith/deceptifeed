package threatfeed

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestAlertHistory verifies how many alerts are kept, and that the Atom feed
// only has the latest ones.
func TestAlertHistory(t *testing.T) {
	const total = maxAlerts + 5

	tdb := NewDB(config.ThreatFeed{Enabled: true})
	tdb.SetAlertRules(nil)
	rpt := newReporter(tdb)
	queue := make(chan Alert, total)
	for i := range total {
		queue <- Alert{
			Timestamp: time.Now(),
			IP:        netip.MustParseAddr("203.0.113.1"),
			Name:      fmt.Sprintf("#%d.", i),
		}
	}
	close(queue)
	tdb.alertQueue = queue
	rpt.startAlerts()

	alerts := rpt.Alerts()
	if len(alerts) != maxAlerts {
		t.Fatalf("got %d alerts, want %d", len(alerts), maxAlerts)
	}
	if first, last := alerts[0].Name, alerts[len(alerts)-1].Name; first != fmt.Sprintf("#%d.", total-1) || last != "#5." {
		t.Errorf("got alerts from %s to %s, want the latest ones, newest first", first, last)
	}

	w := httptest.NewRecorder()
	rpt.ServeAtom(w, httptest.NewRequest("GET", "/reports/alerts.xml", nil))
	body := w.Body.String()
	if got := strings.Count(body, "<entry>"); got != maxAtomAlerts {
		t.Errorf("got %d entries in the feed, want %d", got, maxAtomAlerts)
	}
	for name, want := range map[string]bool{
		fmt.Sprintf("#%d.", total-1):               true,
		fmt.Sprintf("#%d.", total-maxAtomAlerts):   true,
		fmt.Sprintf("#%d.", total-maxAtomAlerts-1): false,
	} {
		if strings.Contains(body, name) != want {
			t.Errorf("whether the feed has alert %s: got %t, want %t", name, !want, want)
		}
	}
}
