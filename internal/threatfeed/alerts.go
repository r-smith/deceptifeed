package threatfeed

import (
	"net/netip"
	"time"
)

const (
	// maxAlerts is the maximum number of alerts to keep.
	maxAlerts = 50

	// excessiveHits is the number of hits from an IP within alertWindow that
	// triggers an alert.
	excessiveHits = 1000

	// alertWindow is the time period for counting hits. It is also how long an
	// IP must be inactive before it can trigger another alert.
	alertWindow = time.Hour

	// alertQueueSize is the maximum number of alerts waiting to be recorded.
	alertQueueSize = 32
)

type alertCategory int

const (
	alertUnknown = iota
	alertExcessiveHits
)

func (a alertCategory) String() string {
	switch a {
	case alertExcessiveHits:
		return "excessive hits"
	default:
		return "unknown alert"
	}
}

// alert represents a notable security event detected by the threatfeed.
type alert struct {
	Timestamp time.Time      `json:"timestamp"`
	IP        netip.Addr     `json:"ip"`
	Category  alertCategory  `json:"category"`
	Data      map[string]any `json:"data"`
}

// newExcessiveHitsAlert returns an alert for an IP that reached the given
// number of hits over the elapsed time.
func newExcessiveHitsAlert(ip netip.Addr, hits int, elapsed time.Duration) alert {
	return alert{
		Timestamp: time.Now(),
		IP:        ip,
		Category:  alertExcessiveHits,
		Data: map[string]any{
			"hits":     hits,
			"duration": elapsed.Round(time.Second).String(),
		},
	}
}

// queueAlert adds an alert to the queue. It never blocks. If the queue is
// full, the alert is dropped.
func (tdb *DB) queueAlert(a alert) {
	select {
	case tdb.alertQueue <- a:
	default:
	}
}
