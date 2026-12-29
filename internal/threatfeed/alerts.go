package threatfeed

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

const (
	// maxAlerts is the maximum number of alerts to keep.
	maxAlerts = 50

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

// Alert represents a notable security event detected by the threatfeed.
type Alert struct {
	Timestamp time.Time      `json:"timestamp"`
	IP        netip.Addr     `json:"ip"`
	Category  alertCategory  `json:"category"`
	RuleID    string         `json:"rule_id,omitempty"`
	Data      map[string]any `json:"data"`
}

// Duration returns how long the activity lasted, in minutes.
func (a Alert) Duration() string {
	s, _ := a.Data["duration"].(string)
	d, _ := time.ParseDuration(s)
	if d < time.Minute {
		return "less than a minute"
	}

	minutes := int(d.Round(time.Minute).Minutes())
	if minutes == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// newExcessiveHitsAlert returns an alert for an IP that reached the given
// number of hits over the elapsed time.
func newExcessiveHitsAlert(ruleID string, ip netip.Addr, hits int, elapsed time.Duration) Alert {
	return Alert{
		Timestamp: time.Now(),
		IP:        ip,
		Category:  alertExcessiveHits,
		RuleID:    ruleID,
		Data: map[string]any{
			"hits":     hits,
			"duration": elapsed.Round(time.Second).String(),
		},
	}
}

// session counts the hits from an IP for an alert rule.
type session struct {
	ruleID string
	start  time.Time
	hits   int

	// alerted indicates an alert was created for the IP's current activity.
	alerted bool
}

// session returns the IP's session for an alert rule, adding it if needed.
func (t *threat) session(ruleID string, now time.Time) *session {
	for i := range t.sessions {
		if t.sessions[i].ruleID == ruleID {
			return &t.sessions[i]
		}
	}
	t.sessions = append(t.sessions, session{ruleID: ruleID, start: now})
	return &t.sessions[len(t.sessions)-1]
}

// checkActivity counts a new hit and queues an alert for each rule where the IP
// reached the limit. It must be called before lastSeen is updated.
func (tdb *DB) checkActivity(t *threat, ip netip.Addr, now time.Time, rules []config.AlertRule) {
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled || rule.Type != config.AlertExcessiveHits {
			continue
		}
		period := time.Duration(rule.Minutes) * time.Minute
		quietPeriod := time.Duration(rule.QuietMinutes) * time.Minute
		s := t.session(rule.ID, now)

		// Start over if the IP was quiet for long enough since the last alert.
		// Otherwise, only start counting again when the time period is over.
		if s.alerted && now.Sub(t.lastSeen) > quietPeriod {
			*s = session{ruleID: rule.ID, start: now}
		} else if now.Sub(s.start) > period {
			s.start = now
			s.hits = 0
		}

		s.hits++
		if s.hits >= rule.Hits && !s.alerted {
			s.alerted = true
			tdb.queueAlert(newExcessiveHitsAlert(rule.ID, ip, s.hits, now.Sub(s.start)))
		}
	}
}

// queueAlert adds an alert to the queue. It never blocks. If the queue is
// full, the alert is dropped.
func (tdb *DB) queueAlert(a Alert) {
	select {
	case tdb.alertQueue <- a:
	default:
	}
}
