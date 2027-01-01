package threatfeed

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

const (
	// maxAlerts is the maximum number of alerts to keep.
	maxAlerts = 500

	// maxAtomAlerts is the maximum number of alerts in the Atom feed.
	maxAtomAlerts = 50

	// alertQueueSize is the maximum number of alerts waiting to be recorded.
	alertQueueSize = 32
)

type alertCategory int

const (
	alertUnknown = iota
	alertExcessiveHits
	alertSSHLogin
	alertConnection
	alertHTTPRequest
	alertFailedLogins
)

// String returns the type of alert rule that the category is for.
func (c alertCategory) String() string {
	switch c {
	case alertSSHLogin:
		return string(config.AlertSSHLogin)
	case alertConnection:
		return string(config.AlertConnection)
	case alertHTTPRequest:
		return string(config.AlertHTTPRequest)
	case alertFailedLogins:
		return string(config.AlertFailedLogins)
	default:
		return string(config.AlertExcessiveHits)
	}
}

// Alert represents a notable security event detected by the threatfeed.
type Alert struct {
	Timestamp time.Time      `json:"timestamp"`
	IP        netip.Addr     `json:"ip"`
	Category  alertCategory  `json:"category"`
	RuleID    string         `json:"rule_id,omitempty"`
	Name      string         `json:"name,omitempty"`
	Data      map[string]any `json:"data"`
}

// DisplayName returns the name of the alert. Alerts from version 0.80.0 and
// earlier don't have a name.
func (a Alert) DisplayName() string {
	return cmp.Or(a.Name, "High activity")
}

// Title returns a one-line summary of the alert.
func (a Alert) Title() string {
	return fmt.Sprintf("%s from %s", a.DisplayName(), a.IP)
}

// These return what the alert is for. They're used by the templates.
func (a Alert) IsSSHLogin() bool     { return a.Category == alertSSHLogin }
func (a Alert) IsConnection() bool   { return a.Category == alertConnection }
func (a Alert) IsHTTPRequest() bool  { return a.Category == alertHTTPRequest }
func (a Alert) IsFailedLogins() bool { return a.Category == alertFailedLogins }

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

// Activity returns a short description of what caused the alert.
func (a Alert) Activity() string {
	switch a.Category {
	case alertSSHLogin:
		return fmt.Sprintf("Tried to log in as %v", a.Data["username"])
	case alertHTTPRequest:
		return fmt.Sprintf("Requested %v", a.Data["path"])
	case alertConnection:
		return fmt.Sprintf("Connected to %v on port %v", a.Data["honeypot"], a.Data["port"])
	case alertFailedLogins:
		if fmt.Sprint(a.Data["attempts"]) == "1" {
			return "Entered the wrong password"
		}
		return fmt.Sprintf("Entered the wrong password %v times in %s", a.Data["attempts"], a.Duration())
	default:
		return fmt.Sprintf("%v hits in %s", a.Data["hits"], a.Duration())
	}
}

// newAlert returns an alert for an IP that was caused by the given rule.
func newAlert(rule *config.AlertRule, category alertCategory, ip netip.Addr, data map[string]any) Alert {
	return Alert{
		Timestamp: time.Now(),
		IP:        ip,
		Category:  category,
		RuleID:    rule.ID,
		Name:      rule.Name,
		Data:      data,
	}
}

// newExcessiveHitsAlert returns an alert for an IP that reached the given
// number of hits over the elapsed time.
func newExcessiveHitsAlert(rule *config.AlertRule, ip netip.Addr, hits int, elapsed time.Duration) Alert {
	return newAlert(rule, alertExcessiveHits, ip, map[string]any{
		"hits":     hits,
		"duration": elapsed.Round(time.Second).String(),
	})
}

// newFailedLoginsAlert returns an alert for an IP that reached the given number
// of failed logins over the elapsed time.
func newFailedLoginsAlert(rule *config.AlertRule, ip netip.Addr, attempts int, elapsed time.Duration) Alert {
	return newAlert(rule, alertFailedLogins, ip, map[string]any{
		"attempts": attempts,
		"duration": elapsed.Round(time.Second).String(),
	})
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

// checkActivity counts a new hit, or a failed login, and queues an alert for each
// rule of that type where the IP reached the limit. It must be called before
// lastSeen is updated.
func (tdb *DB) checkActivity(t *threat, ip netip.Addr, now time.Time, alertType config.AlertType) {
	rules := *tdb.alertRules.Load()
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled || rule.Type != alertType {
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
			if alertType == config.AlertFailedLogins {
				tdb.queueAlert(newFailedLoginsAlert(rule, ip, s.hits, now.Sub(s.start)))
			} else {
				tdb.queueAlert(newExcessiveHitsAlert(rule, ip, s.hits, now.Sub(s.start)))
			}
		}
	}
}

// FailedLogin counts a wrong password entered in the web UI and checks if it
// causes any alerts.
func (tdb *DB) FailedLogin(ip netip.Addr) {
	ip = ip.Unmap().WithZone("")
	now := time.Now()
	tdb.failedLoginsMu.Lock()
	defer tdb.failedLoginsMu.Unlock()

	// Remove the IPs that are too old to matter to any rule.
	maps.DeleteFunc(tdb.failedLogins, func(_ netip.Addr, t *threat) bool {
		return now.Sub(t.lastSeen) > config.MaxAlertMinutes*time.Minute
	})

	t, found := tdb.failedLogins[ip]
	if !found {
		t = &threat{}
		tdb.failedLogins[ip] = t
	}
	tdb.checkActivity(t, ip, now, config.AlertFailedLogins)
	t.lastSeen = now
}

// queueAlert adds an alert to the queue. It never blocks. If the queue is
// full, the alert is dropped.
func (tdb *DB) queueAlert(a Alert) {
	select {
	case tdb.alertQueue <- a:
	default:
	}
}
