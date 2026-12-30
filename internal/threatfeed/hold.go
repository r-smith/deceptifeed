package threatfeed

import (
	"fmt"
	"slices"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// holdTimes are how long to hold alerts from the same rule after one is sent. The
// last one repeats for as long as there are more.
var holdTimes = []time.Duration{1 * time.Minute, 15 * time.Minute, 30 * time.Minute}

// maxHeld is the maximum number of alerts to hold for each rule. The rest are only
// counted.
const maxHeld = 100

// heldAlerts are alerts from the same rule that are sent together.
type heldAlerts struct {
	Alerts []Alert
	Count  int // Includes the alerts that aren't in Alerts.
	Last   time.Time
}

// Extra returns how many alerts were only counted.
func (h heldAlerts) Extra() int { return h.Count - len(h.Alerts) }

// First returns the first alert.
func (h heldAlerts) First() Alert { return h.Alerts[0] }

// Period describes when the alerts happened.
func (h heldAlerts) Period() string {
	first := h.First().Timestamp
	start, end := first.Format("3:04 PM"), h.Last.Format("3:04 PM")
	if start == end {
		return fmt.Sprintf("on %s at %s", first.Format("January 2, 2006"), start)
	}
	return fmt.Sprintf("on %s from %s to %s", first.Format("January 2, 2006"), start, end)
}

// notifyAlert sends an alert to the notifications picked for its rule. If one
// from the same rule was sent recently, the alert is held and sent later with
// any others.
func (rpt *Reporter) notifyAlert(alert Alert) {
	if len(rpt.notifyIDs(alert.RuleID)) == 0 {
		return
	}

	rpt.heldMu.Lock()
	held, isHolding := rpt.held[alert.RuleID]
	if isHolding {
		if len(held.Alerts) < maxHeld {
			held.Alerts = append(held.Alerts, alert)
		}
		held.Count++
		held.Last = alert.Timestamp
	} else {
		rpt.held[alert.RuleID] = &heldAlerts{}
	}
	rpt.heldMu.Unlock()

	if !isHolding {
		rpt.sendAlerts(alert.RuleID, heldAlerts{Alerts: []Alert{alert}, Count: 1})
		go rpt.sendHeldAlerts(alert.RuleID)
	}
}

// sendHeldAlerts runs after a rule's first alert is sent. It waits for each time
// in holdTimes, then sends any alerts that came in while waiting. If there
// weren't any, it stops, and the rule's next alert is sent right away. The first
// wait is short, so it never stops there.
func (rpt *Reporter) sendHeldAlerts(ruleID string) {
	for i := 0; ; i++ {
		time.Sleep(holdTimes[min(i, len(holdTimes)-1)])

		rpt.heldMu.Lock()
		held := *rpt.held[ruleID]
		if held.Count == 0 {
			if i == 0 {
				rpt.heldMu.Unlock()
				continue
			}
			delete(rpt.held, ruleID)
			rpt.heldMu.Unlock()
			return
		}
		rpt.held[ruleID] = &heldAlerts{}
		rpt.heldMu.Unlock()

		rpt.sendAlerts(ruleID, held)
	}
}

// sendAlerts sends one or more alerts from the same rule as one message.
func (rpt *Reporter) sendAlerts(ruleID string, held heldAlerts) {
	ids := rpt.notifyIDs(ruleID)
	if len(ids) == 0 {
		return
	}

	msg, err := newAlertsMessage(held)
	if err != nil {
		console.Error(console.Feed, "Couldn't create the email for an alert: %v", err)
		return
	}
	rpt.db.notifier.Send(ids, msg)
}

// notifyIDs returns the IDs of the notifications picked for an alert rule.
func (rpt *Reporter) notifyIDs(ruleID string) []string {
	rules := *rpt.db.alertRules.Load()
	i := slices.IndexFunc(rules, func(rule config.AlertRule) bool { return rule.ID == ruleID })
	if i == -1 {
		return nil
	}
	return rules[i].Notify
}
