package threatfeed

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/r-smith/deceptifeed/internal/config"
)

// eventQueueSize is the maximum number of events waiting to be checked.
const eventQueueSize = 1024

// Event is activity on a honeypot that can cause an alert.
type Event interface {
	// source returns the IP that caused the event, and the honeypot's port.
	source() (netip.Addr, uint16)

	// matches returns whether the event matches an alert rule.
	matches(rule *config.AlertRule) bool

	// alert returns the alert to create for a matching rule.
	alert(rule *config.AlertRule) Alert
}

// Connection is a connection to a honeypot.
type Connection struct {
	IP   netip.Addr
	Port uint16
	Type config.ServerType
}

func (c Connection) source() (netip.Addr, uint16) { return c.IP, c.Port }

func (c Connection) matches(rule *config.AlertRule) bool { return rule.Type == config.AlertConnection }

func (c Connection) alert(rule *config.AlertRule) Alert {
	return newAlert(rule, alertConnection, c.IP, map[string]any{
		"honeypot": strings.ToUpper(c.Type.String()),
		"port":     c.Port,
	})
}

// SSHLogin is an attempt to log in to an SSH honeypot.
type SSHLogin struct {
	IP       netip.Addr
	Port     uint16
	Username string

	// Password is blank if HasPassword is false, such as for a login that uses
	// a key.
	Password    string
	HasPassword bool
}

func (l SSHLogin) source() (netip.Addr, uint16) { return l.IP, l.Port }

func (l SSHLogin) matches(rule *config.AlertRule) bool {
	if rule.Type != config.AlertSSHLogin || !matchesAny(rule.Usernames, l.Username) {
		return false
	}
	return len(rule.Passwords) == 0 || (l.HasPassword && matchesAny(rule.Passwords, l.Password))
}

// alert returns an alert without the password, since alerts are shown in more
// places than the honeypot's log.
func (l SSHLogin) alert(rule *config.AlertRule) Alert {
	return newAlert(rule, alertSSHLogin, l.IP, map[string]any{
		"username": printable(l.Username),
		"port":     l.Port,
	})
}

// CheckAlerts checks if an event causes any alerts. The work is done in the
// background, so it never blocks. If too many events are waiting, the event is
// skipped.
func (tdb *DB) CheckAlerts(e Event) {
	if !tdb.settings.Load().Enabled {
		return
	}
	select {
	case tdb.eventQueue <- e:
	default:
	}
}

// alertKey identifies an IP's activity for an alert rule.
type alertKey struct {
	ruleID string
	ip     netip.Addr
}

// startEvents checks events as they arrive in the event queue.
func (tdb *DB) startEvents() {
	// lastMatch is when each IP last matched each rule.
	lastMatch := make(map[alertKey]time.Time)

	cleanup := time.NewTicker(time.Hour)
	defer cleanup.Stop()
	for {
		select {
		case e := <-tdb.eventQueue:
			tdb.checkEvent(e, lastMatch)
		case <-cleanup.C:
			// Remove the entries that are too old to matter to any rule.
			maps.DeleteFunc(lastMatch, func(_ alertKey, last time.Time) bool {
				return time.Since(last) > config.MaxAlertMinutes*time.Minute
			})
		}
	}
}

// checkEvent queues an alert for each rule that the event matches. An IP must
// have no matches for the rule's quiet time before it can cause the same alert
// again.
func (tdb *DB) checkEvent(e Event, lastMatch map[alertKey]time.Time) {
	ip, port := e.source()
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap().WithZone("")
	isExcluded := tdb.exclude.contains(ip)

	now := time.Now()
	rules := *tdb.alertRules.Load()
	for i := range rules {
		rule := &rules[i]
		if !rule.Enabled || (isExcluded && !rule.IncludeExcluded) || !rule.AllowsSource(ip) || !rule.AllowsHoneypot(port) {
			continue
		}
		if !e.matches(rule) {
			continue
		}

		key := alertKey{rule.ID, ip}
		last, found := lastMatch[key]
		lastMatch[key] = now
		if !found || now.Sub(last) > time.Duration(rule.QuietMinutes)*time.Minute {
			tdb.alertQueue <- e.alert(rule)
		}
	}
}

// matchesAny returns whether a value matches any of the patterns. Everything
// matches if there are no patterns.
func matchesAny(patterns []string, value string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(pattern string) bool {
		return matchesPattern(pattern, value)
	})
}

// matchesPattern returns whether a value matches a pattern, ignoring case. In
// the pattern, "*" matches any text.
func matchesPattern(pattern string, value string) bool {
	value = strings.ToLower(value)
	parts := strings.Split(strings.ToLower(pattern), "*")
	if len(parts) == 1 {
		return value == parts[0]
	}

	// The value must start with the first part and end with the last part. The
	// others can be anywhere in between, in the same order.
	last := len(parts) - 1
	value, ok := strings.CutPrefix(value, parts[0])
	for _, part := range parts[1:last] {
		if ok {
			_, value, ok = strings.Cut(value, part)
		}
	}
	return ok && strings.HasSuffix(value, parts[last])
}

// printable returns text from a client that's safe to show in an alert. Long
// text is shortened, and characters that can't be displayed are replaced.
func printable(s string) string {
	const limit = 100

	runes := []rune(s)
	if len(runes) > limit {
		runes = append(runes[:limit], '…')
	}
	for i, r := range runes {
		if !unicode.IsPrint(r) {
			runes[i] = unicode.ReplacementChar
		}
	}
	return string(runes)
}
