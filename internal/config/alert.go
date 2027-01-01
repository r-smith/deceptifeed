package config

import (
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

// AlertType is the kind of activity that causes an alert.
type AlertType string

const (
	AlertExcessiveHits AlertType = "excessive-hits" // A high number of hits from one IP.
	AlertConnection    AlertType = "connection"     // A connection to any honeypot, except UDP.
	AlertSSHLogin      AlertType = "ssh-login"      // An attempt to log in to an SSH honeypot.
	AlertHTTPRequest   AlertType = "http-request"   // A request to an HTTP or HTTPS honeypot.
	AlertFailedLogins  AlertType = "failed-logins"  // Too many wrong web UI passwords from one IP.
)

// These are the highest values allowed.
const (
	MaxAlertHits    = 1_000_000
	MaxAlertMinutes = 1440 // 24 hours.
)

// Alerts holds the alert rules.
type Alerts struct {
	// XMLName is empty if the configuration file doesn't have any alert
	// settings. This is different from having settings with no rules.
	XMLName xml.Name    `xml:"alerts"`
	Rules   []AlertRule `xml:"alert"`
}

// AlertRule defines when an alert is created.
type AlertRule struct {
	// ID identifies the rule. It never changes, unlike the name.
	ID      string    `xml:"id,attr"`
	Type    AlertType `xml:"type,attr"`
	Name    string    `xml:"name"`
	Enabled bool      `xml:"enabled"`

	// Notify has the IDs of the notifications to send the alert to.
	Notify []string `xml:"notify,omitempty"`

	// QuietMinutes is how long an IP must be quiet after an alert before it can
	// cause the same one again.
	QuietMinutes int `xml:"quietMinutes,omitempty"`

	// These are used by AlertExcessiveHits and AlertFailedLogins. An alert is
	// created when an IP reaches this many hits within this many minutes.
	Hits    int `xml:"hits,omitempty"`
	Minutes int `xml:"minutes,omitempty"`

	// These limit which IPs can cause an alert. If FromPrivate is false and there
	// are no FromIPs, any IP can, except for IgnoreIPs. They aren't used by
	// AlertExcessiveHits or AlertFailedLogins.
	FromPrivate     bool      `xml:"fromPrivateIPs,omitempty"`
	FromIPs         []Network `xml:"fromIP,omitempty"`
	IgnoreIPs       []Network `xml:"ignoreIP,omitempty"`
	IncludeExcluded bool      `xml:"includeExcludedIPs,omitempty"`

	// Honeypots has the port numbers of the honeypots that can cause an alert. If
	// it's empty, any honeypot can. It isn't used by AlertExcessiveHits or
	// AlertFailedLogins.
	Honeypots []uint16 `xml:"honeypot,omitempty"`

	// These are used by AlertSSHLogin. An alert is created when a login matches
	// both. In each value, "*" matches any text. Anything matches if there are no
	// values.
	Usernames []string `xml:"username,omitempty"`
	Passwords []string `xml:"password,omitempty"`

	// Matches is used by AlertHTTPRequest. An alert is created when a request
	// matches at least one pattern for each target. If there are none, any
	// request matches.
	Matches []RequestMatch `xml:"match,omitempty"`
}

// AllowsSource returns whether an IP can cause an alert.
func (r *AlertRule) AllowsSource(ip netip.Addr) bool {
	hasIP := func(network Network) bool { return network.Contains(ip) }
	if slices.ContainsFunc(r.IgnoreIPs, hasIP) {
		return false
	}
	if !r.FromPrivate && len(r.FromIPs) == 0 {
		return true
	}
	return (r.FromPrivate && isPrivateIP(ip)) || slices.ContainsFunc(r.FromIPs, hasIP)
}

// AllowsHoneypot returns whether activity on the honeypot using the given port
// can cause an alert.
func (r *AlertRule) AllowsHoneypot(port uint16) bool {
	return len(r.Honeypots) == 0 || slices.Contains(r.Honeypots, port)
}

// ChangeHoneypotPort updates the alert rules after a honeypot's port is changed.
func (c *Config) ChangeHoneypotPort(before uint16, after uint16) {
	for i := range c.Alerts.Rules {
		ports := c.Alerts.Rules[i].Honeypots
		if index := slices.Index(ports, before); index != -1 {
			ports[index] = after
		}
	}
}

// RequestMatch is a value to look for in an HTTP request.
type RequestMatch struct {
	// Target is the part of the request to check: "method", "path", "query",
	// "host", "username", "password", or the name of a header.
	Target string `xml:"target,attr"`

	// Pattern is the value to match. "*" matches any text.
	Pattern string `xml:",chardata"`
}

// defaultAlertRules returns the rules to use if the configuration file doesn't
// have any alert settings.
func defaultAlertRules() []AlertRule {
	return []AlertRule{
		{
			ID:           "default",
			Type:         AlertExcessiveHits,
			Name:         "High activity",
			Enabled:      true,
			Hits:         1000,
			Minutes:      60,
			QuietMinutes: 60,
		},
		{
			// This is off by default because connections from private IPs are normal
			// on some networks, like when there's a proxy.
			ID:           "possible-intruder",
			Type:         AlertConnection,
			Name:         "Possible intruder",
			FromPrivate:  true,
			QuietMinutes: 60,
		},
		{
			ID:           "failed-logins",
			Type:         AlertFailedLogins,
			Name:         "Failed web UI logins",
			Enabled:      true,
			Hits:         3,
			Minutes:      30,
			QuietMinutes: 60,
		},
	}
}

// validateAlertRules returns an error if any alert rules have settings that
// can't be used.
func validateAlertRules(rules []AlertRule) error {
	var errs []error
	seenIDs := make(map[string]bool)

	for i, rule := range rules {
		if rule.ID == "" {
			errs = append(errs, fmt.Errorf("alert #%d needs an id", i+1))
		} else if seenIDs[rule.ID] {
			errs = append(errs, fmt.Errorf("alert #%d has the same id as another alert (%s)", i+1, rule.ID))
		}
		seenIDs[rule.ID] = true

		switch rule.Type {
		case AlertExcessiveHits, AlertFailedLogins:
			if rule.Hits < 1 || rule.Hits > MaxAlertHits {
				errs = append(errs, fmt.Errorf("invalid <hits> for alert #%d: %d; use a number between 1 and %d", i+1, rule.Hits, MaxAlertHits))
			}
			if rule.Minutes < 1 || rule.Minutes > MaxAlertMinutes {
				errs = append(errs, fmt.Errorf("invalid <minutes> for alert #%d: %d; use a number between 1 and %d", i+1, rule.Minutes, MaxAlertMinutes))
			}
		case AlertConnection, AlertSSHLogin:
		case AlertHTTPRequest:
			for _, match := range rule.Matches {
				if match.Target == "" {
					errs = append(errs, fmt.Errorf("a <match> for alert #%d needs a target", i+1))
				}
			}
		default:
			errs = append(errs, fmt.Errorf("invalid type for alert #%d: '%s'", i+1, rule.Type))
			continue
		}
		if rule.QuietMinutes < 1 || rule.QuietMinutes > MaxAlertMinutes {
			errs = append(errs, fmt.Errorf("invalid <quietMinutes> for alert #%d: %d; use a number between 1 and %d", i+1, rule.QuietMinutes, MaxAlertMinutes))
		}
	}
	return errors.Join(errs...)
}
