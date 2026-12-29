package config

import (
	"encoding/xml"
	"errors"
	"fmt"
)

// AlertType is the kind of activity that causes an alert.
type AlertType string

// AlertExcessiveHits is for a high number of hits from one IP.
const AlertExcessiveHits AlertType = "excessive-hits"

// These are the highest values allowed for AlertExcessiveHits.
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

	// These are used by AlertExcessiveHits. An alert is created when an IP
	// reaches this many hits within this many minutes. The IP must then be quiet
	// for QuietMinutes before it can cause the alert again.
	Hits         int `xml:"hits,omitempty"`
	Minutes      int `xml:"minutes,omitempty"`
	QuietMinutes int `xml:"quietMinutes,omitempty"`
}

// defaultAlertRules returns the rules to use if the configuration file doesn't
// have any alert settings.
func defaultAlertRules() []AlertRule {
	return []AlertRule{{
		ID:           "default",
		Type:         AlertExcessiveHits,
		Name:         "High activity",
		Enabled:      true,
		Hits:         1000,
		Minutes:      60,
		QuietMinutes: 60,
	}}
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

		if rule.Type != AlertExcessiveHits {
			errs = append(errs, fmt.Errorf("invalid type for alert #%d: '%s'", i+1, rule.Type))
			continue
		}
		if rule.Hits < 1 || rule.Hits > MaxAlertHits {
			errs = append(errs, fmt.Errorf("invalid <hits> for alert #%d: %d; use a number between 1 and %d", i+1, rule.Hits, MaxAlertHits))
		}
		if rule.Minutes < 1 || rule.Minutes > MaxAlertMinutes {
			errs = append(errs, fmt.Errorf("invalid <minutes> for alert #%d: %d; use a number between 1 and %d", i+1, rule.Minutes, MaxAlertMinutes))
		}
		if rule.QuietMinutes < 1 || rule.QuietMinutes > MaxAlertMinutes {
			errs = append(errs, fmt.Errorf("invalid <quietMinutes> for alert #%d: %d; use a number between 1 and %d", i+1, rule.QuietMinutes, MaxAlertMinutes))
		}
	}
	return errors.Join(errs...)
}
