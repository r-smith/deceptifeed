package config

import (
	"fmt"
	"strings"
	"time"
)

// ThreatFeed defines the settings for the threatfeed server.
type ThreatFeed struct {
	Enabled           bool      `xml:"enabled"`
	Port              uint16    `xml:"port"`
	DatabasePath      string    `xml:"databasePath,omitempty"`
	ExcludeListPath   string    `xml:"excludeListPath,omitempty"`
	ExpiryHours       int       `xml:"threatExpiryHours"`
	IsPrivateIncluded bool      `xml:"includePrivateIPs"`
	EnableTLS         bool      `xml:"enableTLS"`
	CertPath          string    `xml:"certPath,omitempty"`
	KeyPath           string    `xml:"keyPath,omitempty"`
	Reporting         Reporting `xml:"reporting"`

	// WebAllowedIPs are the only private IP addresses and networks that can open
	// the web UI. If empty, any private IP address can.
	WebAllowedIPs []Network `xml:"webUI>allowedIP,omitempty"`

	// Access defines who can read the threatfeed.
	Access
}

// Reporting defines the settings for the threatfeed reports.
type Reporting struct {
	EnableAtom  bool           `xml:"enableRSS"`
	HistoryPath string         `xml:"historyPath,omitempty"`
	Daily       dailySchedule  `xml:"daily"`
	Weekly      weeklySchedule `xml:"weekly"`

	// Access defines who can read the Atom reports.
	Access
}

// dailySchedule stores the configuration for a recurring daily event.
type dailySchedule struct {
	Time   string `xml:"time,omitempty"`
	Hour   int    `xml:"-"`
	Minute int    `xml:"-"`

	// Notify has the IDs of the notifications to send the report to.
	Notify []string `xml:"notify,omitempty"`
}

// SameTime returns whether two schedules have the same time.
func (ds dailySchedule) SameTime(other dailySchedule) bool {
	return ds.Hour == other.Hour && ds.Minute == other.Minute
}

// weeklySchedule stores the configuration for a recurring weekly event. It
// extends dailySchedule to include a day of the week.
type weeklySchedule struct {
	dailySchedule
	Day     string       `xml:"day,omitempty"`
	Weekday time.Weekday `xml:"-"`
}

// SameTime returns whether two schedules have the same day and time.
func (ws weeklySchedule) SameTime(other weeklySchedule) bool {
	return ws.Weekday == other.Weekday && ws.dailySchedule.SameTime(other.dailySchedule)
}

// init prepares a daily schedule by parsing a time string and storing the
// result.
func (ds *dailySchedule) init() error {
	h, m, err := parseTime(ds.Time)
	if err != nil {
		return err
	}
	ds.Hour, ds.Minute = h, m
	return nil
}

// init prepares a weekly schedule by parsing day and time strings and storing
// the results.
func (ws *weeklySchedule) init() error {
	if err := ws.dailySchedule.init(); err != nil {
		return err
	}

	d, err := parseDay(ws.Day)
	if err != nil {
		return err
	}
	ws.Weekday = d
	return nil
}

// parseDay converts a string representation of a day (such as "Monday") into a
// time.Weekday.
func parseDay(s string) (time.Weekday, error) {
	if s == "" {
		return DefaultReportDay, nil
	}

	days := map[string]time.Weekday{
		"sunday":    time.Sunday,
		"monday":    time.Monday,
		"tuesday":   time.Tuesday,
		"wednesday": time.Wednesday,
		"thursday":  time.Thursday,
		"friday":    time.Friday,
		"saturday":  time.Saturday,
	}

	d, ok := days[strings.ToLower(strings.TrimSpace(s))]
	if !ok {
		return 0, fmt.Errorf("invalid <day>: '%s'", s)
	}
	return d, nil
}

// parseTime parses a time string in "HH:MM" format into hour and minute ints.
func parseTime(s string) (int, int, error) {
	if s == "" {
		return DefaultReportHour, 0, nil
	}

	var h, m int
	n, err := fmt.Sscanf(strings.TrimSpace(s), "%d:%d", &h, &m)
	if err != nil || n != 2 || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("invalid <time>: '%s'", s)
	}
	return h, m, nil
}
