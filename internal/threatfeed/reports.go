package threatfeed

import (
	"cmp"
	"crypto/sha256"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// templateFS holds the templates for the Atom feeds and emails.
//
//go:embed templates
var templateFS embed.FS

// reportTemplates is the global cache for pre-compiled Atom feed and email
// templates.
var reportTemplates = template.Must(template.ParseFS(templateFS, "templates/*.html", "templates/atom/*.xml", "templates/email/*"))

// Report represents a snapshot of threatfeed statistics for a specific time.
type Report struct {
	Timestamp    time.Time `json:"timestamp"`
	FeedSize     int       `json:"feed_size"`
	NewIPs       int       `json:"new_ips"`
	ActiveIPs    int       `json:"active_ips"`
	Hits         int       `json:"hits"`
	MostHits     []ipScore `json:"most_hits,omitempty"`
	OldestActive []ipScore `json:"oldest_active,omitempty"`
}

// reportView is the data for the report templates.
type reportView struct {
	Report
	Interval reportInterval
}

// newReportViews returns the data for a list of reports.
func newReportViews(interval reportInterval, reports []Report) []reportView {
	views := make([]reportView, len(reports))
	for i, report := range reports {
		views[i] = reportView{Report: report, Interval: interval}
	}
	return views
}

// ID returns the text that identifies the report in its address.
func (r Report) ID() string {
	return r.Timestamp.UTC().Format("20060102T1504Z")
}

// ipScore pairs an IP address with a counter, used for ranking (such as: most
// hits or oldest active).
type ipScore struct {
	IP    netip.Addr `json:"ip"`
	Count int        `json:"count"`
}

// history serves as a container for recorded stats and alerts.
type history struct {
	AtomID string   `json:"atom_id"`
	Weekly []Report `json:"weekly_history"`
	Daily  []Report `json:"daily_history"`
	Hourly []Report `json:"hourly_history"`
	Alerts []Alert  `json:"alerts"`
}

// Reporter manages the reporting history, tracks statistics, coordinates
// alerting, and synchronizes saving to disk. It serves as the primary data
// source for Atom feeds.
type Reporter struct {
	sync.RWMutex
	db      *DB
	history *history
	diskMu  sync.Mutex

	// held has the alerts waiting to be sent, by rule ID. There's an entry for as
	// long as sendHeldAlerts is running for that rule.
	heldMu sync.Mutex
	held   map[string]*heldAlerts

	// These signal that a report's schedule was changed.
	dailyChanged  chan struct{}
	weeklyChanged chan struct{}
}

// newReporter initializes a new Reporter instance for the threatfeed database.
func newReporter(db *DB) *Reporter {
	return &Reporter{
		db: db,
		history: &history{
			Weekly: []Report{},
			Daily:  []Report{},
			Hourly: []Report{},
			Alerts: []Alert{},
		},
		held:          make(map[string]*heldAlerts),
		dailyChanged:  make(chan struct{}, 1),
		weeklyChanged: make(chan struct{}, 1),
	}
}

// settings returns the current reporting settings.
func (rpt *Reporter) settings() config.Reporting {
	return rpt.db.settings.Load().Reporting
}

// settingsChanged updates the reports after the settings are changed.
func (rpt *Reporter) settingsChanged(before config.Reporting, after config.Reporting) {
	notify := func(changed chan struct{}) {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	if !before.Daily.SameTime(after.Daily) {
		notify(rpt.dailyChanged)
	}
	if !before.Weekly.SameTime(after.Weekly) {
		notify(rpt.weeklyChanged)
	}

	if before.HistoryPath != after.HistoryPath {
		if err := rpt.save(); err != nil {
			console.Error(console.Feed, "Couldn't save report history: %v", err)
		}
	}
}

// reportInterval specifies the reporting period for data collection.
type reportInterval int

const (
	hourly reportInterval = iota + 1 // hourly data collection
	daily                            // daily data collection
	weekly                           // weekly data collection
)

func (i reportInterval) String() string {
	switch i {
	case hourly:
		return "hourly"
	case daily:
		return "daily"
	case weekly:
		return "weekly"
	default:
		return "unknown"
	}
}

func (i reportInterval) IsHourly() bool { return i == hourly }
func (i reportInterval) IsDaily() bool  { return i == daily }
func (i reportInterval) IsWeekly() bool { return i == weekly }

// run generates a report for the specified interval. It pulls the current
// threatfeed statistics, calculates IP rankings, updates the reporting
// history, saves the results to disk, and sends notifications.
func (rpt *Reporter) run(interval reportInterval) error {
	s, snaps := rpt.pullStats(interval)

	// Calculate IP rankings (most hits / oldest active).
	if interval == daily || interval == weekly {
		rankIPs(&s, snaps)
	}

	// Update the report history.
	rpt.Lock()
	switch interval {
	case hourly:
		rpt.history.Hourly = append(rpt.history.Hourly, s)
		if len(rpt.history.Hourly) > 48 {
			rpt.history.Hourly = rpt.history.Hourly[1:]
		}
	case daily:
		rpt.history.Daily = append(rpt.history.Daily, s)
		if len(rpt.history.Daily) > 30 {
			rpt.history.Daily = rpt.history.Daily[1:]
		}
	case weekly:
		rpt.history.Weekly = append(rpt.history.Weekly, s)
		if len(rpt.history.Weekly) > 24 {
			rpt.history.Weekly = rpt.history.Weekly[1:]
		}
	}
	rpt.Unlock()

	rpt.notifyReport(interval, s)

	// Save to disk.
	return rpt.save()
}

// ipSnapshot is a copy of an IP address entry from the threatfeed database.
// Used for ranking and reporting statistics.
type ipSnapshot struct {
	ip   netip.Addr
	hits int
	age  time.Duration
}

// pullStats extracts threatfeed statistics for the specified interval and
// resets the per-IP hit counters to prepare for the next reporting period.
func (rpt *Reporter) pullStats(interval reportInterval) (Report, []ipSnapshot) {
	now := time.Now()
	var threshold time.Time
	switch interval {
	case hourly:
		threshold = now.Add(-time.Hour)
	case daily:
		threshold = now.AddDate(0, 0, -1)
	case weekly:
		threshold = now.AddDate(0, 0, -7)
	}

	rpt.db.Lock()
	defer rpt.db.Unlock()

	s := Report{
		Timestamp: now,
		FeedSize:  len(rpt.db.entries),
	}

	var snaps []ipSnapshot
	if interval != hourly {
		snaps = make([]ipSnapshot, 0, s.FeedSize)
	}

	for ip, entry := range rpt.db.entries {
		if rpt.db.exclude.contains(ip) {
			continue
		}

		if entry.added.After(threshold) {
			s.NewIPs++
		}
		if entry.lastSeen.After(threshold) {
			s.ActiveIPs++
		}

		switch interval {
		case daily:
			s.Hits += entry.dailyHits
			snaps = append(snaps, ipSnapshot{
				ip:   ip,
				hits: entry.dailyHits,
				age:  now.Sub(entry.added),
			})
			entry.dailyHits = 0
		case weekly:
			s.Hits += entry.weeklyHits
			snaps = append(snaps, ipSnapshot{
				ip:   ip,
				hits: entry.weeklyHits,
				age:  now.Sub(entry.added),
			})
			entry.weeklyHits = 0
		}
	}

	if interval == hourly {
		s.Hits = rpt.db.hourlyHits
		rpt.db.hourlyHits = 0
	}

	rpt.db.hasChanged.Store(true)
	return s, snaps
}

// rankIPs updates the provided report statistic with the top 5 most active and
// oldest entries from the provided slice of IP snapshots.
func rankIPs(s *Report, snaps []ipSnapshot) {
	if len(snaps) == 0 {
		return
	}
	limit := min(len(snaps), 5)

	// Rank by most hits.
	slices.SortFunc(snaps, func(a, b ipSnapshot) int {
		return cmp.Compare(b.hits, a.hits)
	})
	for i := range limit {
		s.MostHits = append(s.MostHits, ipScore{
			IP:    snaps[i].ip,
			Count: snaps[i].hits,
		})
	}

	// Rank by oldest active.
	slices.SortFunc(snaps, func(a, b ipSnapshot) int {
		return cmp.Compare(b.age, a.age)
	})
	for i := range limit {
		s.OldestActive = append(s.OldestActive, ipScore{
			IP:    snaps[i].ip,
			Count: int(snaps[i].age.Hours() / 24),
		})
	}
}

// load restores saved statistics and alerts from disk during startup. It also
// ensures a persistent Atom ID exists and creates an initial history file if
// it's missing.
func (rpt *Reporter) load() {
	data, err := os.ReadFile(rpt.settings().HistoryPath)

	rpt.Lock()

	if err == nil {
		_ = json.Unmarshal(data, rpt.history)
	}

	// Generate a new Atom ID, if needed.
	needSave := false
	if rpt.history.AtomID == "" {
		rpt.history.AtomID = generateAtomID()
		needSave = true
	}

	// Ensure slices are never nil.
	if rpt.history.Weekly == nil {
		rpt.history.Weekly = []Report{}
	}
	if rpt.history.Daily == nil {
		rpt.history.Daily = []Report{}
	}
	if rpt.history.Hourly == nil {
		rpt.history.Hourly = []Report{}
	}
	if rpt.history.Alerts == nil {
		rpt.history.Alerts = []Alert{}
	}

	rpt.Unlock()

	if needSave {
		if err := rpt.save(); err != nil {
			console.Error(console.Feed, "Couldn't save initial report file: %v", err)
		}
	}
}

// save records the in-memory reporting state (statistics and alerts) to disk.
func (rpt *Reporter) save() error {
	path := rpt.settings().HistoryPath
	if path == "" {
		return nil
	}

	rpt.diskMu.Lock()
	defer rpt.diskMu.Unlock()

	// Encode to JSON.
	rpt.RLock()
	data, err := json.MarshalIndent(rpt.history, "", "  ")
	rpt.RUnlock()
	if err != nil {
		return fmt.Errorf("failed to encode json: %w", err)
	}

	// Prepare a temp file.
	tmpFile := path + ".tmp"
	f, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("failed to open temp file: %w", err)
	}
	defer os.Remove(tmpFile)
	defer f.Close()

	// Write the data.
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("failed to write temp file: %w", err)
	}

	// Commit to storage and close the temp file.
	if err := f.Sync(); err != nil {
		return fmt.Errorf("failed to sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed to close temp file: %w", err)
	}

	// Replace (or create) the history file with the temp file.
	if err := os.Rename(tmpFile, path); err != nil {
		return fmt.Errorf("failed to commit history file: %w", err)
	}

	return nil
}

// startHourly initializes a background ticker that records a new statistics
// snapshot once per hour.
func (rpt *Reporter) startHourly() {
	// Sleep until the top of the next hour. This ensures we don't record
	// partial hours.
	nextHour := time.Now().Truncate(time.Hour).Add(time.Hour)
	time.Sleep(time.Until(nextHour))

	rpt.db.Lock()
	rpt.db.hourlyHits = 0
	rpt.db.Unlock()
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for range ticker.C {
		err := rpt.run(hourly)
		if err != nil {
			console.Error(console.Feed, "Couldn't save hourly statistics: %v", err)
		}
	}
}

// startDaily initializes a background timer that records a new statistics
// snapshot once per day.
func (rpt *Reporter) startDaily() {
	for {
		rpt.waitForDaily()

		if err := rpt.run(daily); err != nil {
			console.Error(console.Feed, "Couldn't save daily statistics: %v", err)
		}
	}
}

// startWeekly initializes a background timer that records a new statistics
// snapshot once per week.
func (rpt *Reporter) startWeekly() {
	for {
		rpt.waitForWeekly()

		if err := rpt.run(weekly); err != nil {
			console.Error(console.Feed, "Couldn't save weekly statistics: %v", err)
		}
	}
}

// waitForDaily waits until it's time for the daily report. It starts over if
// the time is changed.
func (rpt *Reporter) waitForDaily() {
	for {
		at := rpt.settings().Daily
		if waitUntil(nextTime(-1, at.Hour, at.Minute), rpt.dailyChanged) {
			return
		}
	}
}

// waitForWeekly waits until it's time for the weekly report. It starts over if
// the day or time is changed.
func (rpt *Reporter) waitForWeekly() {
	for {
		at := rpt.settings().Weekly
		if waitUntil(nextTime(at.Weekday, at.Hour, at.Minute), rpt.weeklyChanged) {
			return
		}
	}
}

// waitUntil waits until the target time. It returns false if the schedule is
// changed first.
func waitUntil(target time.Time, changed <-chan struct{}) bool {
	// A long timer can go off slightly before the target time. If it does, wait
	// again so a report is only made once.
	for time.Now().Before(target) {
		select {
		case <-time.After(time.Until(target)):
		case <-changed:
			return false
		}
	}
	return true
}

// startAlerts records alerts as they arrive in the alert queue, and sends
// notifications for them. Only the most recent alerts are kept.
func (rpt *Reporter) startAlerts() {
	for a := range rpt.db.alertQueue {
		rpt.Lock()
		rpt.history.Alerts = append(rpt.history.Alerts, a)
		if len(rpt.history.Alerts) > maxAlerts {
			rpt.history.Alerts = rpt.history.Alerts[1:]
		}
		rpt.Unlock()

		rpt.notifyAlert(a)

		if err := rpt.save(); err != nil {
			console.Error(console.Feed, "Couldn't save alerts: %v", err)
		}
	}
}

// Reports returns the saved daily, weekly, or hourly reports, newest first. It
// returns nil for any other interval.
func (rpt *Reporter) Reports(interval string) []Report {
	rpt.RLock()
	defer rpt.RUnlock()

	var reports []Report
	switch interval {
	case "daily":
		reports = slices.Clone(rpt.history.Daily)
	case "weekly":
		reports = slices.Clone(rpt.history.Weekly)
	case "hourly":
		reports = slices.Clone(rpt.history.Hourly)
	}
	slices.Reverse(reports)
	return reports
}

// Alerts returns the saved alerts, newest first.
func (rpt *Reporter) Alerts() []Alert {
	rpt.RLock()
	defer rpt.RUnlock()

	alerts := slices.Clone(rpt.history.Alerts)
	slices.Reverse(alerts)
	return alerts
}

// ServeAtom generates an Atom XML feed from the reporting history (statistics
// and alerts). It identifies the report type by path and is the endpoint used
// by clients to subscribe to Atom feeds.
func (rpt *Reporter) ServeAtom(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/reports/")
	var records any
	var id string
	var tmpl string
	var updated time.Time
	var interval reportInterval

	rpt.RLock()
	switch path {
	case "hourly.xml":
		records = newReportViews(hourly, rpt.history.Hourly)
		interval = hourly
		tmpl = "reports.xml"
	case "daily.xml":
		records = newReportViews(daily, rpt.history.Daily)
		interval = daily
		tmpl = "reports.xml"
	case "weekly.xml":
		records = newReportViews(weekly, rpt.history.Weekly)
		interval = weekly
		tmpl = "reports.xml"
	case "alerts.xml":
		alerts := rpt.history.Alerts
		records = slices.Clone(alerts[max(0, len(alerts)-maxAtomAlerts):])
		tmpl = "alerts.xml"
	default:
		rpt.RUnlock()
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	id = rpt.history.AtomID
	rpt.RUnlock()

	// Reverse the slices. Atom feeds typically list newest entries first.
	switch v := records.(type) {
	case []reportView:
		if len(v) > 0 {
			updated = v[len(v)-1].Timestamp
			slices.Reverse(v)
		}
	case []Alert:
		if len(v) > 0 {
			updated = v[len(v)-1].Timestamp
			slices.Reverse(v)
		}
	}

	// Default updated to now if slices were empty.
	if updated.IsZero() {
		updated = time.Now()
	}

	proto := "http://"
	if r.TLS != nil {
		proto = "https://"
	}

	// Each feed links to the web page with the same name. For example, daily.xml
	// links to /reports/daily.
	page := strings.TrimSuffix(path, ".xml")

	// The feed's own address includes the token, if there is one.
	if token := rpt.settings().Token; token != "" {
		path += "?token=" + url.QueryEscape(token)
	}

	data := struct {
		Records  any
		ID       string
		Updated  time.Time
		Link     string
		Path     string
		Page     string
		Interval reportInterval
	}{
		Records:  records,
		ID:       id,
		Updated:  updated,
		Link:     proto + r.Host,
		Path:     path,
		Page:     page,
		Interval: interval,
	}

	w.Header().Set("Content-Type", "application/atom+xml")
	_ = reportTemplates.ExecuteTemplate(w, tmpl, data)
}

// nextTime returns the next occurrence of a specific weekday and time. For daily
// tasks, pass -1 as the targetDay.
func nextTime(targetDay time.Weekday, targetHour int, targetMinute int) time.Time {
	now := time.Now()

	// Start with today at the target hour.
	next := time.Date(now.Year(), now.Month(), now.Day(), targetHour, targetMinute, 0, 0, now.Location())

	// If a specific weekday is requested, find the next occurrence of it.
	if targetDay >= 0 {
		daysUntil := (int(targetDay) - int(now.Weekday()) + 7) % 7
		next = next.AddDate(0, 0, daysUntil)
	}

	// If the target time has already passed, move to the next occurrence.
	if !now.Before(next) {
		if targetDay >= 0 {
			next = next.AddDate(0, 0, 7)
		} else {
			next = next.AddDate(0, 0, 1)
		}
	}

	return next
}

// generateAtomID returns a 16-character hex ID to serve as a persistent
// identifier for Atom feeds. It is designed to be unique across installs and
// consistent across restarts.
func generateAtomID() string {
	host, _ := os.Hostname()
	ip := config.GetHostIP()

	// Attempt to read /etc/machine-id for a unique/persistent fingerprint.
	// Capped at 128 bytes for safety. It provides extra uniqueness if present,
	// but fine if the file doesn't exist.
	var mid string
	if f, err := os.Open("/etc/machine-id"); err == nil {
		defer f.Close()
		r := io.LimitReader(f, 128)
		if b, err := io.ReadAll(r); err == nil {
			mid = strings.TrimSpace(string(b))
		}
	}

	combined := host + ":" + ip + ":" + mid

	// Return the first 16 hex characters of the hashed values. Missing values
	// default to empty strings and always result in a valid hash.
	return fmt.Sprintf("%x", sha256.Sum256([]byte(combined)))[:16]
}
