package threatfeed

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
	"github.com/r-smith/deceptifeed/internal/notify"
)

// threat stores the interaction history for a unique IP address in the
// threatfeed.
type threat struct {
	// added is the timestamp when the IP was first stored in the threatfeed.
	added time.Time

	// lastSeen is the timestamp of the most recent activity for this IP.
	lastSeen time.Time

	// hits is the total number of times this IP has been detected.
	hits int

	// weeklyHits is the number of detections for this IP within the current
	// week (resets via weekly timer in reports.go).
	weeklyHits int

	// dailyHits is the number of detections for this IP within the current
	// day (resets via daily timer in reports.go).
	dailyHits int

	// sessionStart is when the current session of counting hits for alerts
	// began.
	sessionStart time.Time

	// sessionHits is the number of detections within the current session.
	sessionHits int

	// alerted indicates an alert was sent for the IP's current activity.
	alerted bool
}

// DB provides a thread-safe container for managing records in the threatfeed
// database. It stores all recorded honeypot interactions and is the source for
// serving the feed to clients.
type DB struct {
	sync.Mutex

	// settings stores the threatfeed configuration. It's replaced when settings
	// are changed.
	settings atomic.Pointer[config.ThreatFeed]

	// reporter records reports and alerts. It's nil until Start is called.
	reporter *Reporter

	// notifier sends the reports. It's nil until Start is called.
	notifier *notify.Notifier

	// entries stores all tracked IP addresses and their interaction history.
	entries map[netip.Addr]*threat

	// exclude stores the IPs and networks to keep out of the threatfeed.
	exclude excludeList

	// hasChanged indicates if the threatfeed was modified since the last save.
	hasChanged atomic.Bool

	// isLoaded indicates the saved database was loaded successfully. Saving is
	// skipped until then, so the existing file is never replaced with a
	// partial copy.
	isLoaded atomic.Bool

	// saveMu ensures only one save runs at a time.
	saveMu sync.Mutex

	// alertQueue holds new alerts waiting to be recorded by the reporter.
	alertQueue chan Alert

	// hourlyHits tracks the total interactions across all IPs in the past hour
	// (resets via hourly ticker in reports.go).
	hourlyHits int
}

// dateFormat specifies the timestamp format used for threatfeed entries.
const dateFormat = time.RFC3339Nano

// NewDB creates a threatfeed database using the provided settings. If the
// threatfeed is enabled, the exclude list and any saved entries are loaded.
func NewDB(settings config.ThreatFeed) *DB {
	tdb := &DB{
		entries:    make(map[netip.Addr]*threat),
		alertQueue: make(chan Alert, alertQueueSize),
	}
	tdb.settings.Store(&settings)
	if !settings.Enabled {
		return tdb
	}

	// Initialize and load exclude list.
	if err := initExcludeList(settings.ExcludeListPath); err != nil {
		console.Error(console.Feed, "Couldn't create the exclude list: %v", err)
	}
	tdb.exclude.reload(settings.ExcludeListPath)

	// Load saved entries.
	if err := tdb.loadCSV(); err != nil {
		console.Error(console.Feed, "Couldn't load the threat feed from '%s': %v", settings.DatabasePath, err)
		return tdb
	}
	tdb.isLoaded.Store(true)
	tdb.deleteExpired()

	return tdb
}

// Start begins the background tasks that maintain the threatfeed and record
// reports. The reports are sent using the given notifier. It returns the
// Reporter for serving the reports. It returns nil if the saved database
// couldn't be loaded.
func (tdb *DB) Start(notifier *notify.Notifier) *Reporter {
	if !tdb.isLoaded.Load() {
		return nil
	}
	tdb.notifier = notifier

	// Periodically save the database and reload the exclude list, as needed.
	const saveInterval = 20 * time.Second
	go tdb.runMaintenance(saveInterval)

	// Load saved reports and start timers/tickers to gather reporting
	// statistics.
	rpt := newReporter(tdb)
	tdb.reporter = rpt
	rpt.load()
	go rpt.startHourly()
	go rpt.startDaily()
	go rpt.startWeekly()
	go rpt.startAlerts()

	return rpt
}

// Apply changes the settings while the threatfeed is running. Data is saved to
// the new file if a path was changed.
func (tdb *DB) Apply(settings config.ThreatFeed) {
	old := tdb.settings.Swap(&settings)

	if settings.ExcludeListPath != old.ExcludeListPath {
		if err := initExcludeList(settings.ExcludeListPath); err != nil {
			console.Error(console.Feed, "Couldn't create the exclude list: %v", err)
		}
	}
	tdb.exclude.reload(settings.ExcludeListPath)

	tdb.hasChanged.Store(true)
	tdb.Save()

	if tdb.reporter != nil {
		tdb.reporter.settingsChanged(old.Reporting, settings.Reporting)
	}
}

// Update records a honeypot interaction for the given IP address. IPs that
// don't belong in the threatfeed are ignored. It returns whether the threatfeed
// was updated.
func (tdb *DB) Update(ip netip.Addr) bool {
	const maxHits = 999_999_999

	settings := tdb.settings.Load()
	if !settings.Enabled {
		return false
	}

	// Filter out IPs that can't be a remote client (such as loopback, broadcast,
	// and multicast), private IPs (if configured), and excluded IPs.
	ip = ip.Unmap().WithZone("")
	if (!ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast()) ||
		(!settings.IsPrivateIncluded && (ip.IsPrivate() || ip.IsLinkLocalUnicast())) ||
		tdb.exclude.contains(ip) {
		return false
	}

	now := time.Now()

	tdb.Lock()
	defer tdb.Unlock()

	if t, ok := tdb.entries[ip]; ok {
		// Update existing entry.
		tdb.checkActivity(t, ip, now)
		t.lastSeen = now
		if t.hits < maxHits {
			t.hits++
			t.dailyHits++
			t.weeklyHits++
		}
	} else {
		// Create a new entry.
		tdb.entries[ip] = &threat{
			added:        now,
			lastSeen:     now,
			hits:         1,
			weeklyHits:   1,
			dailyHits:    1,
			sessionStart: now,
			sessionHits:  1,
		}
	}

	tdb.hourlyHits++
	tdb.hasChanged.Store(true)
	return true
}

// checkActivity counts a new hit and queues an alert if the IP has reached
// the limit for excessive hits. It must be called before lastSeen is updated.
func (tdb *DB) checkActivity(t *threat, ip netip.Addr, now time.Time) {
	// Allow a new alert if the IP was inactive.
	if now.Sub(t.lastSeen) > alertWindow {
		t.alerted = false
	}

	// Start a new session if the current one has ended.
	if now.Sub(t.sessionStart) > alertWindow {
		t.sessionStart = now
		t.sessionHits = 0
	}

	t.sessionHits++
	if t.sessionHits >= excessiveHits && !t.alerted {
		t.alerted = true
		tdb.queueAlert(newExcessiveHitsAlert(ip, t.sessionHits, now.Sub(t.sessionStart)))
	}
}

// loadCSV populates the in-memory threatfeed with existing records from a CSV
// file. It restores the threatfeed state during startup.
func (tdb *DB) loadCSV() error {
	tdb.Lock()
	defer tdb.Unlock()

	f, err := os.Open(tdb.settings.Load().DatabasePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.ReuseRecord = true

	// Read and discard the header line.
	if _, err := r.Read(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("couldn't read header row: %w", err)
	}

	// Process the remaining lines. All fields are optional except for the IP.
	now := time.Now()
	for {
		record, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("parse error: %w", err)
		}

		// Parse IP (required).
		ip, err := netip.ParseAddr(strings.TrimSpace(record[0]))
		if err != nil {
			continue
		}

		// Defaults for optional fields.
		added := now
		lastSeen := now
		hits := 1
		weeklyHits := 0
		dailyHits := 0

		// Parse 'added'.
		if len(record) >= 2 {
			if v, err := time.Parse(dateFormat, record[1]); err == nil {
				added = v
			}
		}
		// Parse 'last_seen'.
		if len(record) >= 3 {
			if v, err := time.Parse(dateFormat, record[2]); err == nil {
				lastSeen = v
			}
		}
		// Parse 'hits'.
		if len(record) >= 4 {
			if v, err := strconv.Atoi(strings.TrimSpace(record[3])); err == nil {
				hits = v
			}
		}
		// Parse 'weekly_hits'.
		if len(record) >= 5 {
			if v, err := strconv.Atoi(strings.TrimSpace(record[4])); err == nil {
				weeklyHits = v
			}
		}
		// Parse 'daily_hits'.
		if len(record) >= 6 {
			if v, err := strconv.Atoi(strings.TrimSpace(record[5])); err == nil {
				dailyHits = v
			}
		}

		tdb.entries[ip] = &threat{
			added:      added,
			lastSeen:   lastSeen,
			hits:       hits,
			weeklyHits: weeklyHits,
			dailyHits:  dailyHits,
		}
	}
	return nil
}

// saveCSV writes the threatfeed to a CSV file for persistence. This allows the
// threatfeed to be restored after a restart. It is independent of the live
// in-memory feed.
func (tdb *DB) saveCSV() error {
	const header = "ip,added,last_seen,hits,weekly_hits,daily_hits"

	path := tdb.settings.Load().DatabasePath
	tmpFile := path + ".tmp"
	f, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer os.Remove(tmpFile)
	defer f.Close()

	// 64KB buffered writer.
	w := bufio.NewWriterSize(f, 65536)

	// Write the header row.
	if _, err := w.WriteString(header + "\n"); err != nil {
		return err
	}

	// Reusable buffer for AppendTo, AppendFormat, and AppendInt (reduces
	// memory allocations over netip.String, time.Format, and strconv.Itoa).
	buf := make([]byte, 0, 128)

	// Write the entries.
	tdb.Lock()
	for ip, t := range tdb.entries {
		// IP.
		buf = ip.AppendTo(buf[:0])
		buf = append(buf, ',')

		// Added.
		buf = t.added.AppendFormat(buf, dateFormat)
		buf = append(buf, ',')

		// LastSeen.
		buf = t.lastSeen.AppendFormat(buf, dateFormat)
		buf = append(buf, ',')

		// Hits.
		buf = strconv.AppendInt(buf, int64(t.hits), 10)
		buf = append(buf, ',')

		// WeeklyHits.
		buf = strconv.AppendInt(buf, int64(t.weeklyHits), 10)
		buf = append(buf, ',')

		// DailyHits.
		buf = strconv.AppendInt(buf, int64(t.dailyHits), 10)
		buf = append(buf, '\n')
		w.Write(buf)
	}
	tdb.Unlock()

	// Flush the buffer, commit to storage, and close the temp file.
	if err := w.Flush(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	// Replace (or create) the database file with the temp file.
	return os.Rename(tmpFile, path)
}

// runMaintenance performs periodic maintenance tasks for the threatfeed. It
// reloads the exclude list (if changed), deletes expired threatfeed entries,
// and saves the threatfeed database to disk (if changed).
func (tdb *DB) runMaintenance(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		tdb.exclude.reload(tdb.settings.Load().ExcludeListPath)
		tdb.Save()
	}
}

// Save deletes expired threatfeed entries and writes the database to disk. It
// does nothing if the database hasn't changed since the last save. It should
// be called before the program exits.
func (tdb *DB) Save() {
	if !tdb.isLoaded.Load() {
		return
	}

	tdb.saveMu.Lock()
	defer tdb.saveMu.Unlock()

	if tdb.hasChanged.CompareAndSwap(true, false) {
		tdb.deleteExpired()
		if err := tdb.saveCSV(); err != nil {
			console.Error(console.Feed, "Couldn't save the threat feed to '%s': %v", tdb.settings.Load().DatabasePath, err)

			// Try again on the next save.
			tdb.hasChanged.Store(true)
		}
	}
}

// deleteExpired deletes expired threatfeed entries from the database.
func (tdb *DB) deleteExpired() {
	expiryHours := tdb.settings.Load().ExpiryHours
	if expiryHours <= 0 {
		return
	}

	cutoff := time.Now().Add(-time.Hour * time.Duration(expiryHours))
	isModified := false

	tdb.Lock()
	defer tdb.Unlock()

	for ip, t := range tdb.entries {
		if t.lastSeen.Before(cutoff) {
			delete(tdb.entries, ip)
			isModified = true
		}
	}

	if isModified {
		tdb.hasChanged.Store(true)
	}
}

// expired determines if a threat has exceeded the configured age limit based
// on its lastSeen timestamp.
func (tdb *DB) expired(t *threat, at time.Time) bool {
	expiryHours := tdb.settings.Load().ExpiryHours
	if expiryHours <= 0 {
		return false
	}
	return t.lastSeen.Before(at.Add(-time.Hour * time.Duration(expiryHours)))
}

type (
	// Record represents a threat entry formatted for client delivery.
	Record struct {
		IP       netip.Addr `json:"ip"`
		Added    time.Time  `json:"added"`
		LastSeen time.Time  `json:"last_seen"`
		Hits     int        `json:"hits"`
	}

	// Records represents the actual threatfeed ready to serve to clients.
	Records []Record

	// Options control which entries are included in a Snapshot and how they
	// are sorted. If IP is set, only that IP is included.
	Options struct {
		SortBy     SortMethod
		Descending bool
		After      time.Time
		IP         netip.Addr
	}

	// SortMethod represents the method used for sorting the threatfeed.
	SortMethod int
)

// Available sort methods. The default is ByIP.
const (
	ByIP SortMethod = iota
	ByAdded
	ByLastSeen
	ByHits
)

// Snapshot filters and converts the threatfeed database into a slice to serve
// to clients.
func (tdb *DB) Snapshot(opt Options) Records {
	// Copy entries from threatfeed database into a slice of Records.
	asOf := time.Now()
	includePrivate := tdb.settings.Load().IsPrivateIncluded
	tdb.Lock()
	threats := make(Records, 0, len(tdb.entries))

	for ip, t := range tdb.entries {
		if opt.IP.IsValid() && ip != opt.IP {
			continue
		}

		if tdb.expired(t, asOf) || !t.lastSeen.After(opt.After) {
			continue
		}

		if ip.IsPrivate() && !includePrivate {
			continue
		}

		if tdb.exclude.contains(ip) {
			continue
		}

		threats = append(threats, Record{
			IP:       ip,
			Added:    t.added,
			LastSeen: t.lastSeen,
			Hits:     t.hits,
		})
	}
	tdb.Unlock()

	threats.sort(opt.SortBy, opt.Descending)

	return threats
}

// sort sorts threat records based on the specified sort criteria.
func (t Records) sort(method SortMethod, descending bool) {
	slices.SortFunc(t, func(a, b Record) int {
		var t int
		switch method {
		case ByIP:
			t = a.IP.Compare(b.IP)
		case ByLastSeen:
			t = a.LastSeen.Compare(b.LastSeen)
		case ByAdded:
			t = a.Added.Compare(b.Added)
		case ByHits:
			t = cmp.Compare(a.Hits, b.Hits)
		}

		// If values are equal, sort by IP.
		if t == 0 && method != ByIP {
			t = a.IP.Compare(b.IP)
		}

		// Inverse sort if direction is descending.
		if descending {
			return t * -1
		}
		return t
	})
}
