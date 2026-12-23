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
	"github.com/r-smith/deceptifeed/internal/stix"
)

// threat stores the interaction history for a unique IP address in the
// threatfeed.
type threat struct {
	// added is the timestamp when the IP was first stored in the threatfeed.
	added time.Time

	// lastSeen is the timestamp of the most recent activity for this IP.
	lastSeen time.Time

	// observations is the total number of times this IP has been detected.
	observations int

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

	// settings stores the threatfeed configuration.
	settings config.ThreatFeed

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
	alertQueue chan alert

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
		settings:   settings,
		entries:    make(map[netip.Addr]*threat),
		alertQueue: make(chan alert, alertQueueSize),
	}
	if !settings.Enabled {
		return tdb
	}

	// Initialize and load exclude list.
	if err := initExcludeList(settings.ExcludeListPath); err != nil {
		console.Error(console.Feed, "Failed to initialize exclude list: %v", err)
	}
	tdb.exclude.reload(settings.ExcludeListPath)

	// Load saved entries.
	if err := tdb.loadCSV(); err != nil {
		console.Error(console.Feed, "Failed to load threatfeed database '%s': %v", settings.DatabasePath, err)
		return tdb
	}
	tdb.isLoaded.Store(true)
	tdb.deleteExpired()

	return tdb
}

// Update records a honeypot interaction for the given IP address. IPs that
// don't belong in the threatfeed are ignored.
func (tdb *DB) Update(ip netip.Addr) {
	const maxObservations = 999_999_999

	if !tdb.settings.Enabled {
		return
	}

	// Filter out invalid, loopback, private (if configured), and excluded IPs.
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() ||
		ip.IsLoopback() ||
		(!tdb.settings.IsPrivateIncluded && (ip.IsPrivate() || ip.IsLinkLocalUnicast())) ||
		tdb.exclude.contains(ip) {
		return
	}

	now := time.Now()

	tdb.Lock()
	defer tdb.Unlock()

	if t, ok := tdb.entries[ip]; ok {
		// Update existing entry.
		tdb.checkActivity(t, ip, now)
		t.lastSeen = now
		if t.observations < maxObservations {
			t.observations++
			t.dailyHits++
			t.weeklyHits++
		}
	} else {
		// Create a new entry.
		tdb.entries[ip] = &threat{
			added:        now,
			lastSeen:     now,
			observations: 1,
			weeklyHits:   1,
			dailyHits:    1,
			sessionStart: now,
			sessionHits:  1,
		}
	}

	tdb.hourlyHits++
	tdb.hasChanged.Store(true)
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

	f, err := os.Open(tdb.settings.DatabasePath)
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
		observations := 1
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
		// Parse 'observations'.
		if len(record) >= 4 {
			if v, err := strconv.Atoi(strings.TrimSpace(record[3])); err == nil {
				observations = v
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
			added:        added,
			lastSeen:     lastSeen,
			observations: observations,
			weeklyHits:   weeklyHits,
			dailyHits:    dailyHits,
		}
	}
	return nil
}

// saveCSV writes the threatfeed to a CSV file for persistence. This allows the
// threatfeed to be restored after a restart. It is independent of the live
// in-memory feed.
func (tdb *DB) saveCSV() error {
	const header = "ip,added,last_seen,observations,weekly_hits,daily_hits"

	tmpFile := tdb.settings.DatabasePath + ".tmp"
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

		// Observations.
		buf = strconv.AppendInt(buf, int64(t.observations), 10)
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
	return os.Rename(tmpFile, tdb.settings.DatabasePath)
}

// runMaintenance performs periodic maintenance tasks for the threatfeed. It
// reloads the exclude list (if changed), deletes expired threatfeed entries,
// and saves the threatfeed database to disk (if changed).
func (tdb *DB) runMaintenance(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for range ticker.C {
		tdb.exclude.reload(tdb.settings.ExcludeListPath)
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
			console.Error(console.Feed, "Failed to save threatfeed database '%s': %v", tdb.settings.DatabasePath, err)
		}
	}
}

// deleteExpired deletes expired threatfeed entries from the database.
func (tdb *DB) deleteExpired() {
	if tdb.settings.ExpiryHours <= 0 {
		return
	}

	cutoff := time.Now().Add(-time.Hour * time.Duration(tdb.settings.ExpiryHours))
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
	if tdb.settings.ExpiryHours <= 0 {
		return false
	}
	return t.lastSeen.Before(at.Add(-time.Hour * time.Duration(tdb.settings.ExpiryHours)))
}

type (
	// threatRecord represents a threat entry formatted for client delivery.
	threatRecord struct {
		IP           netip.Addr `json:"ip"`
		Added        time.Time  `json:"added"`
		LastSeen     time.Time  `json:"last_seen"`
		Observations int        `json:"observations"`
	}

	// threatRecords represents the actual threatfeed ready to serve to clients.
	threatRecords []threatRecord

	// feedOptions define configurable options for serving the threatfeed.
	feedOptions struct {
		sortBy     sortMethod
		descending bool
		after      time.Time
		limit      int
		page       int
	}

	// sortMethod represents the method used for sorting the threatfeed.
	sortMethod int
)

const (
	byIP sortMethod = iota
	byAdded
	byLastSeen
	byObservations
)

// snapshot filters and converts the threatfeed database into a slice to serve
// to clients.
func (tdb *DB) snapshot(options ...feedOptions) threatRecords {
	// Set default feed options.
	opt := feedOptions{
		sortBy:     byIP,
		descending: false,
	}
	// Override default options if provided.
	if len(options) > 0 {
		opt = options[0]
	}

	// Copy entries from threatfeed database into a slice of threatRecords.
	asOf := time.Now()
	tdb.Lock()
	threats := make(threatRecords, 0, len(tdb.entries))

	for ip, t := range tdb.entries {
		if tdb.expired(t, asOf) || !t.lastSeen.After(opt.after) {
			continue
		}

		if ip.IsPrivate() && !tdb.settings.IsPrivateIncluded {
			continue
		}

		if tdb.exclude.contains(ip) {
			continue
		}

		threats = append(threats, threatRecord{
			IP:           ip,
			Added:        t.added,
			LastSeen:     t.lastSeen,
			Observations: t.observations,
		})
	}
	tdb.Unlock()

	threats.sort(opt.sortBy, opt.descending)

	return threats
}

// sort sorts threat records based on the specified sort criteria.
func (t threatRecords) sort(method sortMethod, descending bool) {
	slices.SortFunc(t, func(a, b threatRecord) int {
		var t int
		switch method {
		case byIP:
			t = a.IP.Compare(b.IP)
		case byLastSeen:
			t = a.LastSeen.Compare(b.LastSeen)
		case byAdded:
			t = a.Added.Compare(b.Added)
		case byObservations:
			t = cmp.Compare(a.Observations, b.Observations)
		}

		// If values are equal, sort by IP.
		if t == 0 && method != byIP {
			t = a.IP.Compare(b.IP)
		}

		// Inverse sort if direction is descending.
		if descending {
			return t * -1
		}
		return t
	})
}

// convertToIndicators converts the threatfeed into a collection of STIX
// STIX Indicator objects.
func (t threatRecords) convertToIndicators() []stix.Object {
	if len(t) == 0 {
		return []stix.Object{}
	}

	const indicator = "indicator"
	result := make([]stix.Object, 0, len(t)+1)

	// Add the Deceptifeed `Identity` as the first object in the collection.
	// All objects in the collection reference this identity as the creator.
	result = append(result, stix.DeceptifeedIdentity())

	for _, entry := range t {
		addrType := "ipv4-addr"
		if entry.IP.Is6() {
			addrType = "ipv6-addr"
		}
		pattern := fmt.Sprintf("[%s:value = '%s']", addrType, entry.IP)

		// Fixed expiration: 2 months since last seen.
		validUntil := new(time.Time)
		*validUntil = entry.LastSeen.AddDate(0, 2, 0).UTC()

		// Generate a deterministic identifier using the IP address represented
		// as a STIX IP pattern and structured as a JSON string. Example:
		// {"pattern":"[ipv4-addr:value='127.0.0.1']"}
		patternJSON := fmt.Sprintf("{\"pattern\":\"%s\"}", pattern)

		result = append(result, stix.Indicator{
			Type:           indicator,
			SpecVersion:    stix.SpecVersion,
			ID:             stix.DeterministicID(indicator, patternJSON),
			IndicatorTypes: []string{"malicious-activity"},
			Pattern:        pattern,
			PatternType:    "stix",
			Created:        entry.Added.UTC(),
			Modified:       entry.LastSeen.UTC(),
			ValidFrom:      entry.Added.UTC(),
			ValidUntil:     validUntil,
			Name:           "Honeypot interaction: " + entry.IP.String(),
			Description:    "This IP was observed interacting with a honeypot server.",
			KillChains:     []stix.KillChain{{KillChain: "mitre-attack", Phase: "reconnaissance"}},
			Confidence:     100,
			Lang:           "en",
			Labels:         []string{"honeypot-interaction"},
			CreatedByRef:   stix.DeceptifeedID,
		})
	}
	return result
}

// convertToSightings converts the threatfeed into a collection of STIX
// Sighting objects.
func (t threatRecords) convertToSightings() []stix.Object {
	if len(t) == 0 {
		return []stix.Object{}
	}

	const indicator = "indicator"
	const sighting = "sighting"
	const maxCount = 999_999_999 // Maximum count according to STIX 2.1 specification.
	result := make([]stix.Object, 0, len(t)+1)

	// Add the Deceptifeed `Identity` as the first object in the collection.
	// All objects in the collection reference this identity as the creator.
	result = append(result, stix.DeceptifeedIdentity())

	for _, entry := range t {
		addrType := "ipv4-addr"
		if entry.IP.Is6() {
			addrType = "ipv6-addr"
		}
		pattern := fmt.Sprintf("[%s:value = '%s']", addrType, entry.IP)

		count := min(entry.Observations, maxCount)

		// Generate a deterministic identifier using the IP address represented
		// as a STIX IP pattern and structured as a JSON string. Example:
		// {"pattern":"[ipv4-addr:value='127.0.0.1']"}
		indicatorJSON := fmt.Sprintf("{\"pattern\":\"%s\"}", pattern)
		indicatorID := stix.DeterministicID(indicator, indicatorJSON)

		result = append(result, stix.Sighting{
			Type:             sighting,
			SpecVersion:      stix.SpecVersion,
			ID:               stix.DeterministicID(sighting, "{\"sighting_of_ref\":\""+indicatorID+"\"}"),
			Created:          entry.Added.UTC(),
			Modified:         entry.LastSeen.UTC(),
			FirstSeen:        entry.Added.UTC(),
			LastSeen:         entry.LastSeen.UTC(),
			Count:            count,
			Description:      "This IP was observed interacting with a honeypot server.",
			Confidence:       100,
			Lang:             "en",
			SightingOfRef:    indicatorID,
			WhereSightedRefs: []string{stix.DeceptifeedID},
			CreatedByRef:     stix.DeceptifeedID,
		})
	}
	return result
}

// convertToObservables converts the threatfeed into a collection of STIX
// Cyber-observable Objects.
func (t threatRecords) convertToObservables() []stix.Object {
	if len(t) == 0 {
		return []stix.Object{}
	}

	result := make([]stix.Object, 0, len(t)+1)

	// Add the Deceptifeed `Identity` as the first object in the collection.
	// All objects in the collection reference this identity as the creator.
	result = append(result, stix.DeceptifeedIdentity())

	for _, entry := range t {
		t := "ipv4-addr"
		if entry.IP.Is6() {
			t = "ipv6-addr"
		}

		// Generate a deterministic identifier for each IP address in the
		// threatfeed using the IP value represented as a JSON string. For
		// example: {"value":"127.0.0.1"}
		result = append(result, stix.ObservableIP{
			Type:         t,
			SpecVersion:  stix.SpecVersion,
			ID:           stix.DeterministicID(t, "{\"value\":\""+entry.IP.String()+"\"}"),
			Value:        entry.IP.String(),
			CreatedByRef: stix.DeceptifeedID,
			LastSeen:     entry.LastSeen,
		})
	}
	return result
}
