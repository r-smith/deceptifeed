package web

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// maxLogLine is the maximum size, in bytes, of a single log entry that can be
// read by the log viewer.
const maxLogLine = 16 * 1024 * 1024

// maxLogEntries is the maximum number of log entries to show on a page.
const maxLogEntries = 25_000

// logEntry is an entry in a honeypot log. T has the details to read, which
// depend on the type of honeypot.
type logEntry[T any] struct {
	Time      time.Time `json:"time"`
	EventType string    `json:"event_type"`
	SourceIP  string    `json:"source_ip"`
	Details   T         `json:"event_details"`
}

// handleLogsMain serves a static page listing honeypot logs available for
// viewing.
func handleLogsMain(w http.ResponseWriter, r *http.Request) {
	_ = parsedTemplates.ExecuteTemplate(w, "logs.html", nil)
}

// handleLogs directs the request to the appropriate log parser based on the
// request path.
func (s *webServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	switch r.PathValue("logtype") {
	case "http":
		switch r.PathValue("subtype") {
		case "":
			s.handleLogHTTP(w)
		case "ip":
			s.displayStats(w, r.URL.Path, httpIPStats{})
		case "useragent":
			s.displayStats(w, r.URL.Path, httpUserAgentStats{})
		case "path":
			s.displayStats(w, r.URL.Path, httpPathStats{})
		case "query":
			s.displayStats(w, r.URL.Path, httpQueryStats{})
		case "method":
			s.displayStats(w, r.URL.Path, httpMethodStats{})
		case "host":
			s.displayStats(w, r.URL.Path, httpHostStats{})
		default:
			handleNotFound(w, r)
		}
	case "ssh":
		switch r.PathValue("subtype") {
		case "":
			s.handleLogSSH(w)
		case "ip":
			s.displayStats(w, r.URL.Path, sshIPStats{})
		case "client":
			s.displayStats(w, r.URL.Path, sshClientStats{})
		case "username":
			s.displayStats(w, r.URL.Path, sshUsernameStats{})
		case "password":
			s.displayStats(w, r.URL.Path, sshPasswordStats{})
		default:
			handleNotFound(w, r)
		}
	default:
		handleNotFound(w, r)
	}
}

// displayLogErrorPage serves an error page when there is a problem parsing
// log files.
func displayLogErrorPage(w http.ResponseWriter, err error) {
	w.WriteHeader(http.StatusInternalServerError)
	_ = parsedTemplates.ExecuteTemplate(w, "logs-error.html", map[string]any{"Error": err, "NavData": "logs"})
}

// handleLogSSH serves the SSH honeypot logs as a web page. It opens the
// honeypot log files, parses the data to JSON, and passes the result to an
// HTML template for rendering.
func (s *webServer) handleLogSSH(w http.ResponseWriter) {
	l := logFiles{servers: s.cfg.Load().Servers}
	reader, err := l.open()
	if err != nil {
		displayLogErrorPage(w, err)
		return
	}
	defer l.close()

	type details struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	data := fetchEntries[details](reader, "ssh", maxLogEntries)

	_ = parsedTemplates.ExecuteTemplate(w, "logs-ssh.html", map[string]any{"Data": data, "Page": "/logs/ssh"})
}

// handleLogHTTP serves the HTTP honeypot logs as a web page. It opens the
// honeypot log files, parses the data to JSON, and passes the result to an
// HTML template for rendering.
func (s *webServer) handleLogHTTP(w http.ResponseWriter) {
	l := logFiles{servers: s.cfg.Load().Servers}
	reader, err := l.open()
	if err != nil {
		displayLogErrorPage(w, err)
		return
	}
	defer l.close()

	type details struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	}
	data := fetchEntries[details](reader, "http", maxLogEntries)

	_ = parsedTemplates.ExecuteTemplate(w, "logs-http.html", map[string]any{"Data": data, "Page": "/logs/http"})
}

// handleLogConsole serves the latest messages from the console as a web page.
func handleLogConsole(w http.ResponseWriter, r *http.Request) {
	_ = parsedTemplates.ExecuteTemplate(w, "logs-console.html", console.History())
}

// handleLogFeed serves the requests for the threatfeed as a web page.
func (s *webServer) handleLogFeed(w http.ResponseWriter, r *http.Request) {
	_ = parsedTemplates.ExecuteTemplate(w, "logs-feed.html", map[string]any{"Data": s.feedLog.list(), "Since": startTime})
}

// fetchEntries decodes log entries of a specific type from r. It returns the
// newest entries first, up to the limit. The entries in r can be in any order,
// since r may combine several log files.
func fetchEntries[T any](r io.Reader, target string, limit int) []logEntry[T] {
	s := bufio.NewScanner(r)
	s.Buffer(nil, maxLogLine)
	data := make([]logEntry[T], 0, limit*2)

	for s.Scan() {
		var entry logEntry[T]
		if err := json.Unmarshal(s.Bytes(), &entry); err != nil || entry.EventType != target {
			continue
		}
		data = append(data, entry)

		// Drop older entries periodically to limit memory use.
		if len(data) == limit*2 {
			data = newestEntries(data, limit)
		}
	}
	if err := s.Err(); err != nil {
		console.Error(console.Feed, "Couldn't read the honeypot logs: %v", err)
	}

	return newestEntries(data, limit)
}

// newestEntries sorts log entries from newest to oldest and returns the newest,
// up to the limit.
func newestEntries[T any](entries []logEntry[T], limit int) []logEntry[T] {
	slices.SortFunc(entries, func(a, b logEntry[T]) int {
		return b.Time.Compare(a.Time)
	})
	return entries[:min(len(entries), limit)]
}

// displayStats handles the processing and rendering of statistics for a given
// field. It reads honeypot log data, counts the occurrences of `field` and
// displays the results. page is the path of the page, for the logs menu.
func (s *webServer) displayStats(w http.ResponseWriter, page string, fc fieldCounter) {
	l := logFiles{servers: s.cfg.Load().Servers}
	reader, err := l.open()
	if err != nil {
		displayLogErrorPage(w, err)
		return
	}
	defer l.close()

	fieldCounts := fc.count(reader)

	results := make([]statsResult, 0, len(fieldCounts))
	for k, v := range fieldCounts {
		results = append(results, statsResult{Field: k, Count: v})
	}
	slices.SortFunc(results, func(a, b statsResult) int {
		return cmp.Or(
			-cmp.Compare(a.Count, b.Count),
			cmp.Compare(a.Field, b.Field),
		)
	})

	_ = parsedTemplates.ExecuteTemplate(
		w,
		"logs-stats.html",
		map[string]any{
			"Data":   results,
			"Header": fc.title(),
			"Column": fc.column(),
			"Page":   page,
		},
	)
}

// statsResult holds a specific value for field and its associated count.
type statsResult struct {
	Field string
	Count int
}

// fieldCounter is the interface that wraps the count, title, and column methods.
//
// count returns the unique values and their counts from a JSON log.
//
// title returns a friendly name for the log field and is used as a page header
// when displaying results.
//
// column returns the name of a single value and is used as a table header.
type fieldCounter interface {
	count(io.Reader) map[string]int
	title() string
	column() string
}

// eventTyper is the interface that wraps the eventType method.
//
// eventType returns the event_type value from a JSON log entry.
type eventTyper interface {
	eventType() string
}

// fieldCount decodes JSON logs from r, filters by the target event type, and
// returns a map of extracted values and their occurrence counts.
func fieldCount[T eventTyper](r io.Reader, target string, extractor func(T) string) map[string]int {
	counts := make(map[string]int)
	s := bufio.NewScanner(r)
	s.Buffer(nil, maxLogLine)

	for s.Scan() {
		var entry T
		if err := json.Unmarshal(s.Bytes(), &entry); err != nil {
			continue
		}

		if entry.eventType() != target {
			continue
		}

		counts[extractor(entry)]++
	}
	if err := s.Err(); err != nil {
		console.Error(console.Feed, "Couldn't read the honeypot logs: %v", err)
	}

	return counts
}

// sshIPStats extracts counts source IP addresses from SSH logs.
type sshIPStats struct {
	EventType string `json:"event_type"`
	SourceIP  string `json:"source_ip"`
}

func (s sshIPStats) eventType() string { return s.EventType }
func (sshIPStats) title() string       { return "SSH source IPs" }
func (sshIPStats) column() string      { return "Source IP" }
func (sshIPStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "ssh", func(e sshIPStats) string { return e.SourceIP })
}

// sshClientStats extracts and counts client versions from SSH logs.
type sshClientStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Client string `json:"ssh_client"`
	} `json:"event_details"`
}

func (s sshClientStats) eventType() string { return s.EventType }
func (sshClientStats) title() string       { return "SSH clients" }
func (sshClientStats) column() string      { return "Client" }
func (sshClientStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "ssh", func(e sshClientStats) string { return e.Details.Client })
}

// sshUsernameStats extracts and counts login usernames from SSH logs.
type sshUsernameStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Username string `json:"username"`
	} `json:"event_details"`
}

func (s sshUsernameStats) eventType() string { return s.EventType }
func (sshUsernameStats) title() string       { return "SSH usernames" }
func (sshUsernameStats) column() string      { return "Username" }
func (sshUsernameStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "ssh", func(e sshUsernameStats) string { return e.Details.Username })
}

// sshPasswordStats extracts and counts login passwords from SSH logs.
type sshPasswordStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Password string `json:"password"`
	} `json:"event_details"`
}

func (s sshPasswordStats) eventType() string { return s.EventType }
func (sshPasswordStats) title() string       { return "SSH passwords" }
func (sshPasswordStats) column() string      { return "Password" }
func (sshPasswordStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "ssh", func(e sshPasswordStats) string { return e.Details.Password })
}

// httpIPStats extracts and counts source IP addresses from HTTP logs.
type httpIPStats struct {
	EventType string `json:"event_type"`
	SourceIP  string `json:"source_ip"`
}

func (h httpIPStats) eventType() string { return h.EventType }
func (httpIPStats) title() string       { return "HTTP source IPs" }
func (httpIPStats) column() string      { return "Source IP" }
func (httpIPStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "http", func(e httpIPStats) string { return e.SourceIP })
}

// httpUserAgentStats extracts and counts User-Agent strings from HTTP logs.
type httpUserAgentStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		UserAgent string `json:"user_agent"`
	} `json:"event_details"`
}

func (h httpUserAgentStats) eventType() string { return h.EventType }
func (httpUserAgentStats) title() string       { return "HTTP user agents" }
func (httpUserAgentStats) column() string      { return "User agent" }
func (httpUserAgentStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "http", func(e httpUserAgentStats) string { return e.Details.UserAgent })
}

// httpPathStats extracts and counts URL paths from HTTP logs.
type httpPathStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Path string `json:"path"`
	} `json:"event_details"`
}

func (h httpPathStats) eventType() string { return h.EventType }
func (httpPathStats) title() string       { return "HTTP URL paths" }
func (httpPathStats) column() string      { return "URL path" }
func (httpPathStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "http", func(e httpPathStats) string { return e.Details.Path })
}

// httpQueryStats extracts and counts query strings from HTTP logs.
type httpQueryStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Query string `json:"query"`
	} `json:"event_details"`
}

func (h httpQueryStats) eventType() string { return h.EventType }
func (httpQueryStats) title() string       { return "HTTP query strings" }
func (httpQueryStats) column() string      { return "Query string" }
func (httpQueryStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "http", func(e httpQueryStats) string { return e.Details.Query })
}

// httpMethodStats extracts and counts HTTP request methods from HTTP logs.
type httpMethodStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Method string `json:"method"`
	} `json:"event_details"`
}

func (h httpMethodStats) eventType() string { return h.EventType }
func (httpMethodStats) title() string       { return "HTTP methods" }
func (httpMethodStats) column() string      { return "Method" }
func (httpMethodStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "http", func(e httpMethodStats) string { return e.Details.Method })
}

// httpHostStats extracts and counts Host headers from HTTP logs.
type httpHostStats struct {
	EventType string `json:"event_type"`
	Details   struct {
		Host string `json:"host"`
	} `json:"event_details"`
}

func (h httpHostStats) eventType() string { return h.EventType }
func (httpHostStats) title() string       { return "HTTP hosts" }
func (httpHostStats) column() string      { return "Host" }
func (httpHostStats) count(r io.Reader) map[string]int {
	return fieldCount(r, "http", func(e httpHostStats) string { return e.Details.Host })
}

// logFiles represents open honeypot log files and their associated io.Reader.
type logFiles struct {
	servers []config.Server
	files   []*os.File
}

// open opens all honeypot log files and returns an io.MultiReader that
// combines all of the logs.
func (l *logFiles) open() (io.Reader, error) {
	paths := []string{}
	seenPaths := make(map[string]bool)

	// Determine unique log paths.
	for _, s := range l.servers {
		p := s.LogPath
		if seenPaths[p] {
			continue
		}
		// Add p.1 and p.
		paths = append(paths, p+".1", p)
		seenPaths[p] = true
	}

	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			l.close()
			return nil, err
		}
		l.files = append(l.files, f)
	}

	if len(l.files) == 0 {
		return nil, errors.New("no log files found")
	}

	readers := make([]io.Reader, 0, len(l.files))
	for _, f := range l.files {
		readers = append(readers, f)
	}

	return io.MultiReader(readers...), nil
}

// close closes all honeypot log files.
func (l *logFiles) close() {
	for _, f := range l.files {
		_ = f.Close()
	}
}
