package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// TestReportPages verifies that the pages show the saved reports and alerts, and
// that the Atom feeds link to them.
func TestReportPages(t *testing.T) {
	const saved = `{
  "daily_history": [
    {"timestamp": "2026-12-25T09:00:00Z", "hits": 11, "most_hits": [{"ip": "203.0.113.1", "count": 9}]},
    {"timestamp": "2026-12-26T09:00:00Z", "hits": 22, "most_hits": [{"ip": "203.0.113.2", "count": 8}]}
  ],
  "hourly_history": [{"timestamp": "2026-12-26T11:00:00Z", "hits": 5}],
  "alerts": [
    {"timestamp": "2026-12-26T10:00:00Z", "ip": "203.0.113.3", "category": 1, "data": {"hits": 1000, "duration": "7m30s"}},
    {"timestamp": "2026-12-26T10:05:00Z", "ip": "203.0.113.4", "category": 1, "rule_id": "abc", "name": "Scans & <probes>", "data": {"hits": 50, "duration": "1m"}},
    {"timestamp": "2026-12-26T10:10:00Z", "ip": "203.0.113.5", "category": 2, "rule_id": "def", "name": "SSH", "data": {"username": "<root>", "port": 2222}},
    {"timestamp": "2026-12-26T10:15:00Z", "ip": "203.0.113.6", "category": 3, "rule_id": "ghi", "name": "Connection", "data": {"honeypot": "TCP", "port": 23}},
    {"timestamp": "2026-12-26T10:20:00Z", "ip": "203.0.113.7", "category": 4, "rule_id": "jkl", "name": "Request", "data": {"honeypot": "HTTP", "port": 80, "method": "GET", "path": "/<a>", "user_agent": "test"}}
  ]
}`
	cfg := &config.Config{FilePath: filepath.Join(t.TempDir(), "config.xml")}
	cfg.ThreatFeed.Enabled = true
	if err := cfg.Init(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ThreatFeed.Reporting.HistoryPath, []byte(saved), 0600); err != nil {
		t.Fatal(err)
	}
	rpt := threatfeed.NewDB(cfg.ThreatFeed).Start(nil)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /reports/{type}", handleReports(rpt))
	mux.HandleFunc("GET /reports/{type}/{id}", handleReport(rpt))
	mux.HandleFunc("GET /reports/alerts", handleAlerts(rpt))
	mux.HandleFunc("GET /reports/daily.xml", rpt.ServeAtom)
	mux.HandleFunc("GET /reports/hourly.xml", rpt.ServeAtom)
	mux.HandleFunc("GET /reports/alerts.xml", rpt.ServeAtom)

	tests := []struct {
		path string
		code int
		want string // Text expected on the page.
	}{
		{"/reports/daily", http.StatusOK, "/reports/daily/20261225T0900Z"},
		{"/reports/weekly", http.StatusOK, "No reports yet"},
		{"/reports/daily/20261225T0900Z", http.StatusOK, "203.0.113.1"},
		{"/reports/daily/20261226T0900Z", http.StatusOK, "203.0.113.2"},
		{"/reports/alerts", http.StatusOK, "hits in 8 minutes"},
		{"/reports/alerts", http.StatusOK, "<td>High activity</td>"},
		{"/reports/alerts", http.StatusOK, "Tried to log in as &lt;root&gt;"},
		{"/reports/alerts.xml", http.StatusOK, "Username: &lt;root&gt;"},
		{"/reports/alerts.xml", http.StatusOK, "SSH on port 2222"},
		{"/reports/alerts", http.StatusOK, "Connected to TCP on port 23"},
		{"/reports/alerts", http.StatusOK, "Requested /&lt;a&gt;"},
		{"/reports/alerts.xml", http.StatusOK, "Request: GET /&lt;a&gt;"},
		{"/reports/alerts.xml", http.StatusOK, "Connected to: TCP on port 23"},
		{"/reports/alerts", http.StatusOK, "<td>Scans &amp; &lt;probes&gt;</td>"},
		{"/reports/daily.xml", http.StatusOK, `/reports/daily/20261225T0900Z"`},
		{"/reports/hourly.xml", http.StatusOK, `/reports/hourly?time=20261226T1100Z"`},
		{"/reports/alerts.xml", http.StatusOK, `/reports/alerts?ip=203.0.113.3&amp;time=20261226T1000Z"`},
		{"/reports/alerts.xml", http.StatusOK, "hits in 8 minutes"},
		{"/reports/alerts.xml", http.StatusOK, "<title>High activity from 203.0.113.3</title>"},
		{"/reports/alerts.xml", http.StatusOK, "<title>Scans &amp; &lt;probes&gt; from 203.0.113.4</title>"},
		{"/reports/none", http.StatusNotFound, ""},
		{"/reports/weekly/20261225T0900Z", http.StatusNotFound, ""},
	}
	for _, tt := range tests {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, tt.path, nil))
		if w.Code != tt.code || !strings.Contains(w.Body.String(), tt.want) {
			t.Errorf("%s: got status %d, want %d with %q:\n%s", tt.path, w.Code, tt.code, tt.want, w.Body)
		}
	}

	// The newest report is first.
	reports := rpt.Reports("daily")
	if len(reports) != 2 || reports[0].Hits != 22 {
		t.Errorf("got %+v, want the newest report first", reports)
	}
}

// TestAtomURLs verifies that the page lists the URLs for the Atom reports, with
// the token if one is required, and nothing if the reports are turned off.
func TestAtomURLs(t *testing.T) {
	tests := []struct {
		name   string
		enable bool
		token  string
		want   string
	}{
		{"on", true, "", `>http://example.com/reports/daily.xml</a>`},
		{"token", true, "a+b", `>http://example.com/reports/daily.xml?token=a%2Bb</a>`},
		{"off", false, "", "RSS is turned off"},
	}
	for _, tt := range tests {
		cfg := &config.Config{}
		cfg.ThreatFeed.Reporting.EnableAtom = tt.enable
		cfg.ThreatFeed.Reporting.Token = tt.token
		s := &webServer{}
		s.cfg.Store(cfg)

		w := httptest.NewRecorder()
		s.handleAtomURLs(w, httptest.NewRequest(http.MethodGet, "/reports/rss", nil))
		body := w.Body.String()
		if !strings.Contains(body, tt.want) {
			t.Errorf("%s: want %q on the page:\n%s", tt.name, tt.want, body)
		}
		if strings.Contains(body, ".xml") != tt.enable {
			t.Errorf("%s: wrong URLs on the page:\n%s", tt.name, body)
		}
	}
}
