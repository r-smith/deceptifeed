package web

import (
	"net/http"
	"net/url"

	"github.com/r-smith/deceptifeed/internal/threatfeed"
)

// reportNames holds the name of each type of report, by its address.
var reportNames = map[string]string{
	"daily":  "Daily report",
	"weekly": "Weekly report",
	"hourly": "Hourly report",
}

// handleReports serves a list of the daily, weekly, or hourly reports.
func handleReports(rpt *threatfeed.Reporter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reportType := r.PathValue("type")
		name, ok := reportNames[reportType]
		if !ok {
			handleNotFound(w, r)
			return
		}

		_ = parsedTemplates.ExecuteTemplate(w, "reports.html", map[string]any{
			"Type":    reportType,
			"Title":   name + "s",
			"Reports": rpt.Reports(reportType),
		})
	}
}

// handleReport serves one report.
func handleReport(rpt *threatfeed.Reporter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		reportType := r.PathValue("type")
		for _, report := range rpt.Reports(reportType) {
			if report.ID() != r.PathValue("id") {
				continue
			}
			_ = parsedTemplates.ExecuteTemplate(w, "report.html", map[string]any{
				"Type":   reportType,
				"Title":  reportNames[reportType] + ", " + report.Timestamp.Format("January 2, 2006"),
				"Report": report,
			})
			return
		}
		handleNotFound(w, r)
	}
}

// handleAlerts serves a list of the alerts.
func handleAlerts(rpt *threatfeed.Reporter) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = parsedTemplates.ExecuteTemplate(w, "alerts.html", rpt.Alerts())
	}
}

// handleAtomURLs serves a list of the URLs for the Atom reports.
func (s *webServer) handleAtomURLs(w http.ResponseWriter, r *http.Request) {
	type feed struct {
		Name string
		URL  string
	}

	reporting := s.cfg.Load().ThreatFeed.Reporting
	query := ""
	if reporting.Token != "" {
		query = "?token=" + url.QueryEscape(reporting.Token)
	}
	address := func(name string) string {
		return siteURL(r) + "/reports/" + name + ".xml" + query
	}

	_ = parsedTemplates.ExecuteTemplate(w, "reports-rss.html", map[string]any{
		"Enabled": reporting.EnableAtom,
		"Token":   reporting.Token,
		"Feeds": []feed{
			{"Daily", address("daily")},
			{"Weekly", address("weekly")},
			{"Hourly", address("hourly")},
			{"Alerts", address("alerts")},
		},
	})
}
