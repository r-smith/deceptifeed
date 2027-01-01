package web

import (
	"net/http"
	"strings"
	"time"

	"github.com/r-smith/deceptifeed/internal/config"
)

// reportPage holds the data for the template for changing a report's settings.
type reportPage struct {
	NavData string
	Error   string

	IsWeekly bool
	Day      string // Only used by the weekly report.
	Time     string
	Notify   []notifyChoice

	// Weekdays are the choices shown in the form.
	Weekdays []string
}

// weekdays lists the choices for the day of the weekly report.
var weekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// reportRow is a report shown on the Config page.
type reportRow struct {
	Name   string
	Path   string
	When   string
	SendTo []config.Notification
}

// newReportRows returns the reports to show on the Config page.
func newReportRows(cfg *config.Config) []reportRow {
	daily, weekly := cfg.ThreatFeed.Reporting.Daily, cfg.ThreatFeed.Reporting.Weekly
	return []reportRow{
		{
			Name:   "Daily report",
			Path:   "daily",
			When:   "Every day at " + formatTime(daily.Hour, daily.Minute, "3:04 PM"),
			SendTo: checked(newNotifyChoices(cfg.Notifications, daily.Notify)),
		},
		{
			Name:   "Weekly report",
			Path:   "weekly",
			When:   weekly.Weekday.String() + "s at " + formatTime(weekly.Hour, weekly.Minute, "3:04 PM"),
			SendTo: checked(newNotifyChoices(cfg.Notifications, weekly.Notify)),
		},
	}
}

// formatTime returns a time of day in the given layout.
func formatTime(hour int, minute int, layout string) string {
	return time.Date(0, 1, 1, hour, minute, 0, 0, time.UTC).Format(layout)
}

// handleReportSettings serves the page for changing when the daily or weekly
// report is created and who it's sent to.
func (s *webServer) handleReportSettings(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfg.Load()
	daily, weekly := cfg.ThreatFeed.Reporting.Daily, cfg.ThreatFeed.Reporting.Weekly
	switch r.PathValue("name") {
	case "daily":
		showReportSettings(w, reportPage{
			Time:   formatTime(daily.Hour, daily.Minute, "15:04"),
			Notify: newNotifyChoices(cfg.Notifications, daily.Notify),
		}, nil)
	case "weekly":
		showReportSettings(w, reportPage{
			IsWeekly: true,
			Day:      weekly.Weekday.String(),
			Time:     formatTime(weekly.Hour, weekly.Minute, "15:04"),
			Notify:   newNotifyChoices(cfg.Notifications, weekly.Notify),
		}, nil)
	default:
		handleNotFound(w, r)
	}
}

// handleReportSettingsSubmit saves the settings of the daily or weekly report.
// It returns to the Config page, or shows the form again with an error.
func (s *webServer) handleReportSettingsSubmit(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name != "daily" && name != "weekly" {
		handleNotFound(w, r)
		return
	}

	p := reportPage{
		IsWeekly: name == "weekly",
		Day:      strings.TrimSpace(r.PostFormValue("day")),
		Time:     strings.TrimSpace(r.PostFormValue("time")),
	}
	p.Notify = newNotifyChoices(s.cfg.Load().Notifications, r.PostForm["notify"])

	var ids []string
	for _, n := range checked(p.Notify) {
		ids = append(ids, n.ID)
	}
	err := s.changeConfig(r, func(cfg *config.Config) error {
		reporting := &cfg.ThreatFeed.Reporting
		if p.IsWeekly {
			reporting.Weekly.Day = p.Day
			reporting.Weekly.Time = p.Time
			reporting.Weekly.Notify = ids
		} else {
			reporting.Daily.Time = p.Time
			reporting.Daily.Notify = ids
		}
		return nil
	})
	if err != nil {
		showReportSettings(w, p, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// showReportSettings displays the form. If formErr is set, it's shown above the
// form.
func showReportSettings(w http.ResponseWriter, p reportPage, formErr error) {
	p.NavData = "config"
	p.Weekdays = weekdays
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "report-settings.html", p)
}
