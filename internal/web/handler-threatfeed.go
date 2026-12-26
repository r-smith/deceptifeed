package web

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
)

// threatFeedPage holds the data for the threat feed settings template. The
// values are text, so the form keeps what was entered if there's a problem.
type threatFeedPage struct {
	NavData string
	Error   string

	ExpiryHours       string
	IsPrivateIncluded bool
	DailyTime         string
	WeeklyDay         string
	WeeklyTime        string
	LogPath           string
	DatabasePath      string
	HistoryPath       string

	Weekdays []string
}

// weekdays lists the choices for the day of the weekly report.
var weekdays = []string{"Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"}

// handleThreatFeed serves the page for changing the threat feed settings.
func (s *webServer) handleThreatFeed(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.Load(s.cfg.Load().FilePath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Couldn't read the configuration file: %v", err), http.StatusInternalServerError)
		return
	}

	feed := cfg.ThreatFeed
	daily, weekly := feed.Reporting.Daily, feed.Reporting.Weekly
	showThreatFeed(w, threatFeedPage{
		ExpiryHours:       strconv.Itoa(max(feed.ExpiryHours, 0)),
		IsPrivateIncluded: feed.IsPrivateIncluded,
		DailyTime:         fmt.Sprintf("%02d:%02d", daily.Hour, daily.Minute),
		WeeklyDay:         weekly.Weekday.String(),
		WeeklyTime:        fmt.Sprintf("%02d:%02d", weekly.Hour, weekly.Minute),
		LogPath:           cfg.LogPath,
		DatabasePath:      feed.DatabasePath,
		HistoryPath:       feed.Reporting.HistoryPath,
	}, nil)
}

// handleThreatFeedSubmit saves the threat feed settings and applies them. It
// returns to the Config page, or shows the form again with an error.
func (s *webServer) handleThreatFeedSubmit(w http.ResponseWriter, r *http.Request) {
	text := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	p := threatFeedPage{
		ExpiryHours:       text("expiryHours"),
		IsPrivateIncluded: r.PostFormValue("includePrivate") != "",
		DailyTime:         text("dailyTime"),
		WeeklyDay:         text("weeklyDay"),
		WeeklyTime:        text("weeklyTime"),
		LogPath:           text("logPath"),
		DatabasePath:      text("databasePath"),
		HistoryPath:       text("historyPath"),
	}

	err := s.changeConfig(func(cfg *config.Config) error {
		feed := &cfg.ThreatFeed

		const maxHours = 100_000
		hours, err := parseNumber(p.ExpiryHours, 0, maxHours, 0)
		if err != nil {
			return formError(fmt.Sprintf("The number of hours %v.", err))
		}
		if p.DatabasePath == "" {
			return formError("The threat feed needs a file to save to.")
		}
		if p.DatabasePath == p.HistoryPath {
			return formError("The threat feed and report history need different files.")
		}

		// Don't replace a file that has something else in it.
		if err := checkNewFile(feed.DatabasePath, p.DatabasePath); err != nil {
			return err
		}
		if err := checkNewFile(feed.Reporting.HistoryPath, p.HistoryPath); err != nil {
			return err
		}

		feed.ExpiryHours = hours
		feed.IsPrivateIncluded = p.IsPrivateIncluded
		feed.DatabasePath = p.DatabasePath
		feed.Reporting.Daily.Time = p.DailyTime
		feed.Reporting.Weekly.Day = p.WeeklyDay
		feed.Reporting.Weekly.Time = p.WeeklyTime
		feed.Reporting.HistoryPath = p.HistoryPath
		cfg.LogPath = p.LogPath
		return nil
	})
	if err != nil {
		showThreatFeed(w, p, err)
		return
	}
	http.Redirect(w, r, "/config", http.StatusSeeOther)
}

// showThreatFeed displays the form. If formErr is set, it's shown above the
// form.
func showThreatFeed(w http.ResponseWriter, p threatFeedPage, formErr error) {
	p.NavData = "config"
	p.Weekdays = weekdays
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "threatfeed.html", p)
}

// checkNewFile returns an error if a path was changed to a file that already
// exists or can't be created.
func checkNewFile(oldPath string, newPath string) error {
	if newPath == "" || newPath == oldPath {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(newPath), 0755); err != nil {
		return formError(fmt.Sprintf("Can't use '%s': %v", newPath, err))
	}
	f, err := os.OpenFile(newPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if errors.Is(err, fs.ErrExist) {
		return formError(fmt.Sprintf("'%s' already exists. Choose a new file.", newPath))
	}
	if err != nil {
		return formError(fmt.Sprintf("Can't use '%s': %v", newPath, err))
	}

	// The file is created again when there's something to save.
	_ = f.Close()
	return os.Remove(newPath)
}
