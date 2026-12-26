package web

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/threatfeed"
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
	ExcludeListPath   string
	HistoryPath       string
	Port              string
	EnableTLS         bool
	CertPath          string
	KeyPath           string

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
		ExcludeListPath:   feed.ExcludeListPath,
		HistoryPath:       feed.Reporting.HistoryPath,
		Port:              strconv.Itoa(int(feed.Port)),
		EnableTLS:         feed.EnableTLS,
		CertPath:          feed.CertPath,
		KeyPath:           feed.KeyPath,
	}, nil)
}

// handleThreatFeedSubmit saves the threat feed settings and applies them. It
// returns to the Config page, or shows the form again with an error. The Config
// page is at a new address if the port or HTTPS was changed.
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
		ExcludeListPath:   text("excludeListPath"),
		HistoryPath:       text("historyPath"),
		Port:              text("port"),
		EnableTLS:         r.PostFormValue("enableTLS") != "",
		CertPath:          text("certPath"),
		KeyPath:           text("keyPath"),
	}

	s.listenMu.Lock()
	defer s.listenMu.Unlock()
	var newListener *listener
	address := "/config"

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
		if p.ExcludeListPath != "" && (p.ExcludeListPath == p.DatabasePath || p.ExcludeListPath == p.HistoryPath) {
			return formError("The exclude list needs its own file.")
		}

		// Don't replace a file that has something else in it.
		if err := checkNewFile(feed.DatabasePath, p.DatabasePath); err != nil {
			return err
		}
		if err := checkNewFile(feed.Reporting.HistoryPath, p.HistoryPath); err != nil {
			return err
		}

		if err := checkExcludeFile(feed.ExcludeListPath, p.ExcludeListPath); err != nil {
			return err
		}

		feed.ExpiryHours = hours
		feed.IsPrivateIncluded = p.IsPrivateIncluded
		feed.DatabasePath = p.DatabasePath
		feed.ExcludeListPath = p.ExcludeListPath
		feed.Reporting.Daily.Time = p.DailyTime
		feed.Reporting.Weekly.Day = p.WeeklyDay
		feed.Reporting.Weekly.Time = p.WeeklyTime
		feed.Reporting.HistoryPath = p.HistoryPath
		cfg.LogPath = p.LogPath

		// Open the new port before saving, in case it can't be used.
		old := *feed
		if err := parseListenSettings(p, cfg); err != nil {
			return err
		}
		if feed.Port == old.Port && feed.EnableTLS == old.EnableTLS && feed.CertPath == old.CertPath && feed.KeyPath == old.KeyPath {
			return nil
		}
		newListener, err = s.listen(*feed)
		if err != nil {
			return formError(fmt.Sprintf("Can't use the new web server settings: %v", err))
		}
		address = configAddress(r, old, *feed)
		return nil
	})
	if err != nil {
		if newListener != nil && newListener.TCPListener != s.current.TCPListener {
			_ = newListener.TCPListener.Close()
		}
		showThreatFeed(w, p, err)
		return
	}
	if newListener != nil {
		s.serve(newListener)
	}
	http.Redirect(w, r, address, http.StatusSeeOther)
}

// parseListenSettings updates the port and HTTPS settings with the submitted
// form.
func parseListenSettings(p threatFeedPage, cfg *config.Config) error {
	port, err := parseNumber(p.Port, 1, 65535, 0)
	if err != nil || port == 0 {
		return formError("The port must be between 1 and 65535.")
	}
	for _, srv := range cfg.Servers {
		if int(srv.Port) == port {
			return formError(fmt.Sprintf("Port %d is used by a honeypot.", port))
		}
	}

	if p.EnableTLS {
		if (p.CertPath == "") != (p.KeyPath == "") {
			return formError("Enter both a certificate file and a private key file, or leave both blank.")
		}
		if p.CertPath != "" && p.CertPath == p.KeyPath {
			return formError("The certificate and private key need different files.")
		}

		// A new certificate is created if the files don't exist.
		for _, path := range []string{p.CertPath, p.KeyPath} {
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
				if err := checkNewFile("", path); err != nil {
					return err
				}
			}
		}
	}

	cfg.ThreatFeed.Port = uint16(port)
	cfg.ThreatFeed.EnableTLS = p.EnableTLS
	cfg.ThreatFeed.CertPath = p.CertPath
	cfg.ThreatFeed.KeyPath = p.KeyPath
	return nil
}

// configAddress returns the address of the Config page after the port or HTTPS
// is changed.
func configAddress(r *http.Request, old config.ThreatFeed, feed config.ThreatFeed) string {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		// Browsers leave out the port if it's the default.
		host = strings.Trim(r.Host, "[]")
		port = "80"
		if r.TLS != nil {
			port = "443"
		}
	}
	if feed.Port != old.Port {
		port = strconv.Itoa(int(feed.Port))
	}

	scheme := "http"
	if feed.EnableTLS {
		scheme = "https"
	}
	address := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: "/config"}
	return address.String()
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

// checkExcludeFile returns an error if the exclude list was changed to a file
// that can't be used. The file can already exist if it's an exclude list.
func checkExcludeFile(oldPath string, newPath string) error {
	if newPath == "" || newPath == oldPath {
		return nil
	}

	data, err := os.ReadFile(newPath)
	if errors.Is(err, fs.ErrNotExist) {
		return checkNewFile(oldPath, newPath)
	}
	if err != nil {
		return formError(fmt.Sprintf("Can't use '%s': %v", newPath, err))
	}
	if err := threatfeed.CheckExcludeList(string(data)); err != nil {
		return formError(fmt.Sprintf("'%s' isn't an exclude list: %v", newPath, err))
	}
	return nil
}
