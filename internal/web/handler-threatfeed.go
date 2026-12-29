package web

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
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
	AllowedIPs        string
	RequireToken      bool
	Token             string
	EnableAtom        bool
	AtomAllowedIPs    string
	RequireAtomToken  bool
	AtomToken         string
	DailyTime         string
	DailyNotify       []notifyChoice
	WeeklyDay         string
	WeeklyTime        string
	WeeklyNotify      []notifyChoice
	LogPath           string
	Port              string
	EnableTLS         bool
	CertPath          string
	KeyPath           string

	// These are the choices and defaults shown in the form.
	Weekdays       []string
	DefaultLogPath string
}

// notifyChoice is a notification in the form that a report can be sent to.
type notifyChoice struct {
	config.Notification
	Checked bool
}

// newNotifyChoices returns the choices for the form, with the given IDs checked.
func newNotifyChoices(notifications []config.Notification, ids []string) []notifyChoice {
	choices := make([]notifyChoice, len(notifications))
	for i, n := range notifications {
		choices[i] = notifyChoice{Notification: n, Checked: slices.Contains(ids, n.ID)}
	}
	return choices
}

// checkedIDs returns the IDs of the notifications that are checked.
func checkedIDs(choices []notifyChoice) []string {
	var ids []string
	for _, choice := range choices {
		if choice.Checked {
			ids = append(ids, choice.ID)
		}
	}
	return ids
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
		AllowedIPs:        formatNetworks(feed.AllowedIPs),
		RequireToken:      feed.Token != "",
		Token:             updateToken(feed.Token, true),
		EnableAtom:        feed.Reporting.EnableAtom,
		AtomAllowedIPs:    formatNetworks(feed.Reporting.AllowedIPs),
		RequireAtomToken:  feed.Reporting.Token != "",
		AtomToken:         updateToken(feed.Reporting.Token, true),
		DailyTime:         fmt.Sprintf("%02d:%02d", daily.Hour, daily.Minute),
		DailyNotify:       newNotifyChoices(cfg.Notifications, daily.Notify),
		WeeklyDay:         weekly.Weekday.String(),
		WeeklyTime:        fmt.Sprintf("%02d:%02d", weekly.Hour, weekly.Minute),
		WeeklyNotify:      newNotifyChoices(cfg.Notifications, weekly.Notify),
		LogPath:           cfg.LogPath,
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
	notifications := s.cfg.Load().Notifications
	p := threatFeedPage{
		ExpiryHours:       text("expiryHours"),
		IsPrivateIncluded: r.PostFormValue("includePrivate") != "",
		AllowedIPs:        text("allowedIPs"),
		RequireToken:      r.PostFormValue("requireToken") != "",
		Token:             text("token"),
		EnableAtom:        r.PostFormValue("enableAtom") != "",
		AtomAllowedIPs:    text("atomAllowedIPs"),
		RequireAtomToken:  r.PostFormValue("requireAtomToken") != "",
		AtomToken:         text("atomToken"),
		DailyTime:         text("dailyTime"),
		DailyNotify:       newNotifyChoices(notifications, r.PostForm["dailyNotify"]),
		WeeklyDay:         text("weeklyDay"),
		WeeklyTime:        text("weeklyTime"),
		WeeklyNotify:      newNotifyChoices(notifications, r.PostForm["weeklyNotify"]),
		LogPath:           text("logPath"),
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
		feed.ExpiryHours = hours
		feed.IsPrivateIncluded = p.IsPrivateIncluded
		feed.AllowedIPs, err = parseNetworks(p.AllowedIPs)
		if err != nil {
			return formError(fmt.Sprintf("Allowed IPs: %v.", err))
		}
		feed.Token = updateToken(p.Token, p.RequireToken)
		feed.Reporting.EnableAtom = p.EnableAtom
		feed.Reporting.AllowedIPs, err = parseNetworks(p.AtomAllowedIPs)
		if err != nil {
			return formError(fmt.Sprintf("Allowed IPs for RSS: %v.", err))
		}
		feed.Reporting.Token = updateToken(p.AtomToken, p.RequireAtomToken)
		feed.Reporting.Daily.Time = p.DailyTime
		feed.Reporting.Daily.Notify = checkedIDs(p.DailyNotify)
		feed.Reporting.Weekly.Day = p.WeeklyDay
		feed.Reporting.Weekly.Time = p.WeeklyTime
		feed.Reporting.Weekly.Notify = checkedIDs(p.WeeklyNotify)
		cfg.LogPath = p.LogPath

		// Open the new port before saving, in case it can't be used.
		old := *feed
		if err := parseListenSettings(p, cfg); err != nil {
			return err
		}
		if feed.Port == old.Port && feed.EnableTLS == old.EnableTLS && feed.CertPath == old.CertPath && feed.KeyPath == old.KeyPath {
			return nil
		}
		ready, err := cfg.Ready()
		if err != nil {
			return err
		}
		if feed.EnableTLS {
			if err := checkCanCreate(ready.ThreatFeed.CertPath); err != nil {
				return err
			}
			if err := checkCanCreate(ready.ThreatFeed.KeyPath); err != nil {
				return err
			}
		}
		newListener, err = s.listen(ready.ThreatFeed)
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

// updateToken returns the token, or creates one if it's blank. It returns blank
// if a token isn't required.
func updateToken(token string, required bool) string {
	if !required {
		return ""
	}
	if token == "" {
		return rand.Text()
	}
	return token
}

// parseNetworks converts a form value with one IP address or network per line.
func parseNetworks(value string) ([]config.Network, error) {
	var networks []config.Network
	for line := range strings.Lines(value) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		network, err := config.ParseNetwork(line)
		if err != nil {
			return nil, err
		}
		networks = append(networks, network)
	}
	return networks, nil
}

// formatNetworks returns the text to show in the form, with one IP address or
// network per line.
func formatNetworks(networks []config.Network) string {
	lines := make([]string, len(networks))
	for i, network := range networks {
		lines[i] = network.String()
	}
	return strings.Join(lines, "\n")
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
		if err := checkCertPaths(p.CertPath, p.KeyPath); err != nil {
			return err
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
	p.DefaultLogPath = config.DefaultLogPath
	if formErr != nil {
		p.Error = formMessage(formErr)
		w.WriteHeader(http.StatusBadRequest)
	}
	_ = parsedTemplates.ExecuteTemplate(w, "threatfeed.html", p)
}

// checkCanCreate returns an error if a file doesn't exist and can't be created.
func checkCanCreate(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return formError(fmt.Sprintf("Can't use '%s': %v", path, err))
	}
	_ = f.Close()
	return os.Remove(path)
}
