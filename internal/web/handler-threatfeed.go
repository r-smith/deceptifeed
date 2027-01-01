package web

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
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
	WebAllowedIPs     string
	RequireToken      bool
	Token             string
	LogPath           string
	Port              string
	EnableTLS         bool
	CertPath          string
	KeyPath           string

	// DefaultLogPath is shown in the form if there's no log path.
	DefaultLogPath string
}

// handleThreatFeed serves the page for changing the threat feed settings.
func (s *webServer) handleThreatFeed(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.Load(s.cfg.Load().FilePath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Couldn't read the configuration file: %v", err), http.StatusInternalServerError)
		return
	}

	feed := cfg.ThreatFeed
	showThreatFeed(w, threatFeedPage{
		ExpiryHours:       strconv.Itoa(max(feed.ExpiryHours, 0)),
		IsPrivateIncluded: feed.IsPrivateIncluded,
		AllowedIPs:        formatNetworks(feed.AllowedIPs),
		WebAllowedIPs:     formatNetworks(feed.WebAllowedIPs),
		RequireToken:      feed.Token != "",
		Token:             updateToken(feed.Token, true),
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
	p := threatFeedPage{
		ExpiryHours:       text("expiryHours"),
		IsPrivateIncluded: r.PostFormValue("includePrivate") != "",
		AllowedIPs:        text("allowedIPs"),
		WebAllowedIPs:     text("webAllowedIPs"),
		RequireToken:      r.PostFormValue("requireToken") != "",
		Token:             text("token"),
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
			return formError(fmt.Sprintf("Feed access: %v.", err))
		}
		feed.WebAllowedIPs, err = parseNetworks(p.WebAllowedIPs)
		if err != nil {
			return formError(fmt.Sprintf("Web UI access: %v.", err))
		}
		for _, network := range feed.WebAllowedIPs {
			if !(config.Access{}).Allows(network.Addr()) {
				return formError(fmt.Sprintf("Web UI access: '%s' isn't a private IP address or network.", network))
			}
		}
		// Keep the browser that's being used from losing access.
		client, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !(config.Access{AllowedIPs: feed.WebAllowedIPs}).Allows(client.Addr()) {
			return formError(fmt.Sprintf("Web UI access: your IP address, %s, needs to be allowed.", client.Addr().Unmap()))
		}
		feed.Token = updateToken(p.Token, p.RequireToken)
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
