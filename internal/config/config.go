package config

import (
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	DefaultHTTPErrorCode      = 404
	DefaultBannerSSH          = "SSH-2.0-OpenSSH_9.9"
	DefaultSessionTimeout     = 30
	DefaultSessionTimeoutHTTP = 5
	DefaultReportDay          = time.Monday
	DefaultReportHour         = 9
)

// These are the files used when a path isn't set. They're in the same folder as
// the configuration file.
const (
	DefaultLogPath            = "logs/honeypot.log"
	DefaultThreatDatabasePath = "feed/threatfeed.csv"
	DefaultExcludeListPath    = "feed/exclude.txt"
	DefaultReportsPath        = "feed/reports.json"
	DefaultCertPathThreatFeed = "certs/threatfeed.crt"
	DefaultKeyPathThreatFeed  = "certs/threatfeed.key"
)

var (
	// Version stores Deceptifeed's version number. This variable is set at
	// build time using the `-X` option with `-ldflags` and is assigned the
	// latest Git tag. Refer to the Makefile in the project root for details on
	// how it's set.
	Version = "undefined"

	// Hostname identifies the system running Deceptifeed and is primarily used
	// with honeypot logs. It is set once at startup from the
	// DECEPTIFEED_HOSTNAME environment variable or the OS-reported name.
	Hostname string
)

// Config stores the application's settings. It includes honeypot, threatfeed,
// alert, and notification configuration.
type Config struct {
	LogPath       string         `xml:"defaultLogPath,omitempty"`
	ThreatFeed    ThreatFeed     `xml:"threatFeed"`
	Servers       []Server       `xml:"honeypotServers>server"`
	Alerts        Alerts         `xml:"alerts"`
	Notifications []Notification `xml:"notifications>notification,omitempty"`
	FilePath      string         `xml:"-"`
}

// Load reads an XML configuration file, applies defaults, and validates the
// settings.
func Load(filename string) (*Config, error) {
	cfg, err := Read(filename)
	if err != nil {
		return nil, err
	}

	// Finalize the configuration.
	if err := cfg.Prepare(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// Read reads an XML configuration file exactly as written, without applying
// defaults or validating the settings. Use Read to change settings and Save
// them. Use Load to run Deceptifeed with them.
func Read(filename string) (*Config, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var cfg Config

	// Resolve the absolute path.
	abs, err := filepath.Abs(filename)
	if err != nil {
		return nil, err
	}
	cfg.FilePath = abs

	// These settings are on unless the file turns them off.
	cfg.ThreatFeed.Reporting.EnableAtom = true

	// Decode the XML.
	decoder := xml.NewDecoder(file)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, err
	}

	// Files from version 0.80.0 and earlier don't have alert settings.
	if alerts := &cfg.Alerts; alerts.XMLName.Local == "" {
		alerts.Rules = defaultAlertRules()
	}

	cfg.decryptSecrets()
	return &cfg, nil
}

// Prepare finalizes the threatfeed and honeypot server configuration. It
// applies defaults, performs validation, and ensures settings are initialized.
func (c *Config) Prepare() error {
	var errs []error
	seenPorts := make(map[uint16]string)

	// Validate threatfeed port.
	if c.ThreatFeed.Port == 0 {
		errs = append(errs, fmt.Errorf("invalid <port> number for <threatFeed>; assign a port number between 1 and 65535"))
	} else {
		seenPorts[c.ThreatFeed.Port] = "the threat feed"
	}

	for i := range c.Servers {
		s := &c.Servers[i]

		// Validate port (skip remaining checks when invalid).
		if s.Port == 0 {
			errs = append(errs, fmt.Errorf("invalid <port> number for honeypot #%d (%s); assign a port number between 1 and 65535", i+1, s.Type))
			continue
		}

		// Duplicate port check.
		if svc, exists := seenPorts[s.Port]; exists {
			errs = append(errs, fmt.Errorf("<port> %d is used by both %s and honeypot #%d (%s)", s.Port, svc, i+1, s.Type))
		} else {
			seenPorts[s.Port] = fmt.Sprintf("honeypot #%d (%s)", i+1, s.Type)
		}

		// Use the default SSH banner if no banner is specified.
		if s.Type == SSH && s.Banner == "" {
			s.Banner = DefaultBannerSSH
		}

		// UDP honeypots always log what they receive, and they never report to
		// the threatfeed.
		if s.Type == UDP {
			s.LogConnections = false
			s.LogInteractions = true
			s.ReportConnections = false
			s.ReportInteractions = false
		}

		// Apply default SessionTimeout if unset or out of range. Unset values
		// are set to -1 by UnmarshalXML. The valid range is 0-60 for TCP and
		// 1-60 for all other honeypot types.
		if s.SessionTimeout < 0 || s.SessionTimeout > 60 || (s.SessionTimeout == 0 && s.Type != TCP) {
			if s.Type == HTTP || s.Type == HTTPS {
				s.SessionTimeout = DefaultSessionTimeoutHTTP
			} else {
				s.SessionTimeout = DefaultSessionTimeout
			}
		}

		// Canonicalize the source IP header name.
		s.SourceIPHeader = http.CanonicalHeaderKey(s.SourceIPHeader)

		// Parse custom HTTP response headers.
		s.parseHeaders()

		// Validate and compile regex rules.
		if err := s.compileRules(); err != nil {
			errs = append(errs, fmt.Errorf("invalid <rules> defined for honeypot #%d (%s/%d): %w", i+1, s.Type, s.Port, err))
		}

		// Validate the domain for Let's Encrypt.
		if err := s.checkDomain(); err != nil {
			errs = append(errs, fmt.Errorf("invalid <domain> settings for honeypot #%d (%s/%d): %w", i+1, s.Type, s.Port, err))
		}

		// Ensure only one proxy method is used.
		if (s.Type == HTTP || s.Type == HTTPS) && (s.UseProxyProtocol && s.SourceIPHeader != "") {
			errs = append(errs, fmt.Errorf("conflicting proxy settings defined for honeypot #%d (%s/%d); choose either <useProxyProtocol> or <sourceIpHeader>", i+1, s.Type, s.Port))
		}
	}

	// Initialize reporting fields.
	if err := c.ThreatFeed.Reporting.Daily.init(); err != nil {
		errs = append(errs, fmt.Errorf("invalid <daily> schedule: %w", err))
	}
	if err := c.ThreatFeed.Reporting.Weekly.init(); err != nil {
		errs = append(errs, fmt.Errorf("invalid <weekly> schedule: %w", err))
	}

	if err := validateAlertRules(c.Alerts.Rules); err != nil {
		errs = append(errs, err)
	}
	if err := validateNotifications(c.Notifications); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(errs...)
}

// Init gets the settings ready to use. It sets default paths, resolves paths,
// creates missing directories, and sorts the honeypots by port number.
func (c *Config) Init() error {
	c.setDefaultPaths()
	if err := c.ResolvePaths(); err != nil {
		return err
	}
	if err := c.ensureDirs(); err != nil {
		return err
	}
	slices.SortFunc(c.Servers, func(a, b Server) int {
		return cmp.Compare(a.Port, b.Port)
	})
	return nil
}

// setDefaultPaths fills in the paths that aren't set.
func (c *Config) setDefaultPaths() {
	dir := filepath.Dir(c.FilePath)
	setDefault := func(path *string, name string) {
		if *path == "" {
			*path = filepath.Join(dir, name)
		}
	}

	setDefault(&c.LogPath, DefaultLogPath)

	feed := &c.ThreatFeed
	setDefault(&feed.DatabasePath, DefaultThreatDatabasePath)
	setDefault(&feed.ExcludeListPath, DefaultExcludeListPath)
	setDefault(&feed.Reporting.HistoryPath, DefaultReportsPath)
	if feed.CertPath == "" && feed.KeyPath == "" {
		setDefault(&feed.CertPath, DefaultCertPathThreatFeed)
		setDefault(&feed.KeyPath, DefaultKeyPathThreatFeed)
	}

	for i := range c.Servers {
		s := &c.Servers[i]
		if s.LogPath == "" {
			s.LogPath = c.LogPath
		}
		switch {
		case s.Type == HTTPS && s.CertPath == "" && s.KeyPath == "":
			setDefault(&s.CertPath, s.DefaultCertPath())
			setDefault(&s.KeyPath, s.DefaultKeyPath())
		case s.Type == SSH:
			setDefault(&s.KeyPath, s.DefaultKeyPath())
		}
	}
}

// ResolvePaths updates all config paths with the cleaned and absolute
// representation of the path. Relative paths start from the folder that has the
// configuration file. Empty paths and disabled components are skipped, except
// for the logs of disabled honeypots.
func (c *Config) ResolvePaths() error {
	dir := filepath.Dir(c.FilePath)

	// The logs of disabled honeypots can still be viewed in the web interface.
	paths := c.ActivePaths()
	for i := range c.Servers {
		if s := &c.Servers[i]; !s.Enabled {
			paths = append(paths, &s.LogPath)
		}
	}

	// Update the config struct with the cleaned and absolute paths.
	for _, p := range paths {
		if *p == "" {
			continue
		}

		path := *p
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		abs, err := filepath.Abs(path)
		if err != nil {
			return fmt.Errorf("couldn't resolve '%v': %w", *p, err)
		}

		*p = abs
	}

	return nil
}

// ensureDirs ensures the filesystem is ready by creating parent directories
// for file paths defined in the configuration. It skips empty paths and
// returns an error if a directory can't be created.
func (c *Config) ensureDirs() error {
	for _, p := range c.ActivePaths() {
		if *p == "" {
			continue
		}
		dir := filepath.Dir(*p)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("couldn't create '%v': %w", dir, err)
		}
		info, err := os.Stat(dir)
		if err != nil {
			return fmt.Errorf("couldn't access '%v': %w", dir, err)
		}
		if !info.IsDir() {
			return fmt.Errorf("path '%v' is not a directory", dir)
		}
	}
	return nil
}

// ActivePaths returns a slice of pointers to all configuration paths for
// components that are currently enabled.
func (c *Config) ActivePaths() []*string {
	// Start with global log path.
	paths := []*string{&c.LogPath}

	// Collect threatfeed paths.
	if c.ThreatFeed.Enabled {
		paths = append(paths,
			&c.ThreatFeed.DatabasePath,
			&c.ThreatFeed.ExcludeListPath,
			&c.ThreatFeed.Reporting.HistoryPath,
		)
		if c.ThreatFeed.EnableTLS {
			paths = append(paths,
				&c.ThreatFeed.CertPath,
				&c.ThreatFeed.KeyPath,
			)
		}
	}

	// Collect honeypot paths.
	for i := range c.Servers {
		s := &c.Servers[i]
		if !s.Enabled {
			continue
		}
		paths = append(paths,
			&s.LogPath,
			&s.CertPath,
			&s.KeyPath,
			&s.HomePagePath,
			&s.ErrorPagePath,
		)
	}

	return paths
}

// GetHostIP returns the local IP address of the system, defaulting to
// "127.0.0.1" if it cannot be determined. If there is more than one active IP
// address on the system, only the first found is returned.
func GetHostIP() string {
	const failedLookup = "127.0.0.1"

	interfaces, err := net.Interfaces()
	if err != nil {
		return failedLookup
	}

	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 {
			continue
		}

		addrs, err := i.Addrs()
		if err != nil {
			return failedLookup
		}

		for _, addr := range addrs {
			if ip, ok := addr.(*net.IPNet); ok && !ip.IP.IsLoopback() {
				if ip.IP.To4() != nil {
					return ip.IP.String()
				}
			}
		}
	}
	return failedLookup
}

// InitHostname resolves the system's hostname and stores it in the global
// Hostname variable. It should be called once during application startup.
func InitHostname() {
	Hostname = getHostname()
}

// getHostname returns the system's hostname. It first checks for a value
// provided via environment variable, then falls back to the name reported by
// the OS.
func getHostname() string {
	if h, ok := os.LookupEnv("DECEPTIFEED_HOSTNAME"); ok {
		return h
	}

	if h, err := os.Hostname(); err == nil {
		return h
	}

	return ""
}
