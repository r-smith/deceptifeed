package web

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/r-smith/deceptifeed/internal/config"
	"github.com/r-smith/deceptifeed/internal/console"
)

// changeConfig changes the settings, saves them to the configuration file, and
// applies them. Nothing changes if it returns an error. The request is only used
// to log who made the change.
func (s *webServer) changeConfig(r *http.Request, change func(*config.Config) error) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()

	cfg, err := config.Read(s.cfg.Load().FilePath)
	if err != nil {
		return err
	}
	if err := change(cfg); err != nil {
		return err
	}
	ready, err := cfg.Save()
	if err != nil {
		return err
	}
	console.Info(console.Cfg, "Settings saved to '%s' by %s", cfg.FilePath, clientIP(r))
	s.cfg.Store(ready)
	s.notifier.Apply(ready.Notifications)
	s.db.Apply(ready.ThreatFeed)
	s.db.SetAlertRules(ready.Alerts.Rules)

	// Honeypots that can't start are shown on the Config page.
	_ = s.honeypots.Apply(ready.Servers)
	return nil
}

// newID returns a random ID for something new in the settings.
func newID() string {
	return strings.ToLower(rand.Text()[:8])
}

// formError is a problem with a submitted form that the user needs to fix.
type formError string

func (e formError) Error() string { return string(e) }

// formMessage returns the message to show above a form for an error.
func formMessage(err error) string {
	if _, ok := errors.AsType[formError](err); ok {
		return err.Error()
	}
	return fmt.Sprintf("The settings couldn't be saved: %v", err)
}

// parseLines returns each line of a form value, without blank lines.
func parseLines(value string) []string {
	var lines []string
	for line := range strings.Lines(value) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// parseNumber converts a form value to a number within the given range. It
// returns unset if the value is blank.
func parseNumber(value string, low int, high int, unset int) (int, error) {
	if value == "" {
		return unset, nil
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < low || n > high {
		return unset, fmt.Errorf("must be between %d and %d", low, high)
	}
	return n, nil
}

// checkCertPaths returns an error if only one path is set, or if both are the
// same file.
func checkCertPaths(certPath string, keyPath string) error {
	if (certPath == "") != (keyPath == "") {
		return formError("Enter both a certificate file and a private key file, or leave both blank.")
	}
	if certPath != "" && certPath == keyPath {
		return formError("The certificate and private key need different files.")
	}
	return nil
}
