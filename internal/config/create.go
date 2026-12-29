package config

import "os"

// Create writes a new configuration file with the default settings. It turns on
// the threatfeed and one honeypot each for SSH, HTTP, and HTTPS.
func Create(filename string) error {
	c := &Config{
		ThreatFeed: ThreatFeed{
			Enabled:     true,
			Port:        9000,
			ExpiryHours: 336, // 14 days.
		},
	}
	c.ThreatFeed.Reporting.EnableAtom = true
	c.ThreatFeed.Reporting.Daily.Time = "09:00"
	c.ThreatFeed.Reporting.Weekly.Time = "09:00"
	c.ThreatFeed.Reporting.Weekly.Day = "Monday"
	c.ThreatFeed.Reporting.Alerts.Rules = defaultAlertRules()

	honeypots := []struct {
		serverType ServerType
		port       uint16
	}{
		{SSH, 2222},
		{HTTP, 8080},
		{HTTPS, 8443},
	}
	for _, h := range honeypots {
		s := NewServer(h.serverType)
		s.Port = h.port
		c.Servers = append(c.Servers, s)
	}

	data, err := c.encode()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filename, data, fileMode); err != nil {
		// Don't leave an incomplete file.
		_ = os.Remove(filename)
		return err
	}
	return nil
}
