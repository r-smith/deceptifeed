package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

// TestLoadAlerts verifies that the default alerts are only used if the config
// file doesn't have any alert settings.
func TestLoadAlerts(t *testing.T) {
	custom := AlertRule{ID: "abc", Type: AlertExcessiveHits, Name: "Test", Enabled: true, Hits: 50, Minutes: 5, QuietMinutes: 60}
	tests := []struct {
		name   string
		alerts string
		want   []AlertRule
	}{
		{"no settings", "", defaultAlertRules()},
		{"no alerts", "<alerts></alerts>", nil},
		{"one alert", `<alerts><alert id="abc" type="excessive-hits"><name>Test</name><enabled>true</enabled><hits>50</hits><minutes>5</minutes><quietMinutes>60</quietMinutes></alert></alerts>`, []AlertRule{custom}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.xml")
			text := "<config><threatFeed><port>9000</port></threatFeed>" + tt.alerts + "</config>"
			if err := os.WriteFile(path, []byte(text), 0644); err != nil {
				t.Fatal(err)
			}

			// The alerts are the same after saving.
			for range 2 {
				cfg, err := Load(path)
				if err != nil {
					t.Fatal(err)
				}
				if got := cfg.Alerts.Rules; !reflect.DeepEqual(got, tt.want) {
					t.Errorf("got %+v, want %+v", got, tt.want)
				}
				saveTestFile(t, path)
			}
		})
	}
}

func TestValidateAlertRules(t *testing.T) {
	valid := defaultAlertRules()[0]
	tests := []struct {
		name   string
		change func(*AlertRule)
		ok     bool
	}{
		{"valid", func(r *AlertRule) {}, true},
		{"no id", func(r *AlertRule) { r.ID = "" }, false},
		{"duplicate id", func(r *AlertRule) { r.ID = "other" }, false},
		{"unknown type", func(r *AlertRule) { r.Type = "test" }, false},
		{"no hits", func(r *AlertRule) { r.Hits = 0 }, false},
		{"too many hits", func(r *AlertRule) { r.Hits = MaxAlertHits + 1 }, false},
		{"no minutes", func(r *AlertRule) { r.Minutes = 0 }, false},
		{"too many minutes", func(r *AlertRule) { r.Minutes = MaxAlertMinutes + 1 }, false},
		{"failed logins", func(r *AlertRule) { r.Type = AlertFailedLogins }, true},
		{"failed logins without a limit", func(r *AlertRule) { r.Type = AlertFailedLogins; r.Hits = 0 }, false},
		{"connection", func(r *AlertRule) { *r = AlertRule{ID: "connection", Type: AlertConnection, QuietMinutes: 60} }, true},
		{"http request", func(r *AlertRule) {
			*r = AlertRule{ID: "http", Type: AlertHTTPRequest, QuietMinutes: 60, Matches: []RequestMatch{{Target: "path", Pattern: "/test"}}}
		}, true},
		{"http request without a target", func(r *AlertRule) {
			*r = AlertRule{ID: "http", Type: AlertHTTPRequest, QuietMinutes: 60, Matches: []RequestMatch{{Pattern: "/test"}}}
		}, false},
		{"ssh login", func(r *AlertRule) { *r = AlertRule{ID: "ssh", Type: AlertSSHLogin, QuietMinutes: 60} }, true},
		{"ssh login without quiet minutes", func(r *AlertRule) { *r = AlertRule{ID: "ssh", Type: AlertSSHLogin} }, false},
		{"no quiet minutes", func(r *AlertRule) { r.QuietMinutes = 0 }, false},
		{"too many quiet minutes", func(r *AlertRule) { r.QuietMinutes = MaxAlertMinutes + 1 }, false},
	}
	for _, tt := range tests {
		other, rule := valid, valid
		other.ID = "other"
		tt.change(&rule)
		if err := validateAlertRules([]AlertRule{other, rule}); (err == nil) != tt.ok {
			t.Errorf("%s: got error %v", tt.name, err)
		}
	}
}

// TestDeleteNotificationFromAlerts verifies that deleting a notification
// removes it from every alert, and leaves the other notifications.
func TestDeleteNotificationFromAlerts(t *testing.T) {
	var cfg Config
	cfg.Alerts.Rules = []AlertRule{
		{ID: "one", Notify: []string{"abc", "def"}},
		{ID: "two", Notify: []string{"abc"}},
	}
	cfg.DeleteNotification("abc")

	rules := cfg.Alerts.Rules
	if !slices.Equal(rules[0].Notify, []string{"def"}) || len(rules[1].Notify) != 0 {
		t.Errorf("got %v and %v, want [def] and []", rules[0].Notify, rules[1].Notify)
	}
}
