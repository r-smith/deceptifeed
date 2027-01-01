package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// TestNotificationTypes verifies the settings that each type needs.
func TestNotificationTypes(t *testing.T) {
	tests := []struct {
		name string
		n    Notification
		ok   bool
	}{
		{"email", Notification{Type: NotificationEmail, Security: MailTLS}, true},
		{"email without security", Notification{Type: NotificationEmail}, false},
		{"Microsoft 365", Notification{Type: NotificationMicrosoft365, TenantID: "a", ClientID: "b"}, true},
		{"Microsoft 365 without a tenant ID", Notification{Type: NotificationMicrosoft365, ClientID: "b"}, false},
		{"Microsoft 365 without a client ID", Notification{Type: NotificationMicrosoft365, TenantID: "a"}, false},
		{"Microsoft 365 with an expiry date", Notification{Type: NotificationMicrosoft365, TenantID: "a", ClientID: "b", ClientSecretExpires: "2028-11-23"}, true},
		{"Microsoft 365 with an invalid expiry date", Notification{Type: NotificationMicrosoft365, TenantID: "a", ClientID: "b", ClientSecretExpires: "2028-23-11"}, false},
		{"Slack", Notification{Type: NotificationSlack, URL: Secret{Value: "https://hooks.example.com/abc"}}, true},
		{"Slack without a URL", Notification{Type: NotificationSlack}, false},
		{"Slack with an incomplete URL", Notification{Type: NotificationSlack, URL: Secret{Value: "hooks.example.com/abc"}}, false},
		{"Slack with a URL that can't be read", Notification{Type: NotificationSlack, URL: Secret{Value: "abc", Encrypted: true}}, true},
		{"JSON without a header", Notification{Type: NotificationJSON, URL: Secret{Value: "http://192.0.2.1:8080/"}}, true},
		{"JSON with a header", Notification{Type: NotificationJSON, URL: Secret{Value: "https://example.com"}, Headers: []Header{{Name: "X-API-Key", Secret: Secret{Value: "a"}}}}, true},
		{"JSON with an invalid header name", Notification{Type: NotificationJSON, URL: Secret{Value: "https://example.com"}, Headers: []Header{{Name: "X-API-Key: a", Secret: Secret{Value: "a"}}}}, false},
		{"JSON with a header without a value", Notification{Type: NotificationJSON, URL: Secret{Value: "https://example.com"}, Headers: []Header{{Name: "X-API-Key", Secret: Secret{Value: ""}}}}, false},
		{"unknown type", Notification{Type: "test", Security: MailTLS}, false},
	}
	for _, tt := range tests {
		tt.n.ID = "abc"
		if err := validateNotifications([]Notification{tt.n}); (err == nil) != tt.ok {
			t.Errorf("%s: got error %v", tt.name, err)
		}
	}
}

// TestSecretExpiry verifies the description for each number of days left.
func TestSecretExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(15 * time.Hour)
		tests := map[int]string{
			400: "",
			8:   "",
			7:   "expires in 7 days",
			2:   "expires in 2 days",
			1:   "expires tomorrow",
			0:   "expires today",
			-1:  "has expired",
		}
		for days, want := range tests {
			n := Notification{ClientSecretExpires: time.Now().AddDate(0, 0, days).Format(time.DateOnly)}
			if got := n.SecretExpiry(); got != want {
				t.Errorf("%d days: got %q, want %q", days, got, want)
			}
		}
		if got := (Notification{}).SecretExpiry(); got != "" {
			t.Errorf("got %q without a date", got)
		}
	})
}

// TestClientSecret verifies that the client secret is encrypted when saving, and
// that the password isn't added.
func TestClientSecret(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.xml")
	const original = `<config>
  <threatFeed><port>9000</port></threatFeed>
  <notifications>
    <notification id="abc" type="microsoft365">
      <tenantID>a</tenantID>
      <clientID>b</clientID>
      <clientSecret>test-secret</clientSecret>
    </notification>
  </notifications>
</config>`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}

	text := saveTestFile(t, path)
	if strings.Contains(text, "test-secret") || !strings.Contains(text, `<clientSecret encrypted="true">`) || strings.Contains(text, "<password") {
		t.Errorf("the client secret isn't saved correctly: %s", text)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Notifications[0].ClientSecret; got != (Secret{Value: "test-secret"}) {
		t.Errorf("got client secret %+v after loading", got)
	}
}
