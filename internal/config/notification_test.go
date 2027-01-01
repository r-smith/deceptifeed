package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		{"unknown type", Notification{Type: "test", Security: MailTLS}, false},
	}
	for _, tt := range tests {
		tt.n.ID = "abc"
		if err := validateNotifications([]Notification{tt.n}); (err == nil) != tt.ok {
			t.Errorf("%s: got error %v", tt.name, err)
		}
	}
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
