package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSecrets verifies that a password is encrypted when saving, and that it's
// only readable with the same key.
func TestSecrets(t *testing.T) {
	const password = `a<b&c d'é`
	path := filepath.Join(t.TempDir(), "config.xml")
	keyPath := filepath.Join(filepath.Dir(path), keyFileName)

	// A password entered by hand isn't encrypted yet.
	const original = `<config>
  <threatFeed><port>9000</port></threatFeed>
  <notifications>
    <notification id="abc" type="email">
      <security>tls</security>
      <password>a&lt;b&amp;c d'é</password>
    </notification>
  </notifications>
</config>`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	check := func(want Secret) {
		t.Helper()
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Notifications[0].Password; got != want {
			t.Errorf("got password %+v, want %+v", got, want)
		}
	}
	check(Secret{Value: password})

	for range 2 {
		text := saveTestFile(t, path)
		if strings.Contains(text, "c d") || !strings.Contains(text, `<password encrypted="true">`) {
			t.Fatalf("the password isn't encrypted: %s", text)
		}
		check(Secret{Value: password})
	}

	// Without the key, the encrypted password is kept.
	if err := os.Rename(keyPath, keyPath+".old"); err != nil {
		t.Fatal(err)
	}
	saveTestFile(t, path)
	cfg, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifications[0].Password.IsSet() {
		t.Error("the password was decrypted without the key")
	}
	check(cfg.Notifications[0].Password)

	// It can be read again after the key is back.
	if err := os.Rename(keyPath+".old", keyPath); err != nil {
		t.Fatal(err)
	}
	check(Secret{Value: password})

	// A damaged key isn't replaced.
	if err := os.WriteFile(keyPath, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Notifications[0].Password = Secret{Value: "new"}
	if _, err := cfg.Save(); err == nil {
		t.Error("saved a new password with a damaged key")
	}
}

// TestNoKeyFile verifies that the key file isn't created without a secret.
func TestNoKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.xml")
	if err := os.WriteFile(path, []byte("<config><threatFeed><port>9000</port></threatFeed></config>"), 0600); err != nil {
		t.Fatal(err)
	}
	saveTestFile(t, path)
	if _, err := os.Stat(filepath.Join(filepath.Dir(path), keyFileName)); !os.IsNotExist(err) {
		t.Errorf("the key file was created: %v", err)
	}
}
