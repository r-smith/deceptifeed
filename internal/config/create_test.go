package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCreate verifies that a new config file is ready to use, and that saving
// it doesn't change anything.
func TestCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.xml")
	if err := Create(path); err != nil {
		t.Fatal(err)
	}
	created, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.ThreatFeed.Enabled || cfg.ThreatFeed.Port != 9000 {
		t.Errorf("got threatfeed enabled = %t on port %d", cfg.ThreatFeed.Enabled, cfg.ThreatFeed.Port)
	}
	if !cfg.ThreatFeed.Reporting.EnableAtom {
		t.Error("the Atom reports are off")
	}
	want := map[ServerType]uint16{SSH: 2222, HTTP: 8080, HTTPS: 8443}
	if len(cfg.Servers) != len(want) {
		t.Errorf("got %d honeypots, want %d", len(cfg.Servers), len(want))
	}
	for _, s := range cfg.Servers {
		if !s.Enabled || s.Port != want[s.Type] {
			t.Errorf("got %s honeypot enabled = %t on port %d", s.Type, s.Enabled, s.Port)
		}
	}

	if saved := saveTestFile(t, path); saved != string(created) {
		t.Errorf("file changed after saving:\n%s", saved)
	}
}

// TestCreateMissingFolder verifies that a mistyped folder is an error.
func TestCreateMissingFolder(t *testing.T) {
	if err := Create(filepath.Join(t.TempDir(), "missing", "config.xml")); err == nil {
		t.Error("got no error for a folder that doesn't exist")
	}
}
