package config

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// saveTestFile reads a config file, saves it, and returns the new text.
func saveTestFile(t *testing.T, path string) string {
	t.Helper()

	cfg, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestSaveIncludedConfigs verifies that saving the config files included with
// Deceptifeed doesn't change any settings.
func TestSaveIncludedConfigs(t *testing.T) {
	for _, name := range []string{"default-config.xml", "docker-config.xml"} {
		original, err := os.ReadFile(filepath.Join("..", "..", "configs", name))
		if err != nil {
			t.Fatal(err)
		}
		// Use a temporary directory, since saving creates missing directories.
		dir := t.TempDir()
		original = bytes.ReplaceAll(original, []byte("/opt/deceptifeed"), []byte(filepath.ToSlash(dir)))
		path := filepath.Join(dir, "config.xml")
		if err := os.WriteFile(path, original, 0644); err != nil {
			t.Fatal(err)
		}

		before, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		first := saveTestFile(t, path)
		after, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(before, after) {
			t.Errorf("%s: settings changed after saving", name)
		}

		// Saving again doesn't change the file or the backup.
		if second := saveTestFile(t, path); second != first {
			t.Errorf("%s: file changed after saving again", name)
		}
		if backup, _ := os.ReadFile(path + ".bak"); string(backup) != string(original) {
			t.Errorf("%s: backup doesn't match the original file", name)
		}
	}
}

// TestSaveServer verifies how honeypot settings are written.
func TestSaveServer(t *testing.T) {
	tests := []struct {
		name    string
		server  string
		want    string
		notWant string
	}{
		{"type name", `<server type="ssh"><port>22</port></server>`, `<server type="ssh">`, ``},
		{"no timeout", `<server type="tcp"><port>23</port></server>`, ``, `sessionTimeout`},
		{"zero timeout", `<server type="tcp"><port>23</port><sessionTimeout>0</sessionTimeout></server>`, `<sessionTimeout>0</sessionTimeout>`, ``},
		{"no default log path", `<server type="tcp"><port>23</port></server>`, ``, `<logPath>`},
		{"no default banner", `<server type="ssh"><port>22</port></server>`, ``, `<banner>`},
		{"no empty rules", `<server type="http"><port>80</port></server>`, ``, `<rules>`},
		{"negated rule", `<server type="http"><port>80</port><rules><exclude target="path" negate="true">^/$</exclude></rules></server>`, `<exclude target="path" negate="true">^/$</exclude>`, ``},
		{"no empty prompts", `<server type="http"><port>80</port></server>`, ``, `<prompts>`},
		{"headers", `<server type="http"><port>80</port><headers><header>Server: test</header></headers></server>`, `<header>Server: test</header>`, ``},
		{"old log setting", `<server type="http"><port>80</port><logEnabled>true</logEnabled></server>`, `<logInteractions>true</logInteractions>`, `logEnabled`},
		{"prompt spaces and lines", "<server type=\"tcp\"><port>23</port><prompts><prompt log=\"user\">Hello\n\n login: </prompt></prompts></server>", "<prompt log=\"user\">Hello\n\n login: </prompt>", ``},
		{"special characters", `<server type="http"><port>80</port><rules><include target="path">(?i)^/a'b&lt;c&amp;\w+$</include></rules></server>`, `(?i)^/a'b&lt;c&amp;\w+$</include>`, ``},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := loadTestConfig(t, tt.server)
			if err != nil {
				t.Fatal(err)
			}
			got := saveTestFile(t, cfg.FilePath)
			if !strings.Contains(got, tt.want) {
				t.Errorf("file doesn't contain %q:\n%s", tt.want, got)
			}
			if tt.notWant != "" && strings.Contains(got, tt.notWant) {
				t.Errorf("file contains %q:\n%s", tt.notWant, got)
			}
		})
	}
}

// TestSaveInvalid verifies that invalid settings aren't written.
func TestSaveInvalid(t *testing.T) {
	loaded, err := loadTestConfig(t, `<server type="ssh"><port>22</port></server>`)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(loaded.FilePath)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := Read(loaded.FilePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Servers[0].Port = cfg.ThreatFeed.Port
	if _, err := cfg.Save(); err == nil {
		t.Error("got no error for a duplicate port")
	}
	if after, _ := os.ReadFile(loaded.FilePath); string(after) != string(original) {
		t.Error("the file was changed")
	}
}
