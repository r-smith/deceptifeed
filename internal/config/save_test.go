package config

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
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

// TestSaveKeepsSettings verifies that saving a config file that uses most of
// the settings doesn't change any of them.
func TestSaveKeepsSettings(t *testing.T) {
	const original = `<config>
  <defaultLogPath>honeypot.log</defaultLogPath>
  <threatFeed>
    <enabled>true</enabled>
    <port>9000</port>
    <databasePath>threatfeed.csv</databasePath>
    <excludeListPath>exclude.txt</excludeListPath>
    <threatExpiryHours>48</threatExpiryHours>
    <includePrivateIPs>true</includePrivateIPs>
    <enableTLS>true</enableTLS>
    <certPath>threatfeed.crt</certPath>
    <keyPath>threatfeed.key</keyPath>
    <reporting>
      <enableRSS>false</enableRSS>
      <historyPath>reports.json</historyPath>
      <daily><time>8:30</time><notify>abc</notify></daily>
      <weekly><time>7:15</time><day>friday</day><notify>abc</notify><notify>def</notify></weekly>
      <token>rss-token</token>
    </reporting>
    <allowedIP>192.168.1.0/24</allowedIP>
    <allowedIP>10.0.0.5</allowedIP>
    <token>feed-token</token>
  </threatFeed>
  <honeypotServers>
    <!-- Comments aren't kept. -->
    <server type="ssh">
      <enabled>true</enabled>
      <port>22</port>
      <logConnections>true</logConnections>
      <reportConnections>true</reportConnections>
      <reportInteractions>true</reportInteractions>
      <sessionTimeout>45</sessionTimeout>
      <useProxyProtocol>true</useProxyProtocol>
      <keyPath>ssh.key</keyPath>
      <banner>SSH-2.0-Test</banner>
    </server>
    <server type="http">
      <enabled>true</enabled>
      <port>80</port>
      <logPath>http.log</logPath>
      <logInteractions>true</logInteractions>
      <sourceIpHeader>X-Real-Ip</sourceIpHeader>
      <homePagePath>index.html</homePagePath>
      <errorPagePath>error.html</errorPagePath>
      <errorCode>403</errorCode>
      <headers><header>Server: test</header></headers>
      <rules>
        <include target="path" negate="true">^/$</include>
        <exclude target="user-agent">(?i)test</exclude>
      </rules>
    </server>
    <server type="https">
      <enabled>true</enabled>
      <port>443</port>
      <certPath>https.crt</certPath>
      <keyPath>https.key</keyPath>
    </server>
    <server type="tcp">
      <enabled>false</enabled>
      <port>23</port>
      <sessionTimeout>0</sessionTimeout>
      <banner>\nWelcome\n</banner>
      <prompts>
        <prompt log="username">Username: </prompt>
        <prompt log="password">Password: </prompt>
      </prompts>
    </server>
    <server type="udp">
      <enabled>false</enabled>
      <port>5060</port>
    </server>
  </honeypotServers>
  <alerts>
    <alert id="ghi" type="excessive-hits">
      <name>Busy IPs</name>
      <enabled>true</enabled>
      <notify>abc</notify>
      <notify>def</notify>
      <hits>50</hits>
      <minutes>5</minutes>
      <quietMinutes>60</quietMinutes>
    </alert>
    <alert id="jkl" type="ssh-login">
      <name>SSH admin login</name>
      <enabled>true</enabled>
      <quietMinutes>60</quietMinutes>
      <username>root</username>
      <fromPrivateIPs>true</fromPrivateIPs>
      <fromIP>203.0.113.0/24</fromIP>
      <includeExcludedIPs>true</includeExcludedIPs>
      <honeypot>22</honeypot>
      <username>admin*</username>
      <password> spaces </password>
    </alert>
    <alert id="mno" type="http-request">
      <name>Scans &amp; probes</name>
      <enabled>true</enabled>
      <quietMinutes>60</quietMinutes>
      <match target="path">/wp-*</match>
      <match target="user-agent">*&lt;test&gt;*</match>
    </alert>
  </alerts>
  <notifications>
    <notification id="abc" type="email">
      <name>IT team</name>
      <enabled>true</enabled>
      <from>deceptifeed@example.com</from>
      <to>it@example.com</to>
      <to>helpdesk@example.com</to>
      <server>smtp.example.com</server>
      <port>587</port>
      <security>starttls</security>
      <username>user</username>
    </notification>
  </notifications>
</config>`

	path := filepath.Join(t.TempDir(), "config.xml")
	if err := os.WriteFile(path, []byte(original), 0644); err != nil {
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
		t.Error("settings changed after saving")
	}

	// Saving again doesn't change the file or the backup.
	if second := saveTestFile(t, path); second != first {
		t.Error("file changed after saving again")
	}
	if backup, _ := os.ReadFile(path + ".bak"); string(backup) != original {
		t.Error("backup doesn't match the original file")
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

// TestFileMode verifies that only the user running Deceptifeed can read the
// config file and its backup.
func TestFileMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows doesn't use file modes")
	}
	path := filepath.Join(t.TempDir(), "config.xml")
	checkMode := func(path string) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != fileMode {
			t.Errorf("mode of %s = %o, want %o", filepath.Base(path), got, fileMode)
		}
	}

	if err := Create(path); err != nil {
		t.Fatal(err)
	}
	checkMode(path)

	// Saving also changes the mode of an existing file.
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	saveTestFile(t, path)
	checkMode(path)
	checkMode(path + ".bak")
}
