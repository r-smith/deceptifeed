package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadTestConfig loads a config file that contains the given honeypot servers.
func loadTestConfig(t *testing.T, servers string) (*Config, error) {
	t.Helper()

	text := `<config>
  <defaultLogPath>default.log</defaultLogPath>
  <threatFeed><enabled>true</enabled><port>9000</port></threatFeed>
  <honeypotServers>` + servers + `</honeypotServers>
</config>`

	path := filepath.Join(t.TempDir(), "config.xml")
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

// loadTestServer loads a config file with a single honeypot server and returns
// that server. The test fails if the config is invalid.
func loadTestServer(t *testing.T, server string) Server {
	t.Helper()

	cfg, err := loadTestConfig(t, server)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Servers) != 1 {
		t.Fatalf("got %d servers, want 1", len(cfg.Servers))
	}
	return cfg.Servers[0]
}

// The config files included with Deceptifeed must always load.
func TestLoadIncludedConfigs(t *testing.T) {
	for _, name := range []string{"default-config.xml", "docker-config.xml"} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load(filepath.Join("..", "..", "configs", name)); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestLoadSessionTimeout(t *testing.T) {
	tests := []struct {
		name   string
		server string
		want   int
	}{
		{"valid", `<server type="ssh"><port>22</port><sessionTimeout>45</sessionTimeout></server>`, 45},
		{"not set", `<server type="ssh"><port>22</port></server>`, DefaultSessionTimeout},
		{"not set for HTTP", `<server type="http"><port>80</port></server>`, DefaultSessionTimeoutHTTP},
		{"too high", `<server type="ssh"><port>22</port><sessionTimeout>61</sessionTimeout></server>`, DefaultSessionTimeout},
		{"zero is allowed for TCP", `<server type="tcp"><port>23</port><sessionTimeout>0</sessionTimeout></server>`, 0},
		{"zero is not allowed for SSH", `<server type="ssh"><port>22</port><sessionTimeout>0</sessionTimeout></server>`, DefaultSessionTimeout},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := loadTestServer(t, tt.server).SessionTimeout; got != tt.want {
				t.Errorf("SessionTimeout = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestLoadLogPath(t *testing.T) {
	s := loadTestServer(t, `<server type="ssh"><port>22</port></server>`)
	if s.LogPath != "default.log" {
		t.Errorf("LogPath = %q, want the default log path", s.LogPath)
	}

	s = loadTestServer(t, `<server type="ssh"><port>22</port><logPath>ssh.log</logPath></server>`)
	if s.LogPath != "ssh.log" {
		t.Errorf("LogPath = %q, want %q", s.LogPath, "ssh.log")
	}
}

func TestLoadSourceIPHeader(t *testing.T) {
	s := loadTestServer(t, `<server type="http"><port>80</port><sourceIpHeader>CF-Connecting-IP</sourceIpHeader></server>`)
	if want := "Cf-Connecting-Ip"; s.SourceIPHeader != want {
		t.Errorf("SourceIPHeader = %q, want %q", s.SourceIPHeader, want)
	}
}

// UDP honeypots must never report to the threatfeed.
func TestLoadUDPNeverReports(t *testing.T) {
	s := loadTestServer(t, `<server type="udp"><port>5060</port><reportConnections>true</reportConnections><reportInteractions>true</reportInteractions></server>`)
	if s.ReportConnections || s.ReportInteractions {
		t.Error("UDP honeypot is set to report to the threatfeed")
	}
}

// Config files that use the old setting names must still work.
func TestLoadOldSettingNames(t *testing.T) {
	s := loadTestServer(t, `<server type="ssh"><port>22</port><logEnabled>true</logEnabled><sendToThreatFeed>true</sendToThreatFeed></server>`)
	if !s.LogInteractions {
		t.Error("logEnabled did not turn on LogInteractions")
	}
	if !s.ReportInteractions {
		t.Error("sendToThreatFeed did not turn on ReportInteractions")
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		servers string
		want    string // Text expected in the error.
	}{
		{"missing port", `<server type="ssh"></server>`, "invalid <port>"},
		{"port too high", `<server type="ssh"><port>65536</port></server>`, "65536"},
		{"port used by the threatfeed", `<server type="ssh"><port>9000</port></server>`, "used by both"},
		{"port used twice", `<server type="ssh"><port>22</port></server><server type="tcp"><port>22</port></server>`, "used by both"},
		{"unknown server type", `<server type="ftp"><port>21</port></server>`, "invalid server type"},
		{"invalid rule", `<server type="http"><port>80</port><rules><include target="path">(</include></rules></server>`, "invalid regex"},
		{"two proxy settings", `<server type="http"><port>80</port><useProxyProtocol>true</useProxyProtocol><sourceIpHeader>X-Real-IP</sourceIpHeader></server>`, "conflicting proxy settings"},
		{"broken XML", `<server type="ssh">`, "XML syntax error"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := loadTestConfig(t, tt.servers)
			if err == nil {
				t.Fatal("config loaded without an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}
