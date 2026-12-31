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

// initTestConfig loads a config file and gets it ready to use. It returns the
// config and the folder that has the file.
func initTestConfig(t *testing.T, text string) (*Config, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.xml")
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.Init(); err != nil {
		t.Fatal(err)
	}
	return cfg, dir
}

// Paths that aren't set use default files in the same folder as the config
// file.
func TestInitDefaultPaths(t *testing.T) {
	cfg, dir := initTestConfig(t, `<config>
  <threatFeed><enabled>true</enabled><port>9000</port><enableTLS>true</enableTLS></threatFeed>
  <honeypotServers>
    <server type="ssh"><enabled>true</enabled><port>22</port></server>
    <server type="https"><enabled>true</enabled><port>443</port></server>
    <server type="ssh"><enabled>true</enabled><port>2222</port></server>
  </honeypotServers>
</config>`)

	feed, ssh, https := cfg.ThreatFeed, cfg.Servers[0], cfg.Servers[1]
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"log", cfg.LogPath, DefaultLogPath},
		{"threatfeed", feed.DatabasePath, DefaultThreatDatabasePath},
		{"exclude list", feed.ExcludeListPath, DefaultExcludeListPath},
		{"reports", feed.Reporting.HistoryPath, DefaultReportsPath},
		{"threatfeed certificate", feed.CertPath, DefaultCertPathThreatFeed},
		{"threatfeed key", feed.KeyPath, DefaultKeyPathThreatFeed},
		{"SSH log", ssh.LogPath, DefaultLogPath},
		{"SSH key", ssh.KeyPath, "certs/honeypot-ssh-22.key"},
		{"HTTPS certificate", https.CertPath, "certs/honeypot-https-443.crt"},
		{"HTTPS key", https.KeyPath, "certs/honeypot-https-443.key"},
		{"second SSH key", cfg.Servers[2].KeyPath, "certs/honeypot-ssh-2222.key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if want := filepath.Join(dir, tt.want); tt.got != want {
				t.Errorf("got %q, want %q", tt.got, want)
			}
		})
	}

	for _, name := range []string{"certs", "feed", "logs"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
}

// Paths that are set are kept. Relative paths start from the folder that has
// the config file.
func TestInitCustomPaths(t *testing.T) {
	other := filepath.Join(t.TempDir(), "other.log")
	cfg, dir := initTestConfig(t, `<config>
  <defaultLogPath>my.log</defaultLogPath>
  <threatFeed><enabled>true</enabled><port>9000</port><databasePath>my/feed.csv</databasePath></threatFeed>
  <honeypotServers>
    <server type="tcp"><enabled>true</enabled><port>23</port></server>
    <server type="ssh"><enabled>true</enabled><port>24</port><logPath>`+other+`</logPath></server>
    <server type="tcp"><enabled>false</enabled><port>25</port></server>
    <server type="ssh"><enabled>false</enabled><port>26</port><logPath>old/ssh.log</logPath></server>
  </honeypotServers>
</config>`)

	tests := []struct {
		name string
		got  string
		want string
	}{
		{"log", cfg.LogPath, filepath.Join(dir, "my.log")},
		{"threatfeed", cfg.ThreatFeed.DatabasePath, filepath.Join(dir, "my", "feed.csv")},
		{"honeypot without a log path", cfg.Servers[0].LogPath, filepath.Join(dir, "my.log")},
		{"honeypot with a log path", cfg.Servers[1].LogPath, other},
		{"disabled honeypot without a log path", cfg.Servers[2].LogPath, filepath.Join(dir, "my.log")},
		{"disabled honeypot with a log path", cfg.Servers[3].LogPath, filepath.Join(dir, "old", "ssh.log")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("got %q, want %q", tt.got, tt.want)
			}
		})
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

// UDP honeypots must always log.
func TestLoadUDPAlwaysLogs(t *testing.T) {
	s := loadTestServer(t, `<server type="udp"><port>5060</port><logInteractions>false</logInteractions></server>`)
	if !s.LogInteractions {
		t.Error("UDP honeypot is set to not log")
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

// TestLoadEnableAtom verifies that the Atom reports are on unless the config
// file turns them off.
func TestLoadEnableAtom(t *testing.T) {
	tests := []struct {
		setting string
		want    bool
	}{
		{"", true},
		{"<enableRSS>true</enableRSS>", true},
		{"<enableRSS>false</enableRSS>", false},
	}
	path := filepath.Join(t.TempDir(), "config.xml")
	for _, tt := range tests {
		text := "<config><threatFeed><port>9000</port><reporting>" + tt.setting + "</reporting></threatFeed></config>"
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.ThreatFeed.Reporting.EnableAtom; got != tt.want {
			t.Errorf("%q: got %t, want %t", tt.setting, got, tt.want)
		}
	}
}

func TestLoadDomain(t *testing.T) {
	cfg, err := loadTestConfig(t, `<server type="https"><port>443</port><domain>Honeypot.Example.com</domain></server>`)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := cfg.Servers[0].Domain, "honeypot.example.com"; got != want {
		t.Errorf("got domain %q, want %q", got, want)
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
		{"invalid domain", `<server type="https"><port>443</port><domain>https://example.com</domain></server>`, "full domain name"},
		{"IP as a domain", `<server type="https"><port>443</port><domain>203.0.113.5</domain></server>`, "full domain name"},
		{"wildcard domain", `<server type="https"><port>443</port><domain>*.example.com</domain></server>`, "full domain name"},
		{"path as a domain", `<server type="https"><port>443</port><domain>../example.com</domain></server>`, "full domain name"},
		{"domain and certificate", `<server type="https"><port>443</port><domain>honeypot.example.com</domain><certPath>a.crt</certPath></server>`, "choose either"},
		{"unencrypted ACME server", `<server type="https"><port>443</port><domain>honeypot.example.com</domain><acmeUrl>http://example.com</acmeUrl></server>`, "must start with"},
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
