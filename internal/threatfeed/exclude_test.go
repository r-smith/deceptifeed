package threatfeed

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// loadTestExcludeList writes text to a temporary exclude list and loads it.
func loadTestExcludeList(t *testing.T, text string) *excludeList {
	t.Helper()

	path := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}

	list := &excludeList{}
	list.reload(path)
	return list
}

func TestExcludeList(t *testing.T) {
	list := loadTestExcludeList(t, `
# Full line comment
203.0.113.5
203.0.113.10   # Comment after an IP
   203.0.113.15
203.0.113.20/32
198.51.100.0/24
192.0.2.77/28
2001:db8::1
2001:db8:1::/48
not an ip
203.0.113.999
#203.0.113.25
`)

	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{"single IP", "203.0.113.5", true},
		{"IP followed by a comment", "203.0.113.10", true},
		{"IP with leading spaces", "203.0.113.15", true},
		{"single IP in CIDR format", "203.0.113.20", true},
		{"commented out IP", "203.0.113.25", false},
		{"IP not in the list", "203.0.113.6", false},
		{"first IP in network", "198.51.100.0", true},
		{"last IP in network", "198.51.100.255", true},
		{"IP just outside network", "198.51.101.0", false},
		{"start of network written with a host IP", "192.0.2.64", true},
		{"before network written with a host IP", "192.0.2.63", false},
		{"single IPv6", "2001:db8::1", true},
		{"IPv6 in network", "2001:db8:1::abcd", true},
		{"IPv6 not in the list", "2001:db8:2::1", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := list.contains(netip.MustParseAddr(tt.ip)); got != tt.want {
				t.Errorf("contains(%s) = %v, want %v", tt.ip, got, tt.want)
			}
		})
	}
}

func TestExcludeListEmpty(t *testing.T) {
	list := loadTestExcludeList(t, "")

	if list.contains(netip.MustParseAddr("203.0.113.5")) {
		t.Error("IP was excluded by an empty list")
	}
}

func TestCheckExcludeList(t *testing.T) {
	tests := []struct {
		name string
		text string
		want string
	}{
		{"empty", "", ""},
		{"valid entries", "203.0.113.5 # comment\n\n198.51.100.0/24\n2001:db8::/32", ""},
		{"not an IP", "# comment\n203.0.113.5\n203.0.113.999", "line 3: '203.0.113.999' isn't an IP address or network"},
		{"two on one line", "203.0.113.5 203.0.113.6", "line 1: '203.0.113.5 203.0.113.6' isn't an IP address or network"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if err := CheckExcludeList(tt.text); err != nil {
				got = err.Error()
			}
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

// TestSaveExcludeList verifies that a saved list is used right away.
func TestSaveExcludeList(t *testing.T) {
	dir := t.TempDir()
	tdb := NewDB(config.ThreatFeed{
		Enabled:         true,
		DatabasePath:    filepath.Join(dir, "feed.csv"),
		ExcludeListPath: filepath.Join(dir, "exclude.txt"),
	})
	tdb.Update(netip.MustParseAddr("203.0.113.5"))
	tdb.Update(netip.MustParseAddr("203.0.113.6"))

	const text = "203.0.113.5 # comment\n"
	if err := tdb.SaveExcludeList(text); err != nil {
		t.Fatal(err)
	}
	if got, err := tdb.ExcludeList(); err != nil || got != text {
		t.Errorf("got %q, %v, want %q", got, err, text)
	}
	if got := tdb.Snapshot(Options{}); len(got) != 1 || got[0].IP.String() != "203.0.113.6" {
		t.Errorf("got %v, want only 203.0.113.6", got)
	}
}

// TestExcludeCount verifies that comments and blank lines aren't counted.
func TestExcludeCount(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclude.txt")
	tdb := NewDB(config.ThreatFeed{ExcludeListPath: path})
	if got := tdb.ExcludeCount(); got != 0 {
		t.Errorf("empty list: got %d, want 0", got)
	}

	const text = "# comment\n203.0.113.5\n\n2001:db8::1 # comment\n198.51.100.0/24\n"
	if err := tdb.SaveExcludeList(text); err != nil {
		t.Fatal(err)
	}
	if got := tdb.ExcludeCount(); got != 3 {
		t.Errorf("got %d, want 3", got)
	}
}

func TestSaveExcludeListWithoutFile(t *testing.T) {
	if err := NewDB(config.ThreatFeed{}).SaveExcludeList("203.0.113.5"); err == nil {
		t.Error("got no error without a file")
	}
}

// Nothing is excluded after the file is deleted.
func TestExcludeListDeleted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(path, []byte("203.0.113.5"), 0644); err != nil {
		t.Fatal(err)
	}
	list := &excludeList{}
	list.reload(path)
	if !list.contains(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("IP wasn't excluded")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	list.reload(path)
	if list.contains(netip.MustParseAddr("203.0.113.5")) {
		t.Error("IP is still excluded")
	}
}
