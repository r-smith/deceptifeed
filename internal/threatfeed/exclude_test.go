package threatfeed

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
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
