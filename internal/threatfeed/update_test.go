package threatfeed

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestUpdate verifies that Update returns whether the threatfeed was updated.
func TestUpdate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "exclude.txt")
	if err := os.WriteFile(path, []byte("203.0.113.5"), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		ip       string
		disabled bool
		private  bool
		want     bool
	}{
		{name: "new IP", ip: "203.0.113.6", want: true},
		{name: "excluded IP", ip: "203.0.113.5"},
		{name: "private IP", ip: "192.168.1.10"},
		{name: "private IP when included", ip: "192.168.1.10", private: true, want: true},
		{name: "link-local IP", ip: "169.254.1.10"},
		{name: "link-local IP when included", ip: "169.254.1.10", private: true, want: true},
		{name: "new IPv6 address", ip: "2001:db8::1", want: true},
		{name: "loopback IP", ip: "127.0.0.1", private: true},
		{name: "unspecified IP", ip: "0.0.0.0", private: true},
		{name: "unspecified IPv6 address", ip: "::", private: true},
		{name: "broadcast IP", ip: "255.255.255.255", private: true},
		{name: "multicast IP", ip: "224.0.0.1", private: true},
		{name: "multicast IPv6 address", ip: "ff02::1", private: true},
		{name: "threatfeed disabled", ip: "203.0.113.6", disabled: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tdb := NewDB(config.ThreatFeed{
				Enabled:           !tt.disabled,
				IsPrivateIncluded: tt.private,
				ExcludeListPath:   path,
			})
			tdb.exclude.reload(path)

			// The second pass checks an IP that's already in the threatfeed.
			for range 2 {
				if got := tdb.Update(netip.MustParseAddr(tt.ip)); got != tt.want {
					t.Errorf("got %v, want %v", got, tt.want)
				}
			}
			if got := len(tdb.entries) == 1; got != tt.want {
				t.Errorf("IP in threatfeed = %v, want %v", got, tt.want)
			}
		})
	}
}
