package eventdata

import (
	"net/netip"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestCanReport verifies that only the IPs of clients are reported when the
// honeypot has a list of proxies.
func TestCanReport(t *testing.T) {
	proxy, err := config.ParseNetwork("198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	proxyIP, other := netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("203.0.113.5")

	tests := []struct {
		name    string
		evt     Connection
		proxies []config.Network
		want    bool
	}{
		{"no list", Connection{SourceIP: proxyIP}, nil, true},
		{"client behind the proxy", Connection{SourceIP: other, ProxyIP: proxyIP, ProxyParsed: true}, []config.Network{proxy}, true},
		{"proxy without a client IP", Connection{SourceIP: proxyIP, ProxyIP: proxyIP}, []config.Network{proxy}, false},
		{"direct connection", Connection{SourceIP: other, ProxyIP: other}, []config.Network{proxy}, true},
		{"direct connection with a header", Connection{SourceIP: other, ProxyIP: other, IsNotTrusted: true}, []config.Network{proxy}, false},
	}
	for _, tt := range tests {
		if got := tt.evt.CanReport(&config.Server{ProxyIPs: tt.proxies}); got != tt.want {
			t.Errorf("%s: got %t, want %t", tt.name, got, tt.want)
		}
	}
}
