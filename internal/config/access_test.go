package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAllows verifies which IP addresses can read a feed.
func TestAllows(t *testing.T) {
	list := []string{"192.168.1.7/24", "203.0.113.5", "2001:db8::/32"}
	tests := []struct {
		ip      string
		noList  bool
		allowed bool
	}{
		{"192.168.1.20", true, true},
		{"::ffff:192.168.1.20", true, true},
		{"192.168.2.20", true, false},
		{"127.0.0.1", true, false},
		{"fe80::1%eth0", true, false},
		{"203.0.113.5", false, true},
		{"203.0.113.6", false, false},
		{"2001:db8::1", false, true},
	}

	var access Access
	for _, s := range list {
		network, err := ParseNetwork(s)
		if err != nil {
			t.Fatal(err)
		}
		access.AllowedIPs = append(access.AllowedIPs, network)
	}
	for _, tt := range tests {
		ip := netip.MustParseAddr(tt.ip)
		if got := (Access{}).Allows(ip); got != tt.noList {
			t.Errorf("%s without a list: got %t, want %t", tt.ip, got, tt.noList)
		}
		if got := access.Allows(ip); got != tt.allowed {
			t.Errorf("%s with a list: got %t, want %t", tt.ip, got, tt.allowed)
		}
	}
}

// TestSaveAccess verifies that the threatfeed and the reports keep their own
// allowed IPs and tokens.
func TestSaveAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.xml")
	const text = `<config><threatFeed><port>9000</port>
<allowedIP> 10.0.0.9/8 </allowedIP><allowedIP>203.0.113.5</allowedIP><token>one</token>
<reporting><allowedIP>192.168.1.4</allowedIP><token>two</token></reporting></threatFeed></config>`
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}

	saved := saveTestFile(t, path)
	for _, want := range []string{
		"\n    <allowedIP>10.0.0.0/8</allowedIP>\n    <allowedIP>203.0.113.5</allowedIP>\n    <token>one</token>\n",
		"\n      <allowedIP>192.168.1.4</allowedIP>\n      <token>two</token>\n",
	} {
		if !strings.Contains(saved, want) {
			t.Errorf("saved file doesn't have %q:\n%s", want, saved)
		}
	}
}

// TestLoadInvalidAllowedIP verifies that an invalid entry isn't ignored.
func TestLoadInvalidAllowedIP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.xml")
	for _, entry := range []string{"", "10.0.0", "10.0.0.0/99"} {
		text := "<config><threatFeed><port>9000</port><allowedIP>" + entry + "</allowedIP></threatFeed></config>"
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("'%s' was accepted", entry)
		}
	}
}
