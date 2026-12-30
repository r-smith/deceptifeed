package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// Access defines who can read a feed.
type Access struct {
	// AllowedIPs are the only IP addresses and networks that can read the feed.
	// If empty, any private IP address can.
	AllowedIPs []Network `xml:"allowedIP,omitempty"`

	// Token is needed to read the feed. If blank, the feed doesn't need one.
	Token string `xml:"token,omitempty"`
}

// Allows returns whether the IP address can read the feed.
func (a Access) Allows(ip netip.Addr) bool {
	// Remove the zone, since networks never match an address that has one.
	ip = ip.Unmap().WithZone("")
	if len(a.AllowedIPs) == 0 {
		return isPrivateIP(ip)
	}
	for _, network := range a.AllowedIPs {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// isPrivateIP returns whether an IP address is private, loopback, or link-local.
func isPrivateIP(ip netip.Addr) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

// Network is a network, or a single IP address, in the configuration file.
type Network struct {
	netip.Prefix
}

// ParseNetwork parses an IP address or a network in CIDR notation. A single IP
// is returned as a network with one address.
func ParseNetwork(s string) (Network, error) {
	if prefix, err := netip.ParsePrefix(s); err == nil {
		// Ensure canonical form (eg: 192.168.1.7/24 -> 192.168.1.0/24).
		return Network{prefix.Masked()}, nil
	}

	addr, err := netip.ParseAddr(s)
	if err != nil {
		return Network{}, fmt.Errorf("'%s' isn't an IP address or network", s)
	}
	addr = addr.Unmap()
	return Network{netip.PrefixFrom(addr, addr.BitLen())}, nil
}

// String returns the network in CIDR notation, or only the IP address if it
// has one address.
func (n Network) String() string {
	if n.IsSingleIP() {
		return n.Addr().String()
	}
	return n.Prefix.String()
}

// MarshalText returns the network as it's written in the configuration file.
func (n Network) MarshalText() ([]byte, error) {
	return []byte(n.String()), nil
}

// UnmarshalText reads a network from the configuration file.
func (n *Network) UnmarshalText(text []byte) error {
	network, err := ParseNetwork(strings.TrimSpace(string(text)))
	if err != nil {
		return err
	}
	*n = network
	return nil
}
