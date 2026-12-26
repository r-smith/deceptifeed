package threatfeed

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/r-smith/deceptifeed/internal/console"
)

// excludeHeader is the default content written to a new exclude list file.
const excludeHeader = `# -=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-
#
# Deceptifeed: Threatfeed exclude list
#
# Entries in this file are ignored and filtered out of the threatfeed.
# Changes are detected automatically while Deceptifeed is running.
#
# FORMAT:
# - Single IP: 192.168.1.100
# - Network:   172.16.0.0/24 (CIDR notation)
#
# COMMENTS:
# - Use '#' for comments (can be at the start or middle of a line).
#
# -=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-


# Example entries:
# 192.168.0.15     # Ignore attack surface management platform
# 10.0.50.0/24     # Ignore search engine crawler network
`

// excludeList stores IP addresses and network ranges to exclude from the
// threatfeed.
type excludeList struct {
	// mu protects access to ips and cidrs.
	mu sync.RWMutex

	// ips stores IP addresses to exclude.
	ips map[netip.Addr]struct{}

	// cidrs stores network ranges to exclude.
	cidrs []netip.Prefix

	// reloadMu allows only one reload at a time. It protects access to path and
	// modTime.
	reloadMu sync.Mutex

	// path is the exclude file that was last loaded.
	path string

	// modTime tracks the last modification time of the exclude file.
	modTime time.Time
}

// initExcludeList checks for the existence of an exclude list file and creates
// it with a default header if it's missing.
func initExcludeList(path string) error {
	if path == "" {
		return nil
	}

	_, err := os.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return os.WriteFile(path, []byte(excludeHeader), 0644)
	}
	return err
}

// parseExcludeList reads IP addresses and CIDR ranges from the specified file.
// It returns a map of IP addresses and a slice of network prefixes to ignore.
// The file supports single IP addresses and CIDR notation. Comments can appear
// anywhere on a line using '#' and whitespace is stripped.
func parseExcludeList(path string) (map[netip.Addr]struct{}, []netip.Prefix, error) {
	if path == "" {
		return nil, nil, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	// `ips` stores individual IPs to exclude, and `cidr` stores CIDR networks
	// to exclude.
	ips := make(map[netip.Addr]struct{})
	cidr := []netip.Prefix{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := stripComment(scanner.Text())
		if line == "" {
			continue
		}

		// Skip invalid lines.
		prefix, err := parseExcludeEntry(line)
		if err != nil {
			continue
		}

		// Store single IPs separately from networks.
		if prefix.IsSingleIP() {
			ips[prefix.Addr().Unmap()] = struct{}{}
		} else {
			cidr = append(cidr, prefix)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, nil, err
	}
	return ips, cidr, nil
}

// stripComment removes the comment and surrounding whitespace from a line.
func stripComment(line string) string {
	line, _, _ = strings.Cut(line, "#")
	return strings.TrimSpace(line)
}

// parseExcludeEntry parses an IP address or a network in CIDR notation. A
// single IP is returned as a network with one address.
func parseExcludeEntry(entry string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		// Ensure canonical form (eg: 192.168.1.7/24 -> 192.168.1.0/24).
		return prefix.Masked(), nil
	}

	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("'%s' isn't an IP address or network", entry)
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CheckExcludeList returns an error for the first line in the text that isn't
// a valid exclude list entry.
func CheckExcludeList(text string) error {
	n := 0
	for line := range strings.Lines(text) {
		n++
		entry := stripComment(line)
		if entry == "" {
			continue
		}
		if _, err := parseExcludeEntry(entry); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return nil
}

// ExcludeList returns the text of the exclude list file.
func (tdb *DB) ExcludeList() (string, error) {
	data, err := os.ReadFile(tdb.settings.Load().ExcludeListPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return string(data), nil
}

// SaveExcludeList replaces the text of the exclude list file and applies it.
func (tdb *DB) SaveExcludeList(text string) error {
	path := tdb.settings.Load().ExcludeListPath
	if err := tdb.exclude.write(path, text); err != nil {
		return err
	}
	tdb.exclude.reload(path)
	return nil
}

// write replaces the text of the exclude list file.
func (e *excludeList) write(path string, text string) error {
	if path == "" {
		return errors.New("no file is set for the exclude list")
	}

	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	// Write to a temporary file, then replace the original.
	tmpFile := path + ".tmp"
	defer os.Remove(tmpFile)
	if err := os.WriteFile(tmpFile, []byte(text), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpFile, path); err != nil {
		return err
	}

	// Always read the new text on the next reload, even if the modification
	// time is the same.
	e.path = ""
	return nil
}

// reload checks if the exclude list file has been modified since the last load,
// or if a different file is used. If so, it parses the file and updates the
// in-memory exclude list.
func (e *excludeList) reload(path string) {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()

	if path == "" {
		e.mu.Lock()
		e.ips, e.cidrs = nil, nil
		e.mu.Unlock()
		e.path = ""
		return
	}

	info, err := os.Stat(path)
	if err != nil {
		return
	}

	if path == e.path && info.ModTime().Equal(e.modTime) {
		return
	}

	// File has changed. Parse the file and update the in-memory list.
	ips, cidrs, err := parseExcludeList(path)
	if err != nil {
		console.Error(console.Feed, "Error reloading exclude list: %v", err)
		return
	}

	e.mu.Lock()
	e.ips = ips
	e.cidrs = cidrs
	e.mu.Unlock()

	if !e.modTime.IsZero() {
		console.Info(console.Feed, "Exclude list refreshed (exclusions: %d IPs, %d CIDRs)", len(ips), len(cidrs))
	}

	// Update last modified timestamp.
	e.path = path
	e.modTime = info.ModTime()
}

// contains returns whether the provided IP address is in the exclude list.
func (e *excludeList) contains(ip netip.Addr) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()

	if _, found := e.ips[ip.Unmap()]; found {
		return true
	}

	for _, prefix := range e.cidrs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
