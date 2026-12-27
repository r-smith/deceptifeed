package threatfeed

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/r-smith/deceptifeed/internal/config"
)

// TestSaveAfterFailure verifies that changes are saved the next time if a save
// fails.
func TestSaveAfterFailure(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	path := filepath.Join(dir, "threatfeed.csv")
	tdb := NewDB(config.ThreatFeed{Enabled: true, DatabasePath: path})
	tdb.Update(netip.MustParseAddr("203.0.113.1"))

	// The folder doesn't exist yet, so this fails.
	tdb.Save()

	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	tdb.Save()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "203.0.113.1") {
		t.Errorf("the IP wasn't saved: %s", data)
	}
}
