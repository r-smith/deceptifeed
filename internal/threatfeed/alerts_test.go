package threatfeed

import (
	"net/netip"
	"testing"
	"time"
)

func TestAlertDuration(t *testing.T) {
	tests := []struct {
		elapsed time.Duration
		want    string
	}{
		{0, "less than a minute"},
		{59 * time.Second, "less than a minute"},
		{time.Minute, "1 minute"},
		{89 * time.Second, "1 minute"},
		{90 * time.Second, "2 minutes"},
		{18*time.Minute + 37*time.Second, "19 minutes"},
		{time.Hour, "60 minutes"},
	}
	for _, tt := range tests {
		alert := newExcessiveHitsAlert(netip.MustParseAddr("203.0.113.1"), 1000, tt.elapsed)
		if got := alert.Duration(); got != tt.want {
			t.Errorf("%v: got %q, want %q", tt.elapsed, got, tt.want)
		}
	}
}
