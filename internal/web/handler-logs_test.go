package web

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestFetchEntries verifies that the newest log entries are returned in order,
// even if they come from more than one log file.
func TestFetchEntries(t *testing.T) {
	// logFile returns a log with an HTTP and an SSH entry for each hour. The
	// source IP of each entry is set to the hour.
	logFile := func(hours ...int) string {
		var b strings.Builder
		for _, hour := range hours {
			date := time.Date(2026, 1, 1, hour, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
			for _, eventType := range []string{"http", "ssh"} {
				fmt.Fprintf(&b, `{"time":%q,"event_type":%q,"source_ip":"%d"}`+"\n", date, eventType, hour)
			}
		}
		return b.String()
	}

	tests := []struct {
		name  string
		logs  string
		limit int
		want  []string
	}{
		{"one file", logFile(1, 2, 3), 10, []string{"3", "2", "1"}},
		{"two files", logFile(1, 3, 5) + logFile(2, 4, 6), 10, []string{"6", "5", "4", "3", "2", "1"}},
		{"more than the limit", logFile(1, 2, 3, 4, 5, 6, 7), 2, []string{"7", "6"}},
		{"newest in the first file", logFile(7, 8, 9) + logFile(1, 2, 3, 4, 5, 6), 2, []string{"9", "8"}},
		{"invalid line", logFile(1) + "invalid\n" + logFile(2), 10, []string{"2", "1"}},
		{"empty", "", 10, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			for _, entry := range fetchEntries[struct{}](strings.NewReader(tt.logs), "ssh", tt.limit) {
				if entry.EventType != "ssh" {
					t.Errorf("got a log entry of type %q", entry.EventType)
				}
				got = append(got, entry.SourceIP)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}
