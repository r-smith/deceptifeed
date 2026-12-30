package console

import (
	"fmt"
	"testing"
)

// TestHistory verifies which messages are kept, and their order.
func TestHistory(t *testing.T) {
	Info(Main, "old")
	Warning(Feed, "a warning from %s", "203.0.113.1")
	Error(Msg, "an error")
	Debug(SSH, "a debug message")

	entries := History()
	if len(entries) != 3 {
		t.Fatalf("got %d messages, want 3", len(entries))
	}
	if got := entries[0]; got.Level != "ERROR" || got.Component != Msg || got.Message != "an error" || got.Time.IsZero() {
		t.Errorf("got %+v, want the error", got)
	}
	if got := entries[1]; got.Level != "WARN" || got.Message != "a warning from 203.0.113.1" {
		t.Errorf("got %+v, want the warning", got)
	}

	// Only the latest messages are kept.
	for i := range maxHistory + 5 {
		Info(Main, "%d", i)
	}
	entries = History()
	if len(entries) != maxHistory {
		t.Fatalf("got %d messages, want %d", len(entries), maxHistory)
	}
	if first, last := entries[0].Message, entries[maxHistory-1].Message; first != fmt.Sprint(maxHistory+4) || last != "5" {
		t.Errorf("got messages from %s to %s, want %d to 5", first, last, maxHistory+4)
	}
}
