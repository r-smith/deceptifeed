package console

import (
	"slices"
	"testing"
)

// TestForward verifies that only warnings and errors are forwarded.
func TestForward(t *testing.T) {
	var got []string
	Forward(func(level string, msg string) {
		got = append(got, level+" "+msg)
	})
	defer func() {
		Forward(nil)
		history.entries = nil
	}()

	Info(Main, "info")
	Warning(Main, "port %d", 22)
	Error(Main, "failed")
	Debug(Main, "debug")

	if want := []string{"WARN port 22", "ERROR failed"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
