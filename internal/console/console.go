// Package console provides a simple, human-readable logging interface.
package console

import (
	"fmt"
	"io"
	"os"
)

// Component represents a specific subsystem of Deceptifeed.
type Component string

const (
	Main Component = "MAIN"
	Cfg  Component = "CFG"
	TCP  Component = "TCP"
	UDP  Component = "UDP"
	SSH  Component = "SSH"
	HTTP Component = "HTTP"
	Feed Component = "FEED"
	Msg  Component = "MSG"
)

// forward is called with every warning and error that's printed to the console.
// It's nil if they aren't sent anywhere else.
var forward func(level string, msg string)

// Forward sets a function that's called with every warning and error, in addition
// to printing them. It must be called before anything is logged.
func Forward(f func(level string, msg string)) {
	forward = f
}

// Info logs a general informational message to stdout.
func Info(c Component, msg string, args ...any) {
	print(os.Stdout, "INFO", c, msg, args...)
}

// Warning logs a non-critical issue to stderr.
func Warning(c Component, msg string, args ...any) {
	print(os.Stderr, "WARN", c, msg, args...)
}

// Error logs an error message to stderr.
func Error(c Component, msg string, args ...any) {
	print(os.Stderr, "ERROR", c, msg, args...)
}

// Debug logs a verbose diagnostic message to stdout.
func Debug(c Component, msg string, args ...any) {
	print(os.Stdout, "DEBUG", c, msg, args...)
}

// Errors logs one or more errors with a custom prefix. If the error contains
// multiple joined errors, each is unwrapped and logged as a separate entry.
func Errors(c Component, prefix string, err error) {
	if err == nil {
		return
	}

	// Unwrap joined errors.
	if u, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range u.Unwrap() {
			Error(c, "%s%v", prefix, e)
		}
		return
	}

	// If couldn't unwrap, log the single error.
	Error(c, "%s%v", prefix, err)
}

// print writes a message to w, and adds it to the history.
func print(w io.Writer, level string, c Component, msg string, args ...any) {
	userMsg := fmt.Sprintf(msg, args...)
	fmt.Fprintf(w, "%-5s | %-4s | %s\n", level, c, userMsg)
	if level != "DEBUG" {
		record(level, c, userMsg)
	}
	if forward != nil && (level == "WARN" || level == "ERROR") {
		forward(level, userMsg)
	}
}
