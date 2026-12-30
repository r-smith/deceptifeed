package console

import (
	"slices"
	"sync"
	"time"
)

// maxHistory is the maximum number of messages to keep in memory.
const maxHistory = 1000

// Entry is a message that was logged to the console.
type Entry struct {
	Time      time.Time
	Level     string
	Component Component
	Message   string
}

// history has the latest messages, oldest first. Debug messages aren't included.
var history struct {
	sync.Mutex
	entries []Entry
}

// record adds a message to the history. The oldest one is removed if it's full.
func record(level string, c Component, msg string) {
	history.Lock()
	defer history.Unlock()

	if len(history.entries) >= maxHistory {
		history.entries = history.entries[1:]
	}
	history.entries = append(history.entries, Entry{time.Now(), level, c, msg})
}

// History returns the latest messages, newest first.
func History() []Entry {
	history.Lock()
	defer history.Unlock()

	entries := slices.Clone(history.entries)
	slices.Reverse(entries)
	return entries
}
