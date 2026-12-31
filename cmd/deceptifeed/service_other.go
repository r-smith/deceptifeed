//go:build !windows

package main

// runService is only used on Windows.
func runService(string) bool {
	return false
}
