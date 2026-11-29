// Package hprocess holds what the processes hiddify-core runs on its own share: the root VPN
// service (admin_bgservice) and the desktop app's core (`core`). Both stop when the app that
// started them is gone, and both must keep full speed while the app is in the background.
package hprocess

import (
	"os"
	"time"

	"github.com/hiddify/hiddify-core/internal/rustbridge"
)

// RaisePriority takes the process out of the background/EcoQoS throttling band via
// `hiddify-service-ctl::process::raise_priority` (Darwin PRIO_DARWIN_PROCESS / Windows
// ABOVE_NORMAL + SetProcessInformation).
func RaisePriority() {
	rustbridge.RaiseProcessPriority(int32(os.Getpid()))
}

// Alive reports whether the process with the id is still running.
func Alive(pid int32) bool {
	return rustbridge.ProcessAlive(pid)
}

// WaitOwnerGone returns true once the process pid has been gone for two checks in a row, or false
// when done closes first (or there is no process to watch).
func WaitOwnerGone(pid int32, done <-chan struct{}) bool {
	if pid <= 0 {
		return false
	}
	failures := 0
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-done:
			return false
		case <-ticker.C:
		}
		if Alive(pid) {
			failures = 0
			continue
		}
		if failures++; failures >= 2 {
			return true
		}
	}
}
