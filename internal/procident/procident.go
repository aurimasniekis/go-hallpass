// Package procident identifies a process beyond its PID: the PID namespace it lives in and when it started. "hallpass
// reload" uses both to be sure that the PID it is about to signal is the serving gateway the status file describes,
// and not a reused PID or a process in another PID namespace (ADR-0069 §1.2).
package procident

import "time"

// StartTolerance is how far the start time the CLI computes for a PID may differ from the one the server recorded.
// Both come from the same /proc computation, so only boot-time rounding and clock steps apply.
const StartTolerance = 2 * time.Second

// Supported reports whether this platform can identify processes (Linux with /proc).
func Supported() bool { return supported }
