// Package procident identifies a process beyond its PID: the PID namespace it lives in and when it started. "hallpass
// reload" uses both to be sure that the PID it is about to signal is the serving gateway the status file describes,
// and not a reused PID or a process in another PID namespace (ADR-0069 §1.2).
package procident

// Supported reports whether this platform can identify processes (Linux with /proc).
func Supported() bool { return supported }
