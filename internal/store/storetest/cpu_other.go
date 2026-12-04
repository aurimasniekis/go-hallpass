//go:build !(linux || darwin || freebsd || netbsd || openbsd)

package storetest

import "time"

// processCPU is unavailable here, so no stall is ever counted and the guard is strict (ADR-0066).
func processCPU() (time.Duration, bool) { return 0, false }
