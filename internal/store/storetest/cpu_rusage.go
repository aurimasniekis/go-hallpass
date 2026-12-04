//go:build linux || darwin || freebsd || netbsd || openbsd

package storetest

import (
	"syscall"
	"time"
)

// processCPU returns the CPU time (user+sys) used by the whole process so far.
func processCPU() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano()), true
}
