//go:build !linux

package procident

import (
	"errors"
	"time"
)

const supported = false

var errUnsupported = errors.New("process identity is only available on Linux")

// PIDNamespace is not available on this platform.
func PIDNamespace() (string, error) { return "", errUnsupported }

// BootID is not available on this platform.
func BootID() (string, error) { return "", errUnsupported }

// StartTicks is not available on this platform.
func StartTicks(int) (uint64, error) { return 0, errUnsupported }

// StartTime is not available on this platform.
func StartTime(int) (time.Time, error) { return time.Time{}, errUnsupported }
