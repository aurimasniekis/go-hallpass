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

// StartTime is not available on this platform.
func StartTime(int) (time.Time, error) { return time.Time{}, errUnsupported }
