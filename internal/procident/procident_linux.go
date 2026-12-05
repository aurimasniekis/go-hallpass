//go:build linux

package procident

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"
)

const supported = true

// userHZ is the unit of /proc/<pid>/stat starttime. It is 100 on every Linux ABI Go supports (the kernel's USER_HZ).
const userHZ = 100

// PIDNamespace returns the identity of the calling process's PID namespace, "pid:[<inode>]".
func PIDNamespace() (string, error) {
	return os.Readlink("/proc/self/ns/pid")
}

// BootID returns the kernel's boot ID, which changes at every boot. With StartTicks it identifies a process without
// depending on the wall clock (btime shifts when the clock is stepped).
func BootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	id := string(bytes.TrimSpace(b))
	if id == "" {
		return "", errors.New("empty boot id")
	}
	return id, nil
}

// StartTicks returns field 22 (starttime) of /proc/<pid>/stat: clock ticks since boot, exactly as the kernel reports
// them. It fails when the PID does not exist in the caller's PID namespace.
func StartTicks(pid int) (uint64, error) {
	if pid <= 0 {
		return 0, errors.New("invalid pid")
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // numeric pid
	if err != nil {
		return 0, err
	}
	return parseStartTicks(b)
}

// StartTime returns when the process pid started (boot time plus the start offset in /proc/<pid>/stat), rounded to
// the second. It fails when the PID does not exist in the caller's PID namespace.
func StartTime(pid int) (time.Time, error) {
	if pid <= 0 {
		return time.Time{}, errors.New("invalid pid")
	}
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat") //nolint:gosec // numeric pid
	if err != nil {
		return time.Time{}, err
	}
	ticks, err := parseStartTicks(b)
	if err != nil {
		return time.Time{}, err
	}
	sb, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	boot, err := parseBootTime(sb)
	if err != nil {
		return time.Time{}, err
	}
	secs := int64(ticks / userHZ) //nolint:gosec // seconds since boot, far below int64 max
	return time.Unix(boot+secs, 0).UTC(), nil
}

// parseStartTicks extracts field 22 (starttime). The command name (field 2) may contain spaces and parentheses, so
// parsing starts after its last ")".
func parseStartTicks(stat []byte) (uint64, error) {
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("malformed stat")
	}
	fields := bytes.Fields(stat[i+1:])
	// fields[0] is field 3 (state); starttime is field 22, so index 19.
	if len(fields) < 20 {
		return 0, errors.New("malformed stat")
	}
	return strconv.ParseUint(string(fields[19]), 10, 64)
}

func parseBootTime(stat []byte) (int64, error) {
	for _, line := range bytes.Split(stat, []byte("\n")) {
		if rest, ok := bytes.CutPrefix(line, []byte("btime ")); ok {
			return strconv.ParseInt(string(bytes.TrimSpace(rest)), 10, 64)
		}
	}
	return 0, fmt.Errorf("no btime in /proc/stat")
}
