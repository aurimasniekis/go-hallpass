//go:build linux

package procident

import (
	"os"
	"testing"
	"time"
)

func TestParseStartTicksCommWithSpaces(t *testing.T) {
	stat := []byte("42 (my (odd) name) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 12345 1000 10 18446744073709551615")
	got, err := parseStartTicks(stat)
	if err != nil || got != 12345 {
		t.Fatalf("got %d, %v", got, err)
	}
	if _, err := parseStartTicks([]byte("garbage")); err == nil {
		t.Fatal("malformed stat accepted")
	}
}

func TestSelfIdentity(t *testing.T) {
	ns, err := PIDNamespace()
	if err != nil || ns == "" {
		t.Fatalf("namespace %q, %v", ns, err)
	}
	st, err := StartTime(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(st); d < 0 || d > 24*time.Hour*365 {
		t.Fatalf("implausible start %v", st)
	}
	if _, err := StartTime(0); err == nil {
		t.Fatal("pid 0 accepted")
	}
}
