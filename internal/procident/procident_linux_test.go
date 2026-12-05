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
	id, err := BootID()
	if err != nil || id == "" {
		t.Fatalf("boot id %q, %v", id, err)
	}
	a, err := StartTicks(os.Getpid())
	if err != nil || a == 0 {
		t.Fatalf("ticks %d, %v", a, err)
	}
	if b, _ := StartTicks(os.Getpid()); a != b {
		t.Fatal("start ticks not stable")
	}
	if _, err := StartTicks(0); err == nil {
		t.Fatal("ticks for pid 0 accepted")
	}
	if _, err := StartTime(0); err == nil {
		t.Fatal("pid 0 accepted")
	}
}
