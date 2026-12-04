//go:build linux

package storetest

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

// A real stall (SIGSTOP, no CPU progress) inside a transaction is still excused.
func TestSigstopStallPasses(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	if _, ok := processCPU(); !ok {
		t.Skip("no process CPU time")
	}
	withBudget(t, 100*time.Millisecond)
	rec := &recorder{TB: t}
	s, _ := open(rec)
	cmd := exec.Command(sh, "-c", fmt.Sprintf("sleep 0.5; kill -CONT %d", os.Getpid()))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	busyTx(t, s, time.Millisecond, func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGSTOP)
	})
	if n := rec.count(); n != 0 {
		t.Fatalf("SIGSTOP stall reported: %q", rec.errs)
	}
}
