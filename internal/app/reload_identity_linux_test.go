//go:build linux

package app

import (
	"os"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/procident"
)

// TestReloadStatusRecordsProcessIdentity: the status file carries the PID namespace, boot ID and kernel start ticks
// that "hallpass reload" compares before signalling (ADR-0069 §1.2, §4).
func TestReloadStatusRecordsProcessIdentity(t *testing.T) {
	e := newReloadEnv(t, "")
	e.a.writeReloadStatus("idle")
	st, err := ReadReloadStatus(e.a.Cfg.DataDir)
	must(t, err)
	ns, err := procident.PIDNamespace()
	must(t, err)
	ticks, err := procident.StartTicks(os.Getpid())
	must(t, err)
	boot, err := procident.BootID()
	must(t, err)
	if st.PIDNS != ns || st.StartTicks != ticks || st.BootID != boot || ticks == 0 || st.StartedAt.IsZero() {
		t.Fatalf("status identity: %+v (want ns %q ticks %d boot %q)", st, ns, ticks, boot)
	}
}
