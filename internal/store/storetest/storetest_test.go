package storetest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// recorder captures Errorf so a test can assert that the HP-DB-004 guard fires.
type recorder struct {
	testing.TB
	mu   sync.Mutex
	errs []string
}

func (r *recorder) Errorf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, fmt.Sprintf(format, args...))
}

// A transaction that is slow because of work inside it (here a busy loop) is still reported: the heartbeat keeps
// ticking, so nothing is excused.
func TestSlowTransactionStillFails(t *testing.T) {
	prev := MaxTxDuration
	MaxTxDuration = 60 * time.Millisecond
	t.Cleanup(func() { MaxTxDuration = prev })
	rec := &recorder{TB: t}
	s := Open(rec)
	err := s.W().Tx(context.Background(), func(tx *store.Tx) error {
		for start := time.Now(); time.Since(start) < 200*time.Millisecond; { // busy work, not a sleep (txscope forbids sleeping in a tx)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.errs) != 1 {
		t.Fatalf("slow transaction not reported exactly once: %q", rec.errs)
	}
}

func TestStallWithin(t *testing.T) {
	now := time.Now()
	h := &heartbeat{gaps: []gap{
		{end: now.Add(-time.Second), d: 300 * time.Millisecond},           // before the window: ignored
		{end: now.Add(-10 * time.Millisecond), d: 400 * time.Millisecond}, // overlaps the window start: clipped
	}}
	if got := h.stallWithin(100 * time.Millisecond); got < 85*time.Millisecond || got > 100*time.Millisecond {
		t.Fatalf("clipped stall = %s, want ~90ms", got)
	}
	if got := (&heartbeat{}).stallWithin(time.Second); got != 0 {
		t.Fatalf("no gaps: %s", got)
	}
}
