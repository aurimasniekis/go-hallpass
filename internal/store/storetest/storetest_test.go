package storetest

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// recorder captures Errorf so a test can assert whether the HP-DB-004 guard fires.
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

func (r *recorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.errs)
}

func withBudget(t *testing.T, d time.Duration) {
	prev := MaxTxDuration
	MaxTxDuration = d
	t.Cleanup(func() { MaxTxDuration = prev })
}

// busyTx runs a write transaction that burns CPU for work (txscope forbids sleeping in a transaction) and calls
// during, if set, just before it ends.
func busyTx(t *testing.T, s *store.Store, work time.Duration, during func()) {
	t.Helper()
	err := s.W().Tx(context.Background(), func(tx *store.Tx) error {
		for start := time.Now(); time.Since(start) < work; {
		}
		if during != nil {
			during()
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A transaction that is slow because of work inside it still fails, even when a short stall overlaps it.
func TestSlowTransactionWithShortStallStillFails(t *testing.T) {
	withBudget(t, 60*time.Millisecond)
	rec := &recorder{TB: t}
	s, hb := open(rec)
	// 250 ms of work, 60 ms of it reported as a stall: 190 ms remain, over the 60 ms budget. The stall is
	// at least the budget, so a rule that excused the transaction on any large gap would pass it.
	busyTx(t, s, 250*time.Millisecond, func() { hb.inject(60 * time.Millisecond) })
	if n := rec.count(); n != 1 {
		t.Fatalf("slow transaction reported %d times, want 1: %q", n, rec.errs)
	}
}

// A transaction slow only because the process was stalled passes.
func TestStalledTransactionPasses(t *testing.T) {
	withBudget(t, 60*time.Millisecond)
	rec := &recorder{TB: t}
	s, hb := open(rec)
	// 200 ms elapsed, 180 ms of it a simulated stall: 20 ms remain.
	busyTx(t, s, 200*time.Millisecond, func() { hb.inject(180 * time.Millisecond) })
	if n := rec.count(); n != 0 {
		t.Fatalf("stalled transaction reported: %q", rec.errs)
	}
}

// A fast transaction passes with no stall at all.
func TestFastTransactionPasses(t *testing.T) {
	rec := &recorder{TB: t}
	s, _ := open(rec)
	busyTx(t, s, time.Millisecond, nil)
	if n := rec.count(); n != 0 {
		t.Fatalf("fast transaction reported: %q", rec.errs)
	}
}

func TestOverlapClipsAndSums(t *testing.T) {
	now := time.Now()
	at := func(ms int) time.Time { return now.Add(time.Duration(ms) * time.Millisecond) }
	gaps := []gap{
		{at(-500), at(-300)}, // before the window: ignored
		{at(-120), at(-60)},  // overlaps the window start: clipped to 40 ms
		{at(-40), at(-10)},   // inside: 30 ms
		{at(-5), at(50)},     // overlaps the window end: clipped to 5 ms
	}
	if got, want := overlap(gaps, at(-100), at(0)), 75*time.Millisecond; got != want {
		t.Fatalf("overlap = %s, want %s", got, want)
	}
	if got := overlap(nil, at(-100), at(0)); got != 0 {
		t.Fatalf("no gaps: %s", got)
	}
}

func TestRecordIgnoresSmallGaps(t *testing.T) {
	h := &heartbeat{}
	now := time.Now()
	h.record(now, now.Add(heartbeatMin-time.Millisecond))
	if len(h.gaps) != 0 {
		t.Fatalf("gap below heartbeatMin recorded: %v", h.gaps)
	}
	h.record(now, now.Add(heartbeatMin))
	if len(h.gaps) != 1 {
		t.Fatalf("gap at heartbeatMin not recorded: %v", h.gaps)
	}
}
