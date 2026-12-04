// Package storetest opens throwaway stores for tests and enforces the short-transaction rule (HP-DB-004).
package storetest

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/clock"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// MaxTxDuration is the longest a write transaction may take in tests (HP-DB-004).
// HP_TEST_TX_MAX overrides it for slow CI runners; the default matches the requirement.
var MaxTxDuration = func() time.Duration {
	if v, err := time.ParseDuration(os.Getenv("HP_TEST_TX_MAX")); err == nil && v > 0 {
		return v
	}
	return 100 * time.Millisecond
}()

// Option customizes Open.
type Option func(*store.Options)

// WithClock sets the store clock.
func WithClock(c clock.Clock) Option { return func(o *store.Options) { o.Clock = c } }

// WithDir uses dir as the data directory instead of a fresh temp dir.
func WithDir(dir string) Option { return func(o *store.Options) { o.DataDir = dir } }

// Open opens a store in a new temporary data directory and closes it at test cleanup. Any successful write
// transaction slower than MaxTxDuration fails the test, after discounting the time the whole test process was not
// scheduled while the transaction ran (ADR-0066).
func Open(t testing.TB, opts ...Option) *store.Store {
	t.Helper()
	s, _ := open(t, opts...)
	return s
}

// open is Open that also returns the heartbeat, so tests can inject simulated stalls.
func open(t testing.TB, opts ...Option) (*store.Store, *heartbeat) {
	t.Helper()
	var mu sync.Mutex
	hb := startHeartbeat(t)
	o := store.Options{
		DataDir: filepath.Join(t.TempDir(), "data"),
		TxObserver: func(name string, d time.Duration, err error) {
			if err != nil {
				return
			}
			stall := hb.stallWithin(d)
			if d-stall > MaxTxDuration {
				mu.Lock()
				defer mu.Unlock()
				t.Errorf("write transaction %q took %s, %s after discounting %s of process stall (> %s, HP-DB-004)",
					name, d, d-stall, stall, MaxTxDuration)
			}
		},
	}
	for _, opt := range opts {
		opt(&o)
	}
	s, err := store.Open(context.Background(), o)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, hb
}

// heartbeat measures how long the test process as a whole was not scheduled (CPU steal, a frozen VM, a noisy
// neighbour on a shared CI runner). A goroutine that only ticks records every gap between ticks of at least
// heartbeatMin. A transaction's duration is then reduced by the sum of the gap time that overlaps it (ADR-0066): the
// remainder is time the transaction really spent. A single gap never excuses a transaction by itself; only the
// overlapping time is subtracted, so a transaction that is slow because of its own work still fails.
type heartbeat struct {
	mu   sync.Mutex
	gaps []gap     // non-overlapping, oldest first
	last time.Time // the last tick, to account for a stall that has not ended yet
}

type gap struct {
	start, end time.Time
}

const (
	heartbeatEvery = 5 * time.Millisecond
	// heartbeatMin is the smallest gap counted. Smaller gaps are ordinary scheduling jitter and are never excused.
	heartbeatMin = 50 * time.Millisecond
)

func startHeartbeat(t testing.TB) *heartbeat {
	h := &heartbeat{last: time.Now()}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		tk := time.NewTicker(heartbeatEvery)
		defer tk.Stop()
		for {
			select {
			case <-done:
				return
			case <-tk.C:
				now := time.Now() // the tick's own timestamp is its scheduled time, not when it ran
				h.mu.Lock()
				h.record(h.last, now)
				h.last = now
				h.mu.Unlock()
			}
		}
	}()
	t.Cleanup(func() { close(done); <-stopped })
	return h
}

// record stores the interval [start, end] if it is long enough to count. The caller holds h.mu.
func (h *heartbeat) record(start, end time.Time) {
	if end.Sub(start) < heartbeatMin {
		return
	}
	h.gaps = append(h.gaps, gap{start: start, end: end})
	if len(h.gaps) > 256 {
		h.gaps = h.gaps[len(h.gaps)-128:]
	}
}

// stallWithin returns the total counted stall time overlapping the last d (the window of a transaction that just
// finished), each gap clipped to the window. A stall still in progress (no tick since) counts up to now.
func (h *heartbeat) stallWithin(d time.Duration) time.Duration {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	gaps := h.gaps
	if now.Sub(h.last) >= heartbeatMin {
		gaps = append(gaps[:len(gaps):len(gaps)], gap{start: h.last, end: now})
	}
	return overlap(gaps, now.Add(-d), now)
}

// overlap sums the parts of the gaps that lie inside [start, end].
func overlap(gaps []gap, start, end time.Time) time.Duration {
	var total time.Duration
	for _, g := range gaps {
		s, e := g.start, g.end
		if s.Before(start) {
			s = start
		}
		if e.After(end) {
			e = end
		}
		if e.After(s) {
			total += e.Sub(s)
		}
	}
	return total
}

// inject records a simulated stall of length d that ended now (tests only).
func (h *heartbeat) inject(d time.Duration) {
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.gaps = append(h.gaps, gap{start: now.Add(-d), end: now})
}
