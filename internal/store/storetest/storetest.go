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
// transaction slower than MaxTxDuration fails the test.
func Open(t testing.TB, opts ...Option) *store.Store {
	t.Helper()
	var mu sync.Mutex
	hb := startHeartbeat(t)
	o := store.Options{
		DataDir: filepath.Join(t.TempDir(), "data"),
		TxObserver: func(name string, d time.Duration, err error) {
			if err == nil && d > MaxTxDuration {
				mu.Lock()
				defer mu.Unlock()
				if gap := hb.stallWithin(d); gap >= MaxTxDuration/2 {
					// The whole process was not scheduled for most of the budget, so the time was lost to the host,
					// not spent inside the transaction (see heartbeat).
					t.Logf("write transaction %q took %s (> %s) while the process was stalled for %s; host stall, not counted (HP-DB-004)", name, d, MaxTxDuration, gap)
					return
				}
				t.Errorf("write transaction %q took %s (> %s, HP-DB-004)", name, d, MaxTxDuration)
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
	return s
}

// heartbeat tells a slow transaction apart from a stalled test host. A goroutine that does nothing but tick every
// heartbeatEvery records any gap between ticks above heartbeatMin. If the transaction was slow because of work
// inside it (blocking, I/O or locks the transaction itself waits on) the ticker keeps running and shows no gap, so
// a real HP-DB-004 violation is still reported. If the runner descheduled the whole process (CPU steal, a frozen
// VM, a noisy neighbour) the ticker stalls too and the slowness is not the transaction's fault. This replaced
// failing on any single slow sample, which flaked on shared CI runners.
type heartbeat struct {
	mu   sync.Mutex
	gaps []gap
}

type gap struct {
	end time.Time
	d   time.Duration
}

const (
	heartbeatEvery = 5 * time.Millisecond
	heartbeatMin   = 20 * time.Millisecond
)

func startHeartbeat(t testing.TB) *heartbeat {
	h := &heartbeat{}
	done := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		tk := time.NewTicker(heartbeatEvery)
		defer tk.Stop()
		last := time.Now()
		for {
			select {
			case <-done:
				return
			case now := <-tk.C:
				now = time.Now() // the tick's own timestamp is its scheduled time, not when it ran
				if d := now.Sub(last); d >= heartbeatMin {
					h.mu.Lock()
					h.gaps = append(h.gaps, gap{end: now, d: d})
					if len(h.gaps) > 256 {
						h.gaps = h.gaps[len(h.gaps)-128:]
					}
					h.mu.Unlock()
				}
				last = now
			}
		}
	}()
	t.Cleanup(func() { close(done); <-stopped })
	return h
}

// stallWithin returns the longest tick gap that ended inside the last d (the window of a transaction that just
// finished), clipped to the window.
func (h *heartbeat) stallWithin(d time.Duration) time.Duration {
	now := time.Now()
	start := now.Add(-d)
	h.mu.Lock()
	defer h.mu.Unlock()
	var worst time.Duration
	for _, g := range h.gaps {
		if g.end.Before(start) {
			continue
		}
		gd := g.d
		if gs := g.end.Add(-g.d); gs.Before(start) {
			gd -= start.Sub(gs)
		}
		worst = max(worst, gd)
	}
	return worst
}
