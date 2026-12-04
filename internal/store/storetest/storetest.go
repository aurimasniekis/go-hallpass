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

// MaxTxDuration is the longest a write transaction or named read transaction may take in tests (HP-DB-004).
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
// transaction or named read transaction (store.ReadTxNamed) slower than MaxTxDuration fails the test, after discounting the time the whole test process was not
// scheduled while the transaction ran (ADR-0066) and the time spent in COMMIT, which is host fsync latency (ADR-0068).
func Open(t testing.TB, opts ...Option) *store.Store {
	t.Helper()
	s, _ := open(t, opts...)
	return s
}

// effective is the time charged to a transaction of elapsed time d, of which stall was a process stall and commit
// the final COMMIT (WAL append and fsync). COMMIT is host I/O latency, not time the transaction holds the lock for
// its own work, so it is discounted (ADR-0068), capped at the elapsed time not already discounted as a stall so
// that the two discounts never exceed d. Everything before COMMIT (the callback, BEGIN, retries) is still charged.
// It returns the charged time and the commit time actually discounted.
func effective(d, stall, commit time.Duration) (time.Duration, time.Duration) {
	commit = max(0, min(commit, d-stall))
	return d - stall - commit, commit
}

// open is Open that also returns the heartbeat, so tests can inject simulated stalls.
func open(t testing.TB, opts ...Option) (*store.Store, *heartbeat) {
	t.Helper()
	var mu sync.Mutex
	hb := startHeartbeat(t)
	o := store.Options{
		DataDir: filepath.Join(t.TempDir(), "data"),
		TxTimedObserver: func(name string, d, commit time.Duration, err error) {
			if err != nil {
				return
			}
			stall := hb.stallWithin(d)
			eff, commit := effective(d, stall, commit)
			if eff > MaxTxDuration {
				mu.Lock()
				defer mu.Unlock()
				t.Errorf("transaction %q took %s, %s after discounting %s of process stall and %s of COMMIT (> %s, HP-DB-004)",
					name, d, eff, stall, commit, MaxTxDuration)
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

// heartbeat measures how long the test process as a whole was not scheduled (CPU steal, a frozen VM, SIGSTOP, a
// noisy neighbour on a shared CI runner). A goroutine that only ticks records every gap between ticks of at least
// heartbeatMin in which the process made almost no CPU progress. A transaction's duration is then reduced by the sum
// of the gap time that overlaps it (ADR-0066): the remainder is time the transaction really spent. A single gap never
// excuses a transaction by itself; only the overlapping time is subtracted, so a transaction that is slow because of
// its own work still fails.
//
// The CPU cross-check separates a stalled process from an oversubscribed one. If many busy goroutines starve the
// heartbeat goroutine, the gap looks the same as a freeze, but the process was running (its CPU time advanced by
// roughly gap*GOMAXPROCS), so it is not a stall and is not subtracted. A stalled process gets (almost) no CPU time.
type heartbeat struct {
	mu      sync.Mutex
	gaps    []gap     // non-overlapping, oldest first
	last    time.Time // the last tick, to account for a stall that has not ended yet
	lastCPU time.Duration
	cpu     func() (time.Duration, bool) // process CPU time (user+sys); ok=false when unavailable
}

type gap struct {
	start, end time.Time
}

const (
	heartbeatEvery = 5 * time.Millisecond
	// heartbeatMin is the smallest gap counted. Smaller gaps are ordinary scheduling jitter and are never excused.
	heartbeatMin = 50 * time.Millisecond
	// stallCPUDivisor sets the CPU threshold: a gap is a stall only if the process used less than 1/stallCPUDivisor
	// (10%) of the gap as CPU time. A frozen or descheduled process uses about 0%; a process that is running, even
	// on a single P with a non-preemptible section, uses about 100% or more. 10% leaves wide margin on both sides
	// of the 0%/100% split, including for the coarse (scheduler-tick) CPU accounting some kernels use.
	stallCPUDivisor = 10
)

// isStall reports whether a gap of length d in which the process used cpu of CPU time is a counted stall. Without a
// CPU reading (no getrusage on this platform) no stall is counted, which is the strict behaviour.
func isStall(d, cpu time.Duration, cpuOK bool) bool {
	return cpuOK && d >= heartbeatMin && cpu < d/stallCPUDivisor
}

func startHeartbeat(t testing.TB) *heartbeat {
	c, _ := processCPU()
	h := &heartbeat{last: time.Now(), lastCPU: c, cpu: processCPU}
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
				cpu, ok := h.cpu()
				h.tick(now, cpu, ok)
			}
		}
	}()
	t.Cleanup(func() { close(done); <-stopped })
	return h
}

// tick accounts for one heartbeat tick at time now, when the process had used cpu of total CPU time (cpuOK=false: no
// reading). The gap since the previous tick is recorded if it is a counted stall. It is separate from the ticker
// goroutine so that tests can drive it with a fake clock and fake CPU values.
func (h *heartbeat) tick(now time.Time, cpu time.Duration, cpuOK bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.record(h.last, now, cpu-h.lastCPU, cpuOK)
	h.last, h.lastCPU = now, cpu
}

// record stores the interval [start, end] if it is a counted stall; cpu is the CPU time the process used during it.
// The caller holds h.mu.
func (h *heartbeat) record(start, end time.Time, cpu time.Duration, cpuOK bool) {
	if !isStall(end.Sub(start), cpu, cpuOK) {
		return
	}
	h.gaps = append(h.gaps, gap{start: start, end: end})
	if len(h.gaps) > 256 {
		h.gaps = h.gaps[len(h.gaps)-128:]
	}
}

// stallWithin returns the total counted stall time overlapping the last d (the window of a transaction that just
// finished), each gap clipped to the window. A stall still in progress (no tick since) counts up to now, if the
// process made no CPU progress since the last tick.
func (h *heartbeat) stallWithin(d time.Duration) time.Duration {
	cpu, ok := h.cpu()
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	gaps := h.gaps
	if isStall(now.Sub(h.last), cpu-h.lastCPU, ok) {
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
