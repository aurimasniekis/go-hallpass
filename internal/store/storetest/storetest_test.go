package storetest

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/store"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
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
	withBudget(t, 100*time.Millisecond)
	rec := &recorder{TB: t}
	s, hb := open(rec)
	// 250 ms of work, 120 ms of it reported as a stall: at least 130 ms remain, over the 100 ms budget. The stall
	// exceeds the budget, so a rule that excused the transaction on any large gap, or subtracted the stall twice,
	// would pass it.
	busyTx(t, s, 250*time.Millisecond, func() { hb.inject(120 * time.Millisecond) })
	if n := rec.count(); n != 1 {
		t.Fatalf("slow transaction reported %d times, want 1: %q", n, rec.errs)
	}
}

// HP-DB-004 covers read transactions too (ADR-0067 item 7): a slow named read transaction fails the guard, a short
// one passes.
func TestSlowReadTransactionFails(t *testing.T) {
	withBudget(t, 100*time.Millisecond)
	rec := &recorder{TB: t}
	s, _ := open(rec)
	read := func(work time.Duration) {
		err := s.ReadTxNamed(context.Background(), "test.read", func(q *db.Queries) error {
			if _, err := q.GetPolicyState(context.Background()); err != nil {
				return err
			}
			for start := time.Now(); time.Since(start) < work; {
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	read(0)
	if n := rec.count(); n != 0 {
		t.Fatalf("short read transaction reported: %q", rec.errs)
	}
	read(250 * time.Millisecond)
	if n := rec.count(); n != 1 || !strings.Contains(rec.errs[0], "test.read") {
		t.Fatalf("slow read transaction reported %d times, want 1: %q", n, rec.errs)
	}
}

// A transaction slow only because the process was stalled passes.
func TestStalledTransactionPasses(t *testing.T) {
	withBudget(t, 100*time.Millisecond)
	rec := &recorder{TB: t}
	s, hb := open(rec)
	// 250 ms elapsed, 200 ms of it a simulated stall: 50 ms remain (budget 100 ms).
	busyTx(t, s, 250*time.Millisecond, func() { hb.inject(200 * time.Millisecond) })
	if n := rec.count(); n != 0 {
		t.Fatalf("stalled transaction reported: %q", rec.errs)
	}
}

// A transaction held across a sleep (the network or approval-wait shape HP-DB-004 forbids) fails: sleeping is time
// before COMMIT, which is never discounted.
func TestTransactionHeldAcrossSleepFails(t *testing.T) {
	withBudget(t, 100*time.Millisecond)
	rec := &recorder{TB: t}
	s, _ := open(rec)
	// Called through a variable: the txscope analyzer forbids a direct sleep, which is what the guard backs up.
	pause := time.Sleep
	err := s.W().Tx(context.Background(), func(tx *store.Tx) error {
		pause(250 * time.Millisecond)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := rec.count(); n != 1 {
		t.Fatalf("transaction held across a sleep reported %d times, want 1: %q", n, rec.errs)
	}
}

// COMMIT time is discounted, the rest of the transaction is not (ADR-0068).
func TestEffectiveDiscountsCommitOnly(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	for _, c := range []struct {
		name                     string
		d, stall, commit         time.Duration
		wantEff, wantCommitTaken time.Duration
	}{
		{"no discounts", ms(80), 0, 0, ms(80), 0},
		{"slow fsync only", ms(300), 0, ms(290), ms(10), ms(290)},
		{"slow before commit", ms(300), 0, ms(5), ms(295), ms(5)},
		{"stall and commit", ms(500), ms(200), ms(250), ms(50), ms(250)},
		{"commit capped at what the stall left", ms(300), ms(250), ms(200), 0, ms(50)},
		{"negative commit ignored", ms(300), 0, -ms(5), ms(300), 0},
	} {
		eff, commit := effective(c.d, c.stall, c.commit)
		if eff != c.wantEff || commit != c.wantCommitTaken {
			t.Errorf("%s: effective(%s, %s, %s) = %s, %s; want %s, %s", c.name, c.d, c.stall, c.commit, eff, commit, c.wantEff, c.wantCommitTaken)
		}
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
	h.record(now, now.Add(heartbeatMin-time.Millisecond), 0, true)
	if len(h.gaps) != 0 {
		t.Fatalf("gap below heartbeatMin recorded: %v", h.gaps)
	}
	h.record(now, now.Add(heartbeatMin), 0, true)
	if len(h.gaps) != 1 {
		t.Fatalf("gap at heartbeatMin not recorded: %v", h.gaps)
	}
	// A gap in which the process was running is not a stall; without a CPU reading nothing is counted.
	h.record(now, now.Add(time.Second), time.Second, true)
	h.record(now, now.Add(time.Second), 0, false)
	if len(h.gaps) != 1 {
		t.Fatalf("running or unmeasured gap recorded: %v", h.gaps)
	}
}

func fakeCPU(c time.Duration) func() (time.Duration, bool) {
	return func() (time.Duration, bool) { return c, true }
}

// The live ticker only calls tick, so these rows pin the CPU delta it passes to record and the 10% threshold.
func TestTickCPUDelta(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	base := time.Now()
	cases := []struct {
		name    string
		start   time.Duration   // process CPU reading when the heartbeat started
		cpu     []time.Duration // process CPU reading at each tick, 200 ms apart
		ok      bool
		wantGap []bool // whether the gap ending at each tick is recorded
	}{
		{"flat CPU is a stall", ms(1000), []time.Duration{ms(1000), ms(1000)}, true, []bool{true, true}},
		{"CPU advanced 400ms is not a stall", ms(1000), []time.Duration{ms(1400), ms(1800)}, true, []bool{false, false}},
		{"large absolute CPU, flat delta, is a stall", ms(5000), []time.Duration{ms(5000), ms(5000)}, true, []bool{true, true}},
		{"delta just under 10% of the gap (19ms of 200ms)", 0, []time.Duration{ms(19), ms(38)}, true, []bool{true, true}},
		{"delta at 10% of the gap (20ms of 200ms)", 0, []time.Duration{ms(20), ms(40)}, true, []bool{false, false}},
		{"delta just over 10% of the gap (21ms of 200ms)", 0, []time.Duration{ms(21), ms(42)}, true, []bool{false, false}},
		{"delta 20% of the gap", 0, []time.Duration{ms(40), ms(80)}, true, []bool{false, false}},
		{"no CPU reading is strict", 0, []time.Duration{0, 0}, false, []bool{false, false}},
		// lastCPU must advance on every tick: the second gap uses the delta from the first reading.
		{"second tick uses delta from the first", 0, []time.Duration{ms(0), ms(400)}, true, []bool{true, false}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := &heartbeat{last: base, lastCPU: c.start}
			for i, cpu := range c.cpu {
				before := len(h.gaps)
				h.tick(base.Add(time.Duration(i+1)*ms(200)), cpu, c.ok)
				if got := len(h.gaps) > before; got != c.wantGap[i] {
					t.Fatalf("tick %d: recorded=%v, want %v (gaps %v)", i, got, c.wantGap[i], h.gaps)
				}
			}
			if h.last != base.Add(time.Duration(len(c.cpu))*ms(200)) || h.lastCPU != c.cpu[len(c.cpu)-1] {
				t.Fatalf("last/lastCPU not advanced: %v %v", h.last, h.lastCPU)
			}
		})
	}
}

// The threshold at the isStall level, just under and just over 10% for a gap that is not a round number.
func TestIsStallThresholdBoundary(t *testing.T) {
	d := 300 * time.Millisecond
	for _, c := range []struct {
		cpu  time.Duration
		want bool
	}{{0, true}, {29 * time.Millisecond, true}, {30 * time.Millisecond, false}, {31 * time.Millisecond, false}, {60 * time.Millisecond, false}} {
		if got := isStall(d, c.cpu, true); got != c.want {
			t.Errorf("isStall(%s, %s) = %v, want %v", d, c.cpu, got, c.want)
		}
	}
}

// A gap that ended long before the transaction started is not subtracted from it.
func TestStallBeforeTransactionIgnored(t *testing.T) {
	now := time.Now()
	h := &heartbeat{last: now, cpu: fakeCPU(0)}
	h.gaps = []gap{{now.Add(-600 * time.Millisecond), now.Add(-500 * time.Millisecond)}}
	if got := h.stallWithin(100 * time.Millisecond); got != 0 {
		t.Fatalf("stall before the window counted: %s", got)
	}
}

// A stall that has not ended (no tick since h.last) is counted up to now.
func TestStallInProgressCounted(t *testing.T) {
	h := &heartbeat{last: time.Now().Add(-200 * time.Millisecond), cpu: fakeCPU(0)}
	got := h.stallWithin(300 * time.Millisecond)
	if got < 190*time.Millisecond || got > 400*time.Millisecond {
		t.Fatalf("in-progress stall = %s, want about 200ms", got)
	}
	// The same silence with the process running is not a stall.
	h = &heartbeat{last: time.Now().Add(-200 * time.Millisecond), cpu: fakeCPU(time.Second)}
	if got := h.stallWithin(300 * time.Millisecond); got != 0 {
		t.Fatalf("in-progress gap with CPU progress counted: %s", got)
	}
	// And without a CPU reading nothing is counted.
	h = &heartbeat{last: time.Now().Add(-200 * time.Millisecond), cpu: func() (time.Duration, bool) { return 0, false }}
	if got := h.stallWithin(300 * time.Millisecond); got != 0 {
		t.Fatalf("unmeasured gap counted: %s", got)
	}
}

// The reviewer's oversubscription repro: ~600 ms of work in the transaction while 32 busy goroutines on 2 Ps starve
// the heartbeat goroutine. The gaps this causes are not stalls (the process is running), so the guard must fail.
func TestOversubscriptionStillFails(t *testing.T) {
	if _, ok := processCPU(); !ok {
		t.Skip("no process CPU time on this platform: the guard is strict anyway")
	}
	withBudget(t, 100*time.Millisecond)
	prev := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(prev)
	rec := &recorder{TB: t}
	s, _ := open(rec) // before the spinners start, so opening is not starved
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
			}
		}()
	}
	defer func() { stop.Store(true); wg.Wait() }()
	busyTx(t, s, 600*time.Millisecond, nil)
	if n := rec.count(); n != 1 {
		t.Fatalf("oversubscribed slow transaction reported %d times, want 1: %q", n, rec.errs)
	}
}
