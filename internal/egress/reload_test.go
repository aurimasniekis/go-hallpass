package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Policies used by the reload tests (ADR-0069 T1). polA re-allows 127.0.0.1 only, polB 127.0.0.2 only, so a check
// that mixed the two would accept a name resolving to both addresses, which no single policy allows.
var (
	polAAllow, polASpecial = []string{"127.0.0.1/32"}, []string{"127.0.0.1/32"}
	polBAllow, polBSpecial = []string{"127.0.0.2/32"}, []string{"127.0.0.2/32"}
	ip1, ip2               = netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")
)

// holdServer accepts connections on ip and keeps them open until the client closes them. closed receives one value per
// connection that reached EOF or an error on the server side.
type holdServer struct {
	ln     net.Listener
	port   int
	closed chan struct{}
}

func newHoldServer(t *testing.T, ip string) *holdServer {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("listen on %s: %v", ip, err)
	}
	s := &holdServer{ln: ln, port: ln.Addr().(*net.TCPAddr).Port, closed: make(chan struct{}, 1<<16)}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns []net.Conn
	)
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		for _, c := range conns { // connections a failing test leaked
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				buf := make([]byte, 64)
				for {
					n, err := c.Read(buf)
					if err != nil {
						s.closed <- struct{}{}
						return
					}
					_, _ = c.Write(buf[:n]) // echo
				}
			}()
		}
	}()
	return s
}

// waitServerClose waits until the server saw one connection end.
func (s *holdServer) waitServerClose(t *testing.T) {
	t.Helper()
	select {
	case <-s.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("server never saw the connection close")
	}
}

func newGuardA(t *testing.T, opts ...Option) *Guard {
	t.Helper()
	g, err := New(polAAllow, polASpecial, fakeResolver{"both.test": {ip1, ip2}, "one.test": {ip1}}, 2*time.Second, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func echo(t *testing.T, c net.Conn) error {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("ping")); err != nil {
		return err
	}
	buf := make([]byte, 4)
	_, err := io.ReadFull(c, buf)
	return err
}

func TestReplaceSwapsPolicy(t *testing.T) {
	g := newGuardA(t)
	if s := g.Snapshot(); s.Generation != 1 || s.Tracked || len(s.Allow) != 1 || len(s.Special) != 1 {
		t.Fatalf("initial snapshot %+v", s)
	}
	if g.AllowedAddr(ip1) != nil || g.AllowedAddr(ip2) == nil {
		t.Fatal("initial policy wrong")
	}
	if err := g.Replace(polBAllow, polBSpecial); err != nil {
		t.Fatal(err)
	}
	if g.AllowedAddr(ip1) == nil || g.AllowedAddr(ip2) != nil {
		t.Fatal("Replace did not swap the policy")
	}
	if err := g.ValidateDestination("127.0.0.1", 22); !errors.Is(err, ErrDenied) {
		t.Fatalf("ValidateDestination uses the old policy: %v", err)
	}
	if _, err := g.Resolve(context.Background(), "one.test", 22); !errors.Is(err, ErrDenied) {
		t.Fatalf("Resolve uses the old policy: %v", err)
	}
	s := g.Snapshot()
	if s.Generation != 2 || s.Allow[0] != netip.MustParsePrefix("127.0.0.2/32") {
		t.Fatalf("snapshot after Replace %+v", s)
	}
	s.Allow[0] = netip.MustParsePrefix("0.0.0.0/0") // a snapshot is a copy
	if g.AllowedAddr(netip.MustParseAddr("8.8.8.8")) == nil {
		t.Fatal("modifying a snapshot changed the policy")
	}
	// Replace masks like the constructors, and an empty allow list denies everything.
	if err := g.Replace([]string{"10.1.2.3/8"}, nil); err != nil {
		t.Fatal(err)
	}
	if s := g.Snapshot(); s.Allow[0] != netip.MustParsePrefix("10.0.0.0/8") || s.Generation != 3 {
		t.Fatalf("not masked: %+v", s)
	}
	if err := g.Replace(nil, nil); err != nil || g.AllowedAddr(netip.MustParseAddr("10.0.0.1")) == nil {
		t.Fatalf("empty allow list must deny everything: %v", err)
	}
}

// An invalid list leaves the old policy in place: nothing of the new lists is applied.
func TestReplaceInvalidKeepsOldPolicy(t *testing.T) {
	g := newGuardA(t)
	for _, tc := range []struct{ allow, special []string }{
		{[]string{"127.0.0.2/32", "not-a-cidr"}, nil},
		{[]string{"127.0.0.2/32"}, []string{"127.0.0.2"}},
	} {
		if err := g.Replace(tc.allow, tc.special); err == nil {
			t.Fatalf("%v accepted", tc)
		}
		if s := g.Snapshot(); s.Generation != 1 || g.AllowedAddr(ip1) != nil || g.AllowedAddr(ip2) == nil {
			t.Fatalf("old policy not kept after %v: %+v", tc, s)
		}
	}
}

// The default-denied (and, for public guards, private) ranges are fixed: Replace changes only the operator's lists.
func TestReplaceKeepsDeniedRanges(t *testing.T) {
	g, err := NewPublic([]string{"8.8.8.0/24"}, nil, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Replace([]string{"0.0.0.0/0"}, nil); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"10.0.0.1", "127.0.0.1", "169.254.169.254", "192.168.1.1"} {
		if g.AllowedAddr(netip.MustParseAddr(s)) == nil {
			t.Errorf("%s allowed after widening a public guard", s)
		}
	}
	if err := g.Replace([]string{"0.0.0.0/0"}, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if err := g.AllowedAddr(netip.MustParseAddr("10.0.0.1")); err != nil {
		t.Fatalf("special re-allow ignored after Replace: %v", err)
	}
}

func TestDiff(t *testing.T) {
	pfx := func(ss ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, s := range ss {
			out = append(out, netip.MustParsePrefix(s))
		}
		return out
	}
	old := Lists{Allow: pfx("10.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8"), Special: pfx("127.0.0.1/32")}
	nw := Lists{Allow: pfx("192.168.0.0/16", "172.16.0.0/12", "8.8.8.8/32", "172.16.0.0/12"), Special: pfx("127.0.0.1/32")}
	d := Diff(old, nw)
	if !slices.Equal(d.Allow.Added, pfx("172.16.0.0/12", "8.8.8.8/32")) || !slices.Equal(d.Allow.Removed, pfx("10.0.0.0/8")) {
		t.Fatalf("allow diff %+v", d.Allow)
	}
	if len(d.Special.Added) != 0 || len(d.Special.Removed) != 0 || d.Empty() {
		t.Fatalf("special diff %+v", d.Special)
	}
	// Order and duplicates do not count; the inputs are not modified.
	same := Lists{Allow: pfx("10.0.0.0/8", "192.168.0.0/16"), Special: pfx("127.0.0.1/32", "127.0.0.1/32")}
	if d := Diff(old, same); !d.Empty() {
		t.Fatalf("reordered lists differ: %+v", d)
	}
	if !slices.Equal(old.Allow, pfx("10.0.0.0/8", "192.168.0.0/16", "10.0.0.0/8")) {
		t.Fatal("Diff modified its input")
	}
	if d := Diff(Lists{}, Lists{Special: pfx("::1/128")}); !slices.Equal(d.Special.Added, pfx("::1/128")) || len(d.Allow.Added) != 0 {
		t.Fatalf("from empty %+v", d)
	}
	// Works on snapshots.
	g := newGuardA(t)
	before := g.Snapshot()
	_ = g.Replace(polBAllow, polBSpecial)
	if d := Diff(before.Lists, g.Snapshot().Lists); len(d.Allow.Added) != 1 || len(d.Allow.Removed) != 1 {
		t.Fatalf("snapshot diff %+v", d)
	}
}

// hookAt installs a test hook that runs fn once, the first time Dial reaches stage s.
func hookAt(g *Guard, s stage, fn func()) {
	var once sync.Once
	g.hook = func(_ context.Context, st stage, _ uint64) {
		if st == s {
			once.Do(fn)
		}
	}
}

// ADR-0069 T1 post-connect case (i): a narrowing that lands after DialContext returned and before the re-check makes
// Dial fail and close the connection, on untracked and tracked guards; on a tracked guard the narrowing also lands
// after register (the sweep and the re-check both see it).
func TestDialNarrowingBeforeRecheck(t *testing.T) {
	srv := newHoldServer(t, "127.0.0.1")
	for _, tc := range []struct {
		name    string
		tracked bool
		at      stage
	}{
		{"untracked/dialed", false, stageDialed},
		{"tracked/dialed", true, stageDialed},
		{"tracked/registered", true, stageRegistered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var opts []Option
			if tc.tracked {
				opts = append(opts, WithTracking())
			}
			g := newGuardA(t, opts...)
			hookAt(g, tc.at, func() {
				want := 0
				if tc.tracked && tc.at == stageRegistered {
					want = 1
				}
				if g.trackedLen() != want {
					t.Errorf("tracked set %d at stage %d, want %d (register comes before the re-check)", g.trackedLen(), tc.at, want)
				}
				if err := g.Replace(polBAllow, polBSpecial); err != nil {
					t.Error(err)
				}
			})
			c, err := g.Dial(context.Background(), "127.0.0.1", srv.port)
			if !errors.Is(err, ErrDenied) || c != nil {
				t.Fatalf("Dial after a narrowing during connect: %v, %v", c, err)
			}
			srv.waitServerClose(t)
			if tc.tracked && g.trackedLen() != 0 {
				t.Fatalf("tracked set holds %d connections", g.trackedLen())
			}
		})
	}
}

// ADR-0069 T1 post-connect case (ii): on a tracked guard, a narrowing that lands just after the re-check passed is
// caught by the sweep: the connection Dial returns is already closed. An untracked guard leaves it open (the egress
// guard's SSH connections end through the enforcer instead).
func TestDialNarrowingAfterRecheck(t *testing.T) {
	srv := newHoldServer(t, "127.0.0.1")
	t.Run("tracked", func(t *testing.T) {
		g := newGuardA(t, WithTracking())
		hookAt(g, stageChecked, func() { _ = g.Replace(polBAllow, polBSpecial) })
		c, err := g.Dial(context.Background(), "127.0.0.1", srv.port)
		if err != nil {
			t.Fatal(err)
		}
		if !c.(*trackedConn).closed.Load() {
			t.Fatal("sweep did not close the connection")
		}
		if echo(t, c) == nil {
			t.Fatal("swept connection still usable")
		}
		srv.waitServerClose(t)
		if g.trackedLen() != 0 {
			t.Fatalf("tracked set holds %d connections", g.trackedLen())
		}
	})
	t.Run("untracked", func(t *testing.T) {
		g := newGuardA(t)
		hookAt(g, stageChecked, func() { _ = g.Replace(polBAllow, polBSpecial) })
		c, err := g.Dial(context.Background(), "127.0.0.1", srv.port)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if err := echo(t, c); err != nil {
			t.Fatalf("untracked connection closed by Replace: %v", err)
		}
	})
}

// The untracked guard never closes a connection in Replace or Sweep.
func TestUntrackedReplaceNeverCloses(t *testing.T) {
	srv := newHoldServer(t, "127.0.0.1")
	g := newGuardA(t)
	c, err := g.Dial(context.Background(), "127.0.0.1", srv.port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, ok := c.(*trackedConn); ok {
		t.Fatal("untracked guard wrapped its connection")
	}
	if err := g.Replace(polBAllow, polBSpecial); err != nil {
		t.Fatal(err)
	}
	if n := g.Sweep(); n != 0 {
		t.Fatalf("untracked Sweep closed %d", n)
	}
	if err := echo(t, c); err != nil {
		t.Fatalf("connection closed: %v", err)
	}
	if _, err := g.Dial(context.Background(), "127.0.0.1", srv.port); !errors.Is(err, ErrDenied) {
		t.Fatalf("new dial after narrowing: %v", err)
	}
}

// Sweep closes only connections whose peer the current policy denies.
func TestSweepClosesOnlyDenied(t *testing.T) {
	s1 := newHoldServer(t, "127.0.0.1")
	s2 := newHoldServer(t, "127.0.0.2")
	g, err := New([]string{"127.0.0.0/8"}, []string{"127.0.0.1/32", "127.0.0.2/32"}, nil, 2*time.Second, WithTracking())
	if err != nil {
		t.Fatal(err)
	}
	c1, err := g.Dial(context.Background(), "127.0.0.1", s1.port)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := g.Dial(context.Background(), "127.0.0.2", s2.port)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if n := g.Sweep(); n != 0 || g.trackedLen() != 2 {
		t.Fatalf("sweep without a change closed %d (set %d)", n, g.trackedLen())
	}
	// A widening closes nothing.
	if err := g.Replace([]string{"127.0.0.0/8", "10.0.0.0/8"}, []string{"127.0.0.1/32", "127.0.0.2/32"}); err != nil {
		t.Fatal(err)
	}
	if g.trackedLen() != 2 {
		t.Fatal("widening closed a connection")
	}
	if err := g.Replace(polBAllow, polBSpecial); err != nil {
		t.Fatal(err)
	}
	s1.waitServerClose(t)
	if echo(t, c1) == nil {
		t.Fatal("denied connection survived")
	}
	if err := echo(t, c2); err != nil {
		t.Fatalf("allowed connection closed: %v", err)
	}
	if g.trackedLen() != 1 {
		t.Fatalf("tracked set %d, want 1", g.trackedLen())
	}
	if err := c1.Close(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("second Close: %v", err)
	}
}

// ADR-0069 T1: the tracked set shrinks on every Close, so it is empty after N dial/close cycles with no Sweep in
// between (no leak with churn). Closing twice is harmless.
func TestTrackedSetEmptyAfterChurn(t *testing.T) {
	srv := newHoldServer(t, "127.0.0.1")
	g := newGuardA(t, WithTracking())
	const n = 100 // bounded: every dial is a real loopback connection
	var open []net.Conn
	for i := range n {
		c, err := g.Dial(context.Background(), "127.0.0.1", srv.port)
		if err != nil {
			t.Fatal(err)
		}
		if i%10 == 0 { // keep a few open for a while
			open = append(open, c)
			continue
		}
		if got := g.trackedLen(); got != len(open)+1 {
			t.Fatalf("cycle %d: tracked %d, want %d", i, got, len(open)+1)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second Close: %v", err)
		}
	}
	if got := g.trackedLen(); got != len(open) {
		t.Fatalf("tracked %d, want %d", got, len(open))
	}
	for _, c := range open {
		_ = c.Close()
	}
	if got := g.trackedLen(); got != 0 {
		t.Fatalf("tracked set not empty after %d cycles: %d", n, got)
	}
	// Failed dials (refused by the policy or by the re-check) never stay in the set.
	hookAt(g, stageRegistered, func() { _ = g.Replace(polBAllow, polBSpecial) })
	if _, err := g.Dial(context.Background(), "127.0.0.1", srv.port); err == nil {
		t.Fatal("dial passed after narrowing")
	}
	if _, err := g.Dial(context.Background(), "127.0.0.1", srv.port); err == nil {
		t.Fatal("dial passed under the narrowed policy")
	}
	if got := g.trackedLen(); got != 0 {
		t.Fatalf("failed dials left %d tracked connections", got)
	}
}

type dialRecKey struct{}

// dialRec records, for one Dial, the policy generation each stage used.
type dialRec struct {
	start, control, checked atomic.Uint64
	controls                atomic.Int32
}

func recHook(ctx context.Context, s stage, gen uint64) {
	r, _ := ctx.Value(dialRecKey{}).(*dialRec)
	if r == nil {
		return
	}
	switch s {
	case stageStart:
		r.start.Store(gen)
	case stageControl:
		r.control.Store(gen)
		r.controls.Add(1)
	case stageChecked:
		r.checked.Store(gen)
	default:
	}
}

// ADR-0069 T1: Replace swaps while 1000 goroutines call AllowedAddr, Resolve and Dial. No call sees a torn policy:
// a name resolving to 127.0.0.1 and 127.0.0.2 is allowed by neither policy, so Resolve must always refuse it; each
// Dial resolves and runs its Control hook under one generation (the one it loaded at the start), and when it
// succeeds, the generation of its re-check is one that allows the peer and is not older than the starting one.
// Generations alternate: odd = polA (127.0.0.1 allowed), even = polB.
func TestReplaceRace(t *testing.T) {
	srv := newHoldServer(t, "127.0.0.1")
	g := newGuardA(t, WithTracking())
	g.hook = recHook
	ctx := context.Background()
	stop := make(chan struct{})
	var swaps atomic.Int64
	swapperDone := make(chan struct{})
	go func() {
		defer close(swapperDone)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			allow, special := polBAllow, polBSpecial
			if i%2 == 1 {
				allow, special = polAAllow, polASpecial
			}
			if err := g.Replace(allow, special); err != nil {
				t.Error(err)
				return
			}
			swaps.Add(1)
			time.Sleep(20 * time.Microsecond) // let some dials complete under each policy
		}
	}()
	// 1000 goroutines hammer the policy, but only maxDials real loopback connections are opened, at most maxInFlight at
	// a time (repeated runs of an unbounded version filled the shared conntrack table). Dial iterations beyond the
	// budget fall back to AllowedAddr, which needs no connection.
	const workers, iters, maxDials, maxInFlight = 1000, 6, 200, 32
	sem := make(chan struct{}, maxInFlight)
	var dialBudget atomic.Int64
	var wg sync.WaitGroup
	var dialsOK, dialsDenied atomic.Int64
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range iters {
				switch (w + i) % 3 {
				case 0:
					for _, ip := range []netip.Addr{ip1, ip2} {
						if err := g.AllowedAddr(ip); err != nil && !errors.Is(err, ErrDenied) {
							t.Errorf("AllowedAddr: %v", err)
						}
					}
				case 1:
					if _, err := g.Resolve(ctx, "both.test", 22); !errors.Is(err, ErrDenied) {
						t.Errorf("torn read: name resolving to both addresses passed: %v", err)
					}
				default:
					if dialBudget.Add(1) > maxDials {
						_ = g.AllowedAddr(ip1)
						continue
					}
					r := &dialRec{}
					sem <- struct{}{}
					c, err := g.Dial(context.WithValue(ctx, dialRecKey{}, r), "127.0.0.1", srv.port)
					<-sem
					start := r.start.Load()
					if r.controls.Load() > 0 && r.control.Load() != start {
						t.Errorf("Control checked generation %d, Dial started with %d", r.control.Load(), start)
					}
					if err != nil {
						if !errors.Is(err, ErrDenied) {
							t.Errorf("Dial: %v", err)
						}
						dialsDenied.Add(1)
						continue
					}
					dialsOK.Add(1)
					if start%2 != 1 || r.controls.Load() == 0 {
						t.Errorf("Dial succeeded under starting generation %d (controls %d)", start, r.controls.Load())
					}
					if chk := r.checked.Load(); chk%2 != 1 || chk < start {
						t.Errorf("re-check passed under generation %d (start %d)", chk, start)
					}
					_ = c.Close()
				}
			}
		}()
	}
	wg.Wait()
	close(stop)
	<-swapperDone
	if dialsOK.Load()+dialsDenied.Load() == 0 {
		t.Fatal("no dial ran")
	}
	if swaps.Load() < 2 {
		t.Fatalf("only %d swaps happened during the test", swaps.Load())
	}
	if g.trackedLen() != 0 {
		t.Fatalf("tracked set not empty: %d", g.trackedLen())
	}
	t.Logf("swaps %d, dials ok %d, denied %d", swaps.Load(), dialsOK.Load(), dialsDenied.Load())
}

// ADR-0069 T1 stress: dials run concurrently with a narrowing Replace. After Replace returns, no connection the
// tracked guard handed out to the now-denied peer is open, whether Dial returned it before or after, and dials that
// return later never yield an open one.
func TestReplaceStressNoEscape(t *testing.T) {
	srv := newHoldServer(t, "127.0.0.1")
	g := newGuardA(t, WithTracking())
	ctx := context.Background()
	// Bounded: rounds*workers*dialsEach = 240 loopback connections in total.
	const rounds, workers, dialsEach, before = 5, 8, 6, 16
	for round := range rounds {
		if err := g.Replace(polAAllow, polASpecial); err != nil {
			t.Fatal(err)
		}
		var (
			mu        sync.Mutex
			conns     []*trackedConn
			replaced  atomic.Bool
			lateOpen  atomic.Int64
			wg        sync.WaitGroup
			got       = make(chan struct{}, workers*dialsEach)
			afterDial atomic.Int64
		)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range dialsEach {
					time.Sleep(200 * time.Microsecond) // spread the dials across the Replace
					c, err := g.Dial(ctx, "127.0.0.1", srv.port)
					if err != nil {
						if !errors.Is(err, ErrDenied) {
							t.Errorf("Dial: %v", err)
						}
						continue
					}
					tc := c.(*trackedConn)
					if replaced.Load() {
						afterDial.Add(1)
						if !tc.closed.Load() {
							lateOpen.Add(1)
						}
					}
					mu.Lock()
					conns = append(conns, tc)
					mu.Unlock()
					select {
					case got <- struct{}{}:
					default:
					}
				}
			}()
		}
		for range before { // connections are open before the narrowing
			<-got
		}
		if err := g.Replace(polBAllow, polBSpecial); err != nil {
			t.Fatal(err)
		}
		replaced.Store(true)
		mu.Lock()
		for i, c := range conns {
			if !c.closed.Load() {
				t.Errorf("round %d: connection %d to a denied peer open after Replace returned", round, i)
			}
		}
		mu.Unlock()
		wg.Wait()
		if n := lateOpen.Load(); n != 0 {
			t.Errorf("round %d: %d dials returning after Replace yielded an open connection", round, n)
		}
		mu.Lock()
		for i, c := range conns {
			if !c.closed.Load() {
				t.Errorf("round %d: connection %d open at the end", round, i)
			}
		}
		n := len(conns)
		mu.Unlock()
		if got := g.trackedLen(); got != 0 {
			t.Fatalf("round %d: tracked set %d", round, got)
		}
		if round == 0 {
			t.Logf("round 0: %d connections, %d returned after Replace", n, afterDial.Load())
		}
	}
}
