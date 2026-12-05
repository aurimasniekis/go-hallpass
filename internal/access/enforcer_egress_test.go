package access

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
)

// egressFx is an enforcer with an egress guard (no dials: only AllowedAddr is used) and synthetic live channels.
type egressFx struct {
	f   *fx
	e   *Enforcer
	g   *egress.Guard
	rec *endRec
	m   *metrics.Metrics
}

func newEgressFx(t *testing.T) *egressFx {
	t.Helper()
	m := metrics.New()
	f := newFxWith(t, func(o *Options) { o.Metrics = m })
	g, err := egress.New([]string{"10.0.0.0/8"}, nil, nil, time.Second)
	must(t, err)
	e := NewEnforcer(f.svc, nil, time.Hour)
	e.SetEgress(g)
	return &egressFx{f: f, e: e, g: g, rec: newEndRec(time.Now), m: m}
}

// live is a synthetic channel whose destination connection goes to upstream ("" for none, like an API tunnel channel).
func (x *egressFx) live(id, upstream string) *Live {
	l := x.rec.synthetic(x.f, id, "", 0)
	if upstream != "" {
		l.Upstream = netip.MustParseAddr(upstream)
	}
	return l
}

// narrow keeps only 10.1.0.0/16: 10.1.x.x stays allowed, the rest of 10/8 is denied.
func (x *egressFx) narrow(t *testing.T) {
	t.Helper()
	must(t, x.g.Replace([]string{"10.1.0.0/16"}, nil))
}

func (x *egressFx) isLive(id string) bool {
	x.e.mu.Lock()
	defer x.e.mu.Unlock()
	_, ok := x.e.byID[id]
	return ok
}

// assertEgressEnded waits for id's termination and checks its reason.
func (x *egressFx) assertEgressEnded(t *testing.T, id string) {
	t.Helper()
	if end := x.rec.wait(t, id, time.Second); end.reason != ReasonEgressChanged || end.isRole {
		t.Fatalf("%s ended with %+v, want %s", id, end, ReasonEgressChanged)
	}
	if x.isLive(id) {
		t.Fatalf("%s is still in the live set", id)
	}
}

func (x *egressFx) assertNotEnded(t *testing.T, id string) {
	t.Helper()
	if end, ok := x.rec.get(id); ok {
		t.Fatalf("%s ended: %+v", id, end)
	}
}

// ADR-0069 §3: Register refuses a channel whose upstream the egress policy denies (attributed with EgressRefused) and
// admits an allowed one and one without an upstream (API tunnel channels).
func TestEnforcerRegisterChecksUpstream(t *testing.T) {
	x := newEgressFx(t)
	ctx := context.Background()
	denied := x.live("chn_denied", "192.0.2.10")
	if err := x.e.Register(ctx, denied); !errors.Is(err, ErrAccessEnded) || !denied.EgressRefused() {
		t.Fatalf("denied upstream: err %v, egress refused %v", err, denied.EgressRefused())
	}
	special := x.live("chn_meta", "169.254.169.254") // a default-denied range never passes, whatever allow says
	if err := x.e.Register(ctx, special); !errors.Is(err, ErrAccessEnded) || !special.EgressRefused() {
		t.Fatalf("metadata upstream: err %v", err)
	}
	allowed, none := x.live("chn_ok", "10.2.3.4"), x.live("chn_api", "")
	must(t, x.e.Register(ctx, allowed))
	must(t, x.e.Register(ctx, none))
	if allowed.EgressRefused() || none.EgressRefused() || x.e.Count() != 2 {
		t.Fatalf("admitted channels: count %d", x.e.Count())
	}
	// A refusal for another reason is not attributed to the egress policy.
	expired := x.live("chn_expired", "192.0.2.10")
	expired.ExpiresAt = x.f.clk.Now()
	if err := x.e.Register(ctx, expired); !errors.Is(err, ErrAccessEnded) || expired.EgressRefused() {
		t.Fatalf("expired channel: err %v, egress refused %v", err, expired.EgressRefused())
	}
	// Without an egress policy nothing is checked.
	plain := NewEnforcer(x.f.svc, nil, time.Hour)
	must(t, plain.Register(ctx, x.live("chn_plain", "192.0.2.10")))
	if n := plain.EgressChanged(ctx, time.Time{}); n != 0 {
		t.Fatalf("sweep without a policy ended %d", n)
	}
}

// ADR-0069 §3, decision a: after a narrowing the sweep ends exactly the live channels whose upstream is now denied, with
// egress_changed, counted and audited without addresses; a channel to a still-allowed destination and an API tunnel
// channel keep running; a widening and a second sweep end nothing.
func TestEnforcerEgressChangedSweep(t *testing.T) {
	x := newEgressFx(t)
	ctx := context.Background()
	for id, up := range map[string]string{"chn_gone": "10.2.0.1", "chn_gone6": "10.200.0.1", "chn_stays": "10.1.2.3", "chn_api": ""} {
		must(t, x.e.Register(ctx, x.live(id, up)))
	}
	// A widening ends nothing.
	must(t, x.g.Replace([]string{"10.0.0.0/8", "192.0.2.0/24"}, nil))
	if n := x.e.EgressChanged(ctx, time.Now()); n != 0 {
		t.Fatalf("widening ended %d channels", n)
	}
	x.narrow(t)
	if n := x.e.EgressChanged(ctx, time.Now()); n != 2 {
		t.Fatalf("sweep ended %d channels, want 2", n)
	}
	x.assertEgressEnded(t, "chn_gone")
	x.assertEgressEnded(t, "chn_gone6")
	x.assertNotEnded(t, "chn_stays")
	x.assertNotEnded(t, "chn_api")
	if n := x.e.EgressChanged(ctx, time.Now()); n != 0 || x.e.Count() != 2 {
		t.Fatalf("second sweep ended %d, %d live", n, x.e.Count())
	}
	if v := val(t, x.m, "hallpass_enforcer_terminations_total", "reason", "egress_changed"); v != 2 {
		t.Errorf("terminations{egress_changed} = %v", v)
	}
	if v := val(t, x.m, "hallpass_enforcer_latency_seconds"); v != 2 {
		t.Errorf("latency observations = %v", v)
	}
	rows, err := x.f.s.ReadDB().QueryContext(ctx, `SELECT actor_type, target_type, target_id, details_json FROM audit_events
		WHERE action = 'activity.terminated' ORDER BY seq`)
	must(t, err)
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var actor, typ, id, details string
		must(t, rows.Scan(&actor, &typ, &id, &details))
		if actor != "system" || typ != "channel" {
			t.Errorf("audit event %s/%s for %s", actor, typ, id)
		}
		got[id] = details
	}
	must(t, rows.Err())
	if len(got) != 2 || got["chn_gone"] != `{"reason":"egress_changed"}` || got["chn_gone6"] != `{"reason":"egress_changed"}` {
		t.Fatalf("audit events: %v", got)
	}
}

// signalled waits for a hook signal, bounded so that a broken ordering fails the test instead of hanging it.
func signalled(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Errorf("no %s within 5s", what)
	}
}

// The enforcer's test hook, set before any goroutine runs.
func (x *egressFx) onStage(f func(enfStage)) { x.e.hook = f }

// ADR-0069 T4, deterministic interleavings of Register with the swap and the sweep. In every order, no channel to a
// denied upstream stays live: it is either refused by Register or ended by the sweep, and never both.
func TestEnforcerEgressRegisterInterleavings(t *testing.T) {
	ctx := context.Background()

	// 1. Register passed its check under the old policy and holds the mutex; the swap lands now and the sweep starts and
	// waits for the mutex. The sweep must see the channel Register is adding.
	t.Run("swap after the check, sweep waits for the mutex", func(t *testing.T) {
		x := newEgressFx(t)
		sweepDone := make(chan int, 1)
		x.onStage(func(s enfStage) {
			switch s {
			case stageRegisterAdmit:
				x.narrow(t)
				started := make(chan struct{})
				x.onStage(func(s enfStage) {
					if s == stageSweepStart {
						close(started)
					}
				})
				go func() { sweepDone <- x.e.EgressChanged(ctx, time.Now()) }()
				signalled(t, started, "sweep start") // the sweep is about to take the mutex Register holds
			}
		})
		l := x.live("chn_race", "10.2.0.1")
		must(t, x.e.Register(ctx, l)) // admitted under the old policy
		var n int
		select {
		case n = <-sweepDone:
		case <-time.After(5 * time.Second):
			t.Fatal("sweep did not finish")
		}
		if n != 1 {
			t.Fatalf("sweep ended %d channels, want the one Register added", n)
		}
		x.assertEgressEnded(t, "chn_race")
		if l.EgressRefused() {
			t.Fatal("channel both admitted and marked refused")
		}
	})

	// 2. The swap and the whole sweep happen after Register entered but before it takes the mutex: the sweep finds
	// nothing, and Register's own check sees the new policy.
	t.Run("swap and sweep before Register takes the mutex", func(t *testing.T) {
		x := newEgressFx(t)
		var swept int
		x.onStage(func(s enfStage) {
			if s == stageRegisterStart {
				x.onStage(nil)
				x.narrow(t)
				swept = x.e.EgressChanged(ctx, time.Now())
			}
		})
		l := x.live("chn_late", "10.2.0.1")
		if err := x.e.Register(ctx, l); !errors.Is(err, ErrAccessEnded) || !l.EgressRefused() {
			t.Fatalf("register after the swap: err %v, egress refused %v", err, l.EgressRefused())
		}
		if swept != 0 || x.e.Count() != 0 {
			t.Fatalf("swept %d, live %d", swept, x.e.Count())
		}
		x.assertNotEnded(t, "chn_late") // refused, never terminated
	})

	// 3. The sweep holds the mutex (after the swap) while Register arrives and waits for it: Register then checks
	// against the new policy and refuses.
	t.Run("Register waits for the sweep's mutex", func(t *testing.T) {
		x := newEgressFx(t)
		l := x.live("chn_wait", "10.2.0.1")
		regErr := make(chan error, 1)
		x.narrow(t)
		x.onStage(func(s enfStage) {
			if s == stageSweepLocked {
				entered := make(chan struct{})
				x.onStage(func(s enfStage) {
					if s == stageRegisterStart {
						close(entered)
					}
				})
				go func() { regErr <- x.e.Register(ctx, l) }()
				signalled(t, entered, "Register start") // Register is about to take the mutex the sweep holds
			}
		})
		if n := x.e.EgressChanged(ctx, time.Now()); n != 0 {
			t.Fatalf("sweep ended %d", n)
		}
		var err error
		select {
		case err = <-regErr:
		case <-time.After(5 * time.Second):
			t.Fatal("Register did not finish")
		}
		if !errors.Is(err, ErrAccessEnded) || !l.EgressRefused() {
			t.Fatalf("register during the sweep: err %v, egress refused %v", err, l.EgressRefused())
		}
		if x.e.Count() != 0 {
			t.Fatalf("live %d", x.e.Count())
		}
	})

	// 4. A channel whose role changed re-checks outside the mutex (ADR-0067 item 8). The swap and the whole sweep land
	// during that re-check: Register's second admission under the mutex sees the new policy and refuses.
	t.Run("swap and sweep during Register's role re-check", func(t *testing.T) {
		x := newEgressFx(t)
		x.e.roleTomb["rol_x"] = roleTombstone{version: 2, at: x.f.clk.Now()}
		var swept int
		x.e.recheck = func(_ context.Context, _ string, chans []LiveCheck) (*RecheckResult, error) {
			x.narrow(t)
			swept = x.e.EgressChanged(ctx, time.Now())
			return &RecheckResult{RoleVersion: 2, Passed: []string{chans[0].ChannelID}}, nil
		}
		l := x.rec.synthetic(x.f, "chn_role", "rol_x", 1)
		l.Upstream = netip.MustParseAddr("10.2.0.1")
		if err := x.e.Register(ctx, l); !errors.Is(err, ErrAccessEnded) || !l.EgressRefused() {
			t.Fatalf("register after a re-check that raced the swap: err %v, egress refused %v", err, l.EgressRefused())
		}
		if swept != 0 || x.e.Count() != 0 {
			t.Fatalf("swept %d, live %d", swept, x.e.Count())
		}
	})

	// 5. A channel to a still-allowed destination in the same race is admitted and survives the sweep.
	t.Run("allowed upstream survives the race", func(t *testing.T) {
		x := newEgressFx(t)
		sweepDone := make(chan int, 1)
		x.onStage(func(s enfStage) {
			if s == stageRegisterAdmit {
				x.onStage(nil)
				x.narrow(t)
				go func() { sweepDone <- x.e.EgressChanged(ctx, time.Now()) }()
			}
		})
		must(t, x.e.Register(ctx, x.live("chn_kept", "10.1.0.9")))
		if n := <-sweepDone; n != 0 || !x.isLive("chn_kept") {
			t.Fatalf("sweep ended %d; kept live %v", n, x.isLive("chn_kept"))
		}
	})
}

// Stress complement to the deterministic cases: many Registers race a narrowing; once Replace and the sweep have
// returned, no live channel has a denied upstream, and every channel to a denied upstream was refused or ended exactly
// once (endRec panics on a second termination).
func TestEnforcerEgressRegisterStress(t *testing.T) {
	x := newEgressFx(t)
	ctx := context.Background()
	const n = 400
	lives := make([]*Live, n)
	for i := range lives {
		up := fmt.Sprintf("10.%d.0.%d", 1+i%2, 1+i%250) // half stay allowed (10.1/16), half are denied (10.2/16)
		lives[i] = x.live(fmt.Sprintf("chn_%03d", i), up)
	}
	errs := make([]error, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range lives {
		wg.Go(func() {
			<-start
			errs[i] = x.e.Register(ctx, lives[i])
		})
	}
	close(start)
	x.narrow(t)
	x.e.EgressChanged(ctx, time.Now())
	wg.Wait()
	// Registers that ran after the sweep were checked against the new policy; nothing denied may be live now.
	x.e.mu.Lock()
	for id, l := range x.e.byID {
		if x.g.AllowedAddr(l.Upstream) != nil {
			t.Errorf("%s is live with a denied upstream", id)
		}
	}
	x.e.mu.Unlock()
	for i, l := range lives {
		denied := x.g.AllowedAddr(l.Upstream) != nil
		switch {
		case !denied && errs[i] != nil:
			t.Errorf("%s (allowed) refused: %v", l.ChannelID, errs[i])
		case denied && errs[i] == nil:
			x.assertEgressEnded(t, l.ChannelID)
		case denied && !l.EgressRefused():
			t.Errorf("%s refused without the egress attribution: %v", l.ChannelID, errs[i])
		}
	}
}
