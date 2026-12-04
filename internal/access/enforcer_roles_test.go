package access

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
)

// fakeMono is a manual monotonic clock with timers for pass deadlines.
type fakeMono struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at   time.Time
	f    func()
	done bool
}

func newFakeMono() *fakeMono { return &fakeMono{now: time.Unix(1_000_000, 0)} }

func (m *fakeMono) Now() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now
}

func (m *fakeMono) AfterFunc(d time.Duration, f func()) func() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := &fakeTimer{at: m.now.Add(d), f: f}
	if d <= 0 {
		t.done = true
		go f()
	} else {
		m.timers = append(m.timers, t)
	}
	return func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		was := !t.done
		t.done = true
		return was
	}
}

func (m *fakeMono) Advance(d time.Duration) {
	m.mu.Lock()
	m.now = m.now.Add(d)
	var due []func()
	for _, t := range m.timers {
		if !t.done && !t.at.After(m.now) {
			t.done = true
			due = append(due, t.f)
		}
	}
	m.mu.Unlock()
	for _, f := range due {
		f()
	}
}

// endRec records terminations with their role_changed detail and the fake monotonic time.
type endRec struct {
	mu   sync.Mutex
	ends map[string]endInfo
	now  func() time.Time
}

type endInfo struct {
	reason string
	detail RoleEnd
	isRole bool
	at     time.Time
}

func newEndRec(now func() time.Time) *endRec { return &endRec{ends: map[string]endInfo{}, now: now} }

func (r *endRec) attach(l *Live) *Live {
	l.Terminate = func(reason string) {
		d, ok := l.EndDetail()
		r.mu.Lock()
		defer r.mu.Unlock()
		if _, dup := r.ends[l.ChannelID]; dup {
			panic("terminated twice: " + l.ChannelID)
		}
		r.ends[l.ChannelID] = endInfo{reason: reason, detail: d, isRole: ok, at: r.now()}
	}
	return l
}

// synthetic is a live channel that exists only in the enforcer (for tests with a fake re-check).
func (r *endRec) synthetic(f *fx, id, roleID string, version int64) *Live {
	return r.attach(&Live{ChannelID: id, GrantID: "grt_" + id, KeyID: "key_" + id, ExpiresAt: f.clk.Now().Add(time.Hour),
		RoleID: roleID, RoleVersion: version, Settings: "fp"})
}

// real is the live channel of a registration, filled like the proxies fill it.
func (r *endRec) real(f *fx, reg *ChannelReg, in RegisterInput) *Live {
	l := &Live{ChannelID: reg.ChannelID, ConnectionID: in.ConnectionID, AgentID: in.AgentID, KeyID: in.KeyID, GrantID: reg.Grant.ID,
		ExpiresAt: reg.Grant.ExpiresAt}
	reg.FillLive(l, in)
	return r.attach(l)
}

func (r *endRec) get(id string) (endInfo, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.ends[id]
	return e, ok
}

func (r *endRec) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ends)
}

// wait polls (real time) until id ended.
func (r *endRec) wait(t *testing.T, id string, within time.Duration) endInfo {
	t.Helper()
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if e, ok := r.get(id); ok {
			return e
		}
	}
	t.Fatalf("channel %s not terminated within %s", id, within)
	return endInfo{}
}

// liveVersion is the RoleVersion the enforcer holds for a live channel (-1: not live).
func (e *Enforcer) liveVersion(id string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	if l, ok := e.byID[id]; ok {
		return l.RoleVersion
	}
	return -1
}

func (e *Enforcer) tombstone(roleID string) int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.roleTomb[roleID].version
}

func waitFor(t *testing.T, what string, within time.Duration, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out after %s waiting for %s", within, what)
}

func (f *fx) roleVersion() int64 {
	f.t.Helper()
	r, err := f.inv.GetRole(f.ctx, f.role.ID)
	must(f.t, err)
	return r.Version
}

// publishRoleChanged publishes role.changed as the inventory does after commit (T4).
func (f *fx) publishRoleChanged() {
	f.bus.Publish(eventbus.Event{Topic: eventbus.TopicRoleChanged, Key: f.role.ID, Payload: f.roleVersion()})
}

func startEnforcer(t *testing.T, e *Enforcer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

func startWorker(t *testing.T, e *Enforcer) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.rechecker(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
}

// ADR-0067 event path and bound: a role edit that removes what a live channel uses ends it with role_changed within
// EnforcementBound; a channel of the same role that the edit does not affect keeps running, now at the version the
// pass read; metrics count the pass and the latency.
func TestEnforcerRoleChangeEventPath(t *testing.T) {
	m := metrics.New()
	f := newFxWith(t, func(o *Options) { o.Metrics = m })
	g, conn := f.sshSetup()
	shell, exec := shellIn(f, g, conn), execIn(f, g, conn)
	regShell, err := f.svc.RegisterChannel(f.ctx, shell)
	must(t, err)
	regExec, err := f.svc.RegisterChannel(f.ctx, exec)
	must(t, err)
	e := NewEnforcer(f.svc, f.bus, time.Hour) // the tick never fires: only the event path
	rec := newEndRec(time.Now)
	must(t, e.Register(context.Background(), rec.real(f, regShell, shell)))
	must(t, e.Register(context.Background(), rec.real(f, regExec, exec)))
	startEnforcer(t, e)
	time.Sleep(20 * time.Millisecond) // subscribed

	start := time.Now()
	f.updateRole(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec, inventory.CapPTY, inventory.CapFileTransfer})})
	f.publishRoleChanged()
	end := rec.wait(t, regShell.ChannelID, EnforcementBound)
	if end.reason != ReasonRoleChanged || !end.isRole || end.detail.Detail != DetailCapabilityRemoved || end.detail.RoleID != f.role.ID ||
		end.detail.RoleVersion != f.roleVersion() {
		t.Fatalf("end %+v", end)
	}
	if d := end.at.Sub(start); d > EnforcementBound {
		t.Fatalf("terminated after %s (bound %s)", d, EnforcementBound)
	}
	waitFor(t, "exec channel at the new version", time.Second, func() bool { return e.liveVersion(regExec.ChannelID) == f.roleVersion() })
	if _, ok := rec.get(regExec.ChannelID); ok {
		t.Fatal("unaffected exec channel ended")
	}
	if v := val(t, m, "hallpass_enforcer_terminations_total", "reason", "role_changed"); v != 1 {
		t.Errorf("terminations = %v", v)
	}
	if v := val(t, m, "hallpass_enforcer_role_rechecks_total", "trigger", "event", "result", "ended"); v != 1 {
		t.Errorf("rechecks = %v", v)
	}
	if v := val(t, m, "hallpass_enforcer_latency_seconds"); v != 1 {
		t.Errorf("latency observations = %v", v)
	}
	if v := val(t, m, "hallpass_enforcer_role_recheck_queue"); v != 0 {
		t.Errorf("queue = %v", v)
	}
}

// ADR-0067 item 2: an identical re-save (which still bumps the version) and a cosmetic edit end nothing; the channel
// moves to the version the pass read.
func TestEnforcerIdenticalResaveEndsNothing(t *testing.T) {
	m := metrics.New()
	f := newFxWith(t, func(o *Options) { o.Metrics = m })
	g, conn := f.sshSetup()
	ins := []RegisterInput{shellIn(f, g, conn), execIn(f, g, conn), sftpIn(f, g, conn)}
	e := NewEnforcer(f.svc, f.bus, time.Hour)
	rec := newEndRec(time.Now)
	var ids []string
	for _, in := range ins {
		reg, err := f.svc.RegisterChannel(f.ctx, in)
		must(t, err)
		must(t, e.Register(context.Background(), rec.real(f, reg, in)))
		ids = append(ids, reg.ChannelID)
	}
	startEnforcer(t, e)
	time.Sleep(20 * time.Millisecond)
	for i, edit := range []inventory.RoleInput{{}, {Description: ptr("now with a description")}} {
		f.updateRole(edit)
		f.publishRoleChanged()
		v := f.roleVersion()
		for _, id := range ids {
			waitFor(t, "pass", 2*time.Second, func() bool { return e.liveVersion(id) == v })
		}
		if n := rec.count(); n != 0 {
			t.Fatalf("edit %d ended %d channels", i, n)
		}
	}
	if v := val(t, m, "hallpass_enforcer_role_rechecks_total", "trigger", "event", "result", "pass"); v != 2 {
		t.Errorf("passes = %v", v)
	}
}

// Lost events (ADR-0067 item 4): without the event, the role cursor finds the change within one tick and the channel
// ends within the bound.
func TestEnforcerRoleChangeLostEvent(t *testing.T) {
	m := metrics.New()
	f := newFxWith(t, func(o *Options) { o.Metrics = m })
	g, conn := f.sshSetup()
	in := shellIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	e := NewEnforcer(f.svc, nil, 50*time.Millisecond) // no bus: every event is lost
	rec := newEndRec(time.Now)
	must(t, e.Register(context.Background(), rec.real(f, reg, in)))
	startEnforcer(t, e)
	start := time.Now()
	f.updateRole(inventory.RoleInput{RemoteUser: ptr("deploy")})
	end := rec.wait(t, reg.ChannelID, EnforcementBound)
	if end.reason != ReasonRoleChanged || end.detail.Detail != DetailSettingsChanged || end.at.Sub(start) > EnforcementBound {
		t.Fatalf("end %+v after %s", end, end.at.Sub(start))
	}
	if v := val(t, m, "hallpass_enforcer_role_rechecks_total", "trigger", "reconcile", "result", "ended"); v != 1 {
		t.Errorf("rechecks = %v", v)
	}
}

// Item 8, an edit between RegisterChannel and Register: Register re-checks the channel itself, refuses it when the
// check fails and admits it (at the new version) when it passes. An edit whose event has not arrived yet is caught by
// the pass after Register.
func TestEnforcerRegisterRechecksChangedRole(t *testing.T) {
	m := metrics.New()
	f := newFxWith(t, func(o *Options) { o.Metrics = m })
	g, conn := f.sshSetup()
	e := NewEnforcer(f.svc, nil, time.Hour)
	rec := newEndRec(time.Now)

	exec := execIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, exec)
	must(t, err)
	f.updateRole(inventory.RoleInput{Description: ptr("cosmetic")})
	e.roleChanged(f.role.ID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now())
	must(t, e.Register(context.Background(), rec.real(f, reg, exec)))
	if v := e.liveVersion(reg.ChannelID); v != f.roleVersion() {
		t.Fatalf("admitted at version %d, want %d", v, f.roleVersion())
	}

	shell := shellIn(f, g, conn)
	reg2, err := f.svc.RegisterChannel(f.ctx, shell)
	must(t, err)
	f.updateRole(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec, inventory.CapPTY})})
	e.roleChanged(f.role.ID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now())
	if err := e.Register(context.Background(), rec.real(f, reg2, shell)); !errors.Is(err, ErrAccessEnded) {
		t.Fatalf("Register after shell was removed: %v", err)
	}
	if v := val(t, m, "hallpass_enforcer_role_rechecks_total", "trigger", "register", "result", "ended"); v != 1 {
		t.Errorf("register rechecks ended = %v", v)
	}
	if v := val(t, m, "hallpass_enforcer_role_rechecks_total", "trigger", "register", "result", "pass"); v != 1 {
		t.Errorf("register rechecks passed = %v", v)
	}

	// The event of an edit has not arrived when Register runs: the channel goes live and the pass ends it.
	f.updateRole(inventory.RoleInput{Capabilities: ptr(sshCaps)})
	e.roleChanged(f.role.ID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now())
	reg3, err := f.svc.RegisterChannel(f.ctx, shell)
	must(t, err)
	f.updateRole(inventory.RoleInput{RecordInput: ptr(true)})
	must(t, e.Register(context.Background(), rec.real(f, reg3, shell)))
	startWorker(t, e)
	e.roleChanged(f.role.ID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now())
	if end := rec.wait(t, reg3.ChannelID, EnforcementBound); end.detail.Detail != DetailSettingsChanged {
		t.Fatalf("end %+v", end)
	}
}

// Item 6, an edit between the tombstone and the pass's selection: the tombstone is recorded before the role is
// queued, so a channel registering in between re-checks itself and is not checked again by the pass.
func TestEnforcerRegisterBetweenTombstoneAndSelection(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	e := NewEnforcer(f.svc, nil, time.Hour)
	var calls atomic.Int32
	e.recheck = func(ctx context.Context, roleID string, chans []LiveCheck) (*RecheckResult, error) {
		calls.Add(1)
		return f.svc.RecheckLive(ctx, roleID, chans)
	}
	rec := newEndRec(time.Now)
	in := execIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in) // reads the old version
	must(t, err)
	f.updateRole(inventory.RoleInput{Description: ptr("cosmetic")})
	e.roleChanged(f.role.ID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now()) // tombstone, queued; no pass yet
	must(t, e.Register(context.Background(), rec.real(f, reg, in)))
	if calls.Load() != 1 {
		t.Fatalf("Register did not re-check (%d calls)", calls.Load())
	}
	startWorker(t, e)
	waitFor(t, "queue drained", time.Second, func() bool { return e.queue.len() == 0 })
	time.Sleep(20 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("the pass re-checked a channel Register had already checked (%d calls)", calls.Load())
	}
}

// Item 8: when the role changes again while Register re-checks, Register refuses instead of looping.
func TestEnforcerRegisterRefusesOnFurtherChange(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	e := NewEnforcer(f.svc, nil, time.Hour)
	in := execIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	f.updateRole(inventory.RoleInput{})
	e.roleChanged(f.role.ID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now())
	e.recheck = func(ctx context.Context, roleID string, chans []LiveCheck) (*RecheckResult, error) {
		res, err := f.svc.RecheckLive(ctx, roleID, chans)
		f.updateRole(inventory.RoleInput{}) // committed after the check read the role
		e.roleChanged(roleID, f.roleVersion(), metrics.RecheckEvent, f.clk.Now())
		return res, err
	}
	rec := newEndRec(time.Now)
	if err := e.Register(context.Background(), rec.real(f, reg, in)); !errors.Is(err, ErrAccessEnded) {
		t.Fatalf("Register = %v, want ErrAccessEnded", err)
	}
	if e.Count() != 0 {
		t.Fatal("channel registered")
	}
}

// Item 8: Register's re-check is bounded by the pass budget and fails closed.
func TestEnforcerRegisterRecheckBounded(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	mono := newFakeMono()
	e.mono = mono
	entered := make(chan struct{})
	e.recheck = func(ctx context.Context, _ string, _ []LiveCheck) (*RecheckResult, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	rec := newEndRec(mono.Now)
	e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now())
	errc := make(chan error, 1)
	go func() { errc <- e.Register(context.Background(), rec.synthetic(f, "chn_a", "rol_x", 1)) }()
	<-entered
	mono.Advance(RecheckBudget)
	select {
	case err := <-errc:
		if !errors.Is(err, ErrAccessEnded) {
			t.Fatalf("Register = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Register still waiting after its deadline")
	}
}

// Item 5: changes merge into one waiting entry per role. Many edits while a pass runs give exactly one follow-up
// pass; the worker drains every queued role after a single wake-up.
func TestEnforcerRecheckCoalescing(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	mono := newFakeMono()
	e.mono = mono
	rec := newEndRec(mono.Now)
	release := make(chan struct{})
	started := make(chan string, 100)
	var mu sync.Mutex
	calls := map[string]int{}
	e.recheck = func(ctx context.Context, roleID string, chans []LiveCheck) (*RecheckResult, error) {
		mu.Lock()
		calls[roleID]++
		n := calls[roleID]
		mu.Unlock()
		started <- roleID
		version := int64(22) // the newest version
		if roleID == "rol_a" && n == 1 {
			version = 2 // the first pass read v2; the edits that follow are committed after its step 1
			<-release
		}
		res := &RecheckResult{RoleVersion: version, Ended: map[string]string{}}
		for _, c := range chans {
			res.Passed = append(res.Passed, c.ChannelID)
		}
		return res, nil
	}
	for _, r := range []string{"rol_a", "rol_b", "rol_c", "rol_d"} {
		must(t, e.Register(context.Background(), rec.synthetic(f, "chn_"+r, r, 1)))
	}
	startWorker(t, e)
	e.roleChanged("rol_a", 2, metrics.RecheckEvent, f.clk.Now())
	if r := <-started; r != "rol_a" {
		t.Fatalf("first pass for %s", r)
	}
	// While rol_a's pass runs: 20 more edits of rol_a, and one each of three other roles (one wake-up pending).
	for v := int64(3); v < 23; v++ {
		e.roleChanged("rol_a", v, metrics.RecheckEvent, f.clk.Now())
	}
	for _, r := range []string{"rol_b", "rol_c", "rol_d"} {
		e.roleChanged(r, 2, metrics.RecheckEvent, f.clk.Now())
	}
	if n := e.queue.len(); n != 4 {
		t.Fatalf("queue holds %d entries, want 4 (one per role)", n)
	}
	close(release)
	waitFor(t, "every role checked", 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return calls["rol_a"] == 2 && calls["rol_b"] == 1 && calls["rol_c"] == 1 && calls["rol_d"] == 1
	})
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if calls["rol_a"] != 2 || e.queue.len() != 0 || e.liveVersion("chn_rol_a") != 22 {
		t.Fatalf("calls %v, queue %d, version %d", calls, e.queue.len(), e.liveVersion("chn_rol_a"))
	}
}

// Item 6: tombstones are monotonic. v3 delivered before v2 keeps the tombstone at v3 and queues no extra pass; a slow
// pass never lowers a channel's RoleVersion.
func TestEnforcerOutOfOrderRoleEvents(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	rec := newEndRec(time.Now)
	e.roleChanged("rol_x", 3, metrics.RecheckEvent, f.clk.Now())
	e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now())
	e.roleChanged("rol_x", 3, metrics.RecheckReconcile, f.clk.Now())
	if v := e.tombstone("rol_x"); v != 3 {
		t.Fatalf("tombstone %d, want 3", v)
	}
	ent, ok := e.queue.pop()
	if !ok || ent.trigger != metrics.RecheckEvent {
		t.Fatalf("entry %+v %v", ent, ok)
	}
	if _, ok := e.queue.pop(); ok {
		t.Fatal("the late v2 (or the cursor's v3) queued a second pass")
	}
	// A slow pass that read v3 finishes after a newer check raised the channel to v5.
	l := rec.synthetic(f, "chn_a", "rol_x", 5)
	must(t, e.Register(context.Background(), l))
	e.applyRecheck(ent, []LiveCheck{{ChannelID: "chn_a"}}, &RecheckResult{RoleVersion: 3, Passed: []string{"chn_a"}})
	if v := e.liveVersion("chn_a"); v != 5 {
		t.Fatalf("RoleVersion lowered to %d", v)
	}
}

// Item 7 (N1): k roles edited at once with a slow reader. The deadlines are anchored to the enqueue, so every affected
// channel ends within the bound of its change, however many roles are queued: the first pass at its deadline, the
// later ones at once without reading the database.
func TestEnforcerManyRolesSlowReaderWithinBound(t *testing.T) {
	m := metrics.New()
	f := newFxWith(t, func(o *Options) { o.Metrics = m })
	e := NewEnforcer(f.svc, nil, time.Hour)
	mono := newFakeMono()
	e.mono = mono
	rec := newEndRec(mono.Now)
	var calls atomic.Int32
	e.recheck = func(ctx context.Context, _ string, _ []LiveCheck) (*RecheckResult, error) {
		calls.Add(1)
		<-ctx.Done() // a reader that never answers in time
		return nil, ctx.Err()
	}
	const k = 8
	for i := range k {
		for j := range 3 {
			must(t, e.Register(context.Background(), rec.synthetic(f, fmt.Sprintf("chn_%d_%d", i, j), fmt.Sprintf("rol_%d", i), 1)))
		}
	}
	startWorker(t, e)
	changed := mono.Now()
	for i := range k {
		e.roleChanged(fmt.Sprintf("rol_%d", i), 2, metrics.RecheckEvent, f.clk.Now())
	}
	waitFor(t, "the first pass", time.Second, func() bool { return calls.Load() == 1 })
	mono.Advance(RecheckBudget)
	waitFor(t, "every channel ended", 2*time.Second, func() bool { return rec.count() == 3*k })
	for i := range k {
		for j := range 3 {
			end, _ := rec.get(fmt.Sprintf("chn_%d_%d", i, j))
			if end.reason != ReasonRoleChanged || end.detail.Detail != DetailCheckFailed {
				t.Fatalf("end %+v", end)
			}
			if d := end.at.Sub(changed); d > EnforcementBound {
				t.Fatalf("role %d ended %s after its change (bound %s)", i, d, EnforcementBound)
			}
		}
	}
	if c := calls.Load(); c != 1 {
		t.Fatalf("%d passes read the database; the late ones must end their channels without reading", c)
	}
	if v := val(t, m, "hallpass_enforcer_role_rechecks_total", "trigger", "event", "result", "error"); v != k {
		t.Errorf("error passes = %v, want %d", v, k)
	}
}

// Item 5: a slow pass runs on the worker, so it delays neither a grant revocation nor lockdown on the enforcer loop.
func TestEnforcerSlowPassDoesNotDelayRevocation(t *testing.T) {
	f := newFx(t)
	g := f.grant(time.Hour)
	in := execIn(f, g, f.conn())
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	e := NewEnforcer(f.svc, f.bus, time.Hour)
	e.mono = newFakeMono() // the slow pass never reaches its deadline
	rec := newEndRec(time.Now)
	release := make(chan struct{})
	defer close(release)
	busy := make(chan struct{})
	e.recheck = func(ctx context.Context, _ string, _ []LiveCheck) (*RecheckResult, error) {
		close(busy)
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil, errors.New("released")
	}
	real := rec.real(f, reg, in)
	must(t, e.Register(context.Background(), real))
	must(t, e.Register(context.Background(), rec.synthetic(f, "chn_slow", "rol_slow", 1)))
	must(t, e.Register(context.Background(), rec.synthetic(f, "chn_other", "rol_other", 1)))
	startEnforcer(t, e)
	time.Sleep(20 * time.Millisecond)
	f.bus.Publish(eventbus.Event{Topic: eventbus.TopicRoleChanged, Key: "rol_slow", Payload: int64(2)})
	<-busy

	start := time.Now()
	_, err = f.svc.RevokeGrant(f.ctx, f.approver, g.ID, "")
	must(t, err)
	if end := rec.wait(t, reg.ChannelID, time.Second); end.reason != ReasonOperator || end.at.Sub(start) > time.Second {
		t.Fatalf("revocation behind a slow pass: %+v after %s", end, end.at.Sub(start))
	}
	start = time.Now()
	must(t, f.svc.SetLockdown(f.ctx, admin, true))
	for _, id := range []string{"chn_slow", "chn_other"} {
		if end := rec.wait(t, id, time.Second); end.reason != ReasonLockdown || end.at.Sub(start) > time.Second {
			t.Fatalf("lockdown behind a slow pass: %+v", end)
		}
	}
}

// Item 13: errors fail closed. A failed check ends the channels it did not decide with check_failed and keeps the
// outcome of the batches that finished before the error; a deadline that passed before the worker took the entry
// ends the channels without reading the database.
func TestEnforcerRecheckFailsClosed(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	mono := newFakeMono()
	e.mono = mono
	rec := newEndRec(mono.Now)
	var calls atomic.Int32
	for _, id := range []string{"chn_1", "chn_2", "chn_3"} {
		must(t, e.Register(context.Background(), rec.synthetic(f, id, "rol_x", 1)))
	}
	e.roleChanged("rol_x", 7, metrics.RecheckEvent, f.clk.Now())
	ent, _ := e.queue.pop()
	checks := e.selectStale("rol_x", nil)
	e.recheck = func(context.Context, string, []LiveCheck) (*RecheckResult, error) {
		calls.Add(1)
		return &RecheckResult{RoleVersion: 7, Passed: []string{checks[0].ChannelID}, Ended: map[string]string{checks[1].ChannelID: DetailRepositoryNotCovered}},
			errors.New("reader failed")
	}
	e.pass(context.Background(), ent)
	waitFor(t, "two ends", time.Second, func() bool { return rec.count() == 2 })
	if v := e.liveVersion(checks[0].ChannelID); v != 7 {
		t.Fatalf("checked channel at version %d", v)
	}
	if end, _ := rec.get(checks[1].ChannelID); end.detail.Detail != DetailRepositoryNotCovered {
		t.Fatalf("end %+v", end)
	}
	if end, _ := rec.get(checks[2].ChannelID); end.detail.Detail != DetailCheckFailed {
		t.Fatalf("undecided channel %+v", end)
	}

	// The deadline passed while the entry waited.
	calls.Store(0)
	must(t, e.Register(context.Background(), rec.synthetic(f, "chn_4", "rol_y", 1)))
	e.roleChanged("rol_y", 2, metrics.RecheckEvent, f.clk.Now())
	mono.Advance(RecheckBudget)
	ent, _ = e.queue.pop()
	e.pass(context.Background(), ent)
	if end := rec.wait(t, "chn_4", time.Second); end.detail.Detail != DetailCheckFailed || calls.Load() != 0 {
		t.Fatalf("end %+v, %d reads", end, calls.Load())
	}
}

// With no live channel older than the change, a pass costs an in-memory lookup and no query (item 13).
func TestEnforcerPassWithoutChannelsReadsNothing(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	e.recheck = func(context.Context, string, []LiveCheck) (*RecheckResult, error) {
		t.Error("re-check called without channels")
		return nil, nil
	}
	rec := newEndRec(time.Now)
	must(t, e.Register(context.Background(), rec.synthetic(f, "chn_new", "rol_x", 5))) // already at the new version
	e.roleChanged("rol_x", 5, metrics.RecheckEvent, f.clk.Now())
	e.roleChanged("rol_y", 2, metrics.RecheckEvent, f.clk.Now())
	for ent, ok := e.queue.pop(); ok; ent, ok = e.queue.pop() {
		e.pass(context.Background(), ent)
	}
}

// Item 4: the role cursor pages with a compound (updated_at, id) keyset, so more roles changed at one timestamp than
// fit a page are all seen; a version already handled is not queued again.
func TestEnforcerRoleCursorPageBoundary(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	in := shellIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	e := NewEnforcer(f.svc, nil, time.Hour)
	e.rolePage = 2
	rec := newEndRec(time.Now)
	must(t, e.Register(context.Background(), rec.real(f, reg, in)))
	// Five more roles and the fixture role, all changed at one timestamp (the fake clock does not move).
	roles := []string{f.role.ID}
	for i := range 5 {
		r, err := f.inv.CreateRole(f.ctx, admin, f.srv.ID, roleInput(fmt.Sprintf("extra%d", i)))
		must(t, err)
		roles = append(roles, r.ID)
	}
	f.updateRole(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec})})
	must(t, e.reconcileRoles(f.ctx))
	for _, id := range roles {
		r, err := f.inv.GetRole(f.ctx, id)
		must(t, err)
		if v := e.tombstone(id); v != r.Version {
			t.Fatalf("role %s: tombstone %d, want %d", id, v, r.Version)
		}
	}
	if n := e.queue.len(); n != len(roles) {
		t.Fatalf("queued %d roles, want %d", n, len(roles))
	}
	for _, ok := e.queue.pop(); ok; _, ok = e.queue.pop() {
	}
	must(t, e.reconcileRoles(f.ctx)) // the overlap re-reads the same rows
	if n := e.queue.len(); n != 0 {
		t.Fatalf("handled versions queued again: %d", n)
	}
	startWorker(t, e)
	f.updateRole(inventory.RoleInput{RecordInput: ptr(true)})
	must(t, e.reconcileRoles(f.ctx))
	if end := rec.wait(t, reg.ChannelID, EnforcementBound); end.reason != ReasonRoleChanged {
		t.Fatalf("end %+v", end)
	}
}

// Item 4: after a backward clock step, a role edit is stamped before the cursor; the cursor is clamped to now, so the
// edit is still seen.
func TestEnforcerRoleCursorClockStep(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	in := shellIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	e := NewEnforcer(f.svc, nil, time.Hour)
	rec := newEndRec(time.Now)
	must(t, e.Register(context.Background(), rec.real(f, reg, in)))
	f.clk.Advance(time.Minute)
	f.updateRole(inventory.RoleInput{Description: ptr("advance the cursor")})
	must(t, e.reconcileRoles(f.ctx))
	for _, ok := e.queue.pop(); ok; _, ok = e.queue.pop() {
	}
	f.clk.Advance(-time.Hour) // the wall clock steps back
	f.updateRole(inventory.RoleInput{RemoteUser: ptr("deploy")})
	must(t, e.reconcileRoles(f.ctx))
	if v := e.tombstone(f.role.ID); v != f.roleVersion() {
		t.Fatalf("edit after the clock step not seen: tombstone %d, version %d", v, f.roleVersion())
	}
	ent, ok := e.queue.pop()
	if !ok {
		t.Fatal("not queued")
	}
	e.pass(context.Background(), ent)
	if end := rec.wait(t, reg.ChannelID, time.Second); end.detail.Detail != DetailSettingsChanged {
		t.Fatalf("end %+v", end)
	}
}

// Tombstones expire after 10 minutes, like the grant and key tombstones, but not while their role waits for a pass;
// channels without a RoleID are never selected.
func TestEnforcerRoleTombstones(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	rec := newEndRec(time.Now)
	l := rec.synthetic(f, "chn_norole", "", 0)
	must(t, e.Register(context.Background(), l))
	e.roleChanged("rol_a", 2, metrics.RecheckEvent, f.clk.Now())
	e.roleChanged("rol_b", 2, metrics.RecheckEvent, f.clk.Now())
	_, _ = e.queue.pop() // rol_a's pass ran
	f.clk.Advance(11 * time.Minute)
	e.expire(f.clk.Now())
	if e.tombstone("rol_a") != 0 || e.tombstone("rol_b") != 2 {
		t.Fatalf("tombstones a=%d b=%d", e.tombstone("rol_a"), e.tombstone("rol_b"))
	}
	if len(e.selectStale("", nil)) != 0 {
		t.Fatal("channel without a role selected")
	}
	e.Unregister("chn_norole")
	if len(e.byRole) != 0 || e.Count() != 0 {
		t.Fatal("index not cleaned up")
	}
}

// ADR-0067 item 8: a channel Register refuses because of a role edit carries the role, the version the re-check read
// and a detail (EndDetail), so the caller can attribute the refusal. Refusals that are not a role edit's doing carry none.
func TestEnforcerRegisterRefusalAttribution(t *testing.T) {
	passed := func(id string) *RecheckResult {
		return &RecheckResult{RoleVersion: 2, Passed: []string{id}, Ended: map[string]string{}}
	}
	for _, tc := range []struct {
		name    string
		recheck func(e *Enforcer) func(context.Context, string, []LiveCheck) (*RecheckResult, error)
		want    *RoleEnd // nil: no attribution
	}{
		{"capability removed", func(*Enforcer) func(context.Context, string, []LiveCheck) (*RecheckResult, error) {
			return func(_ context.Context, _ string, c []LiveCheck) (*RecheckResult, error) {
				return &RecheckResult{RoleVersion: 2, Ended: map[string]string{c[0].ChannelID: DetailCapabilityRemoved}}, nil
			}
		}, &RoleEnd{Detail: DetailCapabilityRemoved, RoleID: "rol_x", RoleVersion: 2}},
		{"check failed with an error", func(*Enforcer) func(context.Context, string, []LiveCheck) (*RecheckResult, error) {
			return func(context.Context, string, []LiveCheck) (*RecheckResult, error) { return nil, errors.New("db down") }
		}, &RoleEnd{Detail: DetailCheckFailed, RoleID: "rol_x"}},
		{"grant ended meanwhile", func(*Enforcer) func(context.Context, string, []LiveCheck) (*RecheckResult, error) {
			return func(_ context.Context, _ string, c []LiveCheck) (*RecheckResult, error) {
				return &RecheckResult{RoleVersion: 2, Ended: map[string]string{c[0].ChannelID: DetailAccessEnded}}, nil
			}
		}, nil},
		{"role changed again", func(e *Enforcer) func(context.Context, string, []LiveCheck) (*RecheckResult, error) {
			return func(_ context.Context, _ string, c []LiveCheck) (*RecheckResult, error) {
				e.roleChanged("rol_x", 5, metrics.RecheckEvent, time.Now())
				return passed(c[0].ChannelID), nil
			}
		}, &RoleEnd{Detail: DetailCheckFailed, RoleID: "rol_x", RoleVersion: 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFx(t)
			e := NewEnforcer(f.svc, nil, time.Hour)
			e.recheck = tc.recheck(e)
			e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now())
			l := newEndRec(time.Now).synthetic(f, "chn_a", "rol_x", 1)
			if err := e.Register(context.Background(), l); !errors.Is(err, ErrAccessEnded) {
				t.Fatalf("Register = %v, want ErrAccessEnded", err)
			}
			got, ok := l.EndDetail()
			if tc.want == nil {
				if ok {
					t.Fatalf("EndDetail = %+v, want none", got)
				}
				return
			}
			if !ok || got != *tc.want {
				t.Fatalf("EndDetail = %+v, %v; want %+v", got, ok, *tc.want)
			}
		})
	}
}

// A re-check that cannot finish within the budget refuses the channel with check_failed.
func TestEnforcerRegisterRefusalAttributionDeadline(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	mono := newFakeMono()
	e.mono = mono
	entered := make(chan struct{})
	e.recheck = func(ctx context.Context, _ string, _ []LiveCheck) (*RecheckResult, error) {
		close(entered)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now())
	l := newEndRec(mono.Now).synthetic(f, "chn_a", "rol_x", 1)
	errc := make(chan error, 1)
	go func() { errc <- e.Register(context.Background(), l) }()
	<-entered
	mono.Advance(RecheckBudget)
	if err := <-errc; !errors.Is(err, ErrAccessEnded) {
		t.Fatalf("Register = %v", err)
	}
	if got, ok := l.EndDetail(); !ok || got.Detail != DetailCheckFailed || got.RoleID != "rol_x" {
		t.Fatalf("EndDetail = %+v, %v", got, ok)
	}
}
