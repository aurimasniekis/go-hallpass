package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
)

// Pins from the PR #53 security review (F1 to F4a). Each fails with the mutant named in its comment.

// F1: the tombstone is monotonic. After v3 is handled, a late v2 event must not lower it: a channel that read v2
// would then register without a re-check and keep running under the old role. Asserted directly, not through the
// cursor (which would raise the tombstone again and hide the mutant "always store the incoming version").
func TestEnforcerLateOlderEventKeepsTombstone(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	var calls atomic.Int32
	e.recheck = func(_ context.Context, _ string, chans []LiveCheck) (*RecheckResult, error) {
		calls.Add(1)
		res := &RecheckResult{RoleVersion: 3}
		for _, c := range chans {
			res.Passed = append(res.Passed, c.ChannelID)
		}
		return res, nil
	}
	rec := newEndRec(time.Now)
	e.roleChanged("rol_x", 3, metrics.RecheckEvent, f.clk.Now())
	if _, ok := e.queue.pop(); !ok { // v3's pass ran
		t.Fatal("v3 not queued")
	}
	e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now()) // late, older
	if v := e.tombstone("rol_x"); v != 3 {
		t.Fatalf("tombstone lowered to %d by a late v2", v)
	}
	if e.queue.len() != 0 {
		t.Fatal("late v2 queued a pass")
	}
	// A channel that read v2 must still be re-checked by Register.
	must(t, e.Register(context.Background(), rec.synthetic(f, "chn_a", "rol_x", 2)))
	if calls.Load() != 1 {
		t.Fatalf("Register of a v2 channel after a late v2 event did not re-check (%d calls)", calls.Load())
	}
	if v := e.liveVersion("chn_a"); v != 3 {
		t.Fatalf("channel admitted at version %d, want 3", v)
	}
}

// F2: Register's second admission check. A grant revoked while Register re-checks leaves the channel refused.
// Mutant: second admitLocked removed.
func TestEnforcerRegisterAdmitsAgainAfterRecheck(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	rec := newEndRec(time.Now)
	l := rec.synthetic(f, "chn_a", "rol_x", 1)
	e.recheck = func(_ context.Context, _ string, chans []LiveCheck) (*RecheckResult, error) {
		e.grantEnded(l.GrantID, ReasonOperator, f.clk.Now()) // revoked while the check runs
		return &RecheckResult{RoleVersion: 2, Passed: []string{chans[0].ChannelID}}, nil
	}
	e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now())
	if err := e.Register(context.Background(), l); !errors.Is(err, ErrAccessEnded) {
		t.Fatalf("Register = %v, want ErrAccessEnded", err)
	}
	if e.Count() != 0 {
		t.Fatal("channel of a revoked grant registered")
	}
}

// F3: a change merged into a waiting entry keeps the earlier deadline (the basis of the 5 s bound).
// Mutant: push takes the later deadline.
func TestEnforcerMergedChangeKeepsEarlierDeadline(t *testing.T) {
	f := newFx(t)
	e := NewEnforcer(f.svc, nil, time.Hour)
	mono := newFakeMono()
	e.mono = mono
	first := mono.Now().Add(e.budget)
	e.roleChanged("rol_x", 2, metrics.RecheckEvent, f.clk.Now())
	mono.Advance(time.Second)
	e.roleChanged("rol_x", 3, metrics.RecheckEvent, f.clk.Now())
	if e.queue.len() != 1 {
		t.Fatalf("%d entries, want 1 (merged)", e.queue.len())
	}
	ent, ok := e.queue.pop()
	if !ok || !ent.deadline.Equal(first) {
		t.Fatalf("deadline %v, want the first change's %v", ent.deadline, first)
	}
}

// F4a: the batch transaction checks the role version on its own. A bump of only the role row (policy untouched)
// between two batches restarts the check. Mutant: the role version comparison in the batch removed.
func TestRecheckLiveBatchDetectsRoleMovedAlone(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	in := execIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	const n = RecheckBatch + 1
	checks := make([]LiveCheck, n)
	for i := range checks {
		checks[i] = liveCheck(reg, in)
		checks[i].ChannelID = fmt.Sprintf("chn_%04d", i)
	}
	var steps []int
	moved := false
	f.svc.recheckStep = func(s int) {
		steps = append(steps, s)
		if s == 1 && !moved {
			moved = true
			// Only the role version moves; the policy version stays.
			must(t, f.svc.s.W().Exec(f.ctx, `UPDATE server_roles SET version = version + 1 WHERE id = ?`, f.role.ID))
		}
	}
	t.Cleanup(func() { f.svc.recheckStep = nil })
	res, err := f.svc.RecheckLive(f.ctx, f.role.ID, checks)
	must(t, err)
	if want := []int{0, 1, 0, 1, 2}; !slices.Equal(steps, want) {
		t.Fatalf("steps %v, want a restart %v", steps, want)
	}
	if res.RoleVersion != f.roleVersion() || len(res.Passed) != n {
		t.Fatalf("version %d (role %d), passed %d", res.RoleVersion, f.roleVersion(), len(res.Passed))
	}
}
