package access

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
	"github.com/aurimasniekis/go-hallpass/internal/store"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

// RecheckBudget is how long the re-check of a changed role's live channels may take, counted from when the change
// was enqueued, not from when its pass starts (ADR-0067 items 5, 7 and 10). Channels not checked by then are ended
// with DetailCheckFailed, so with any number of roles queued every affected channel ends within EnforcementBound.
const RecheckBudget = 2 * time.Second

// rolePage is the page size of the role safety-net query.
const rolePage = 1000

// errRecheckDeadline: the pass budget ran out before the check finished.
var errRecheckDeadline = errors.New("access: role re-check deadline passed")

// monoClock is the monotonic time source of pass deadlines; tests replace it with a fake.
type monoClock interface {
	Now() time.Time
	// AfterFunc calls f in its own goroutine after d; the returned func stops the timer.
	AfterFunc(d time.Duration, f func()) (stop func() bool)
}

type systemMono struct{}

func (systemMono) Now() time.Time { return time.Now() }

func (systemMono) AfterFunc(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }

// recheckEntry is a role waiting for a pass.
type recheckEntry struct {
	roleID  string
	trigger metrics.RecheckTrigger
	// deadline is fixed when the entry is created (enqueue time on the monotonic clock plus the budget); merging a
	// later change into a waiting entry keeps it.
	deadline time.Time
	// changedAt is when the (earliest merged) change happened on the wall clock: the role's updated_at from the
	// cursor, or when the event arrived. The enforcement latency counts from it when the pass does not read the role.
	changedAt time.Time
}

// recheckQueue is the coalescing queue of roles waiting for a pass: at most one waiting entry per role, so it never
// holds more entries than there are roles, plus a wake-up channel of size 1.
type recheckQueue struct {
	mu      sync.Mutex
	entries map[string]*recheckEntry
	wake    chan struct{}
	m       *metrics.Metrics
}

func newRecheckQueue(m *metrics.Metrics) *recheckQueue {
	return &recheckQueue{entries: map[string]*recheckEntry{}, wake: make(chan struct{}, 1), m: m}
}

// push adds a role or merges into its waiting entry (which keeps the earlier deadline), then wakes the worker.
func (q *recheckQueue) push(ent recheckEntry) {
	q.mu.Lock()
	if cur, ok := q.entries[ent.roleID]; ok {
		if ent.deadline.Before(cur.deadline) {
			cur.deadline = ent.deadline
		}
		if ent.changedAt.Before(cur.changedAt) {
			cur.changedAt = ent.changedAt
		}
	} else {
		q.entries[ent.roleID] = &ent
	}
	q.m.SetEnforcerRecheckQueue(len(q.entries))
	q.mu.Unlock()
	select {
	case q.wake <- struct{}{}:
	default: // a wake-up is pending; the worker drains the queue until it is empty
	}
}

// pop removes and returns the entry with the earliest deadline.
func (q *recheckQueue) pop() (recheckEntry, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var next *recheckEntry
	for _, ent := range q.entries {
		if next == nil || ent.deadline.Before(next.deadline) || (ent.deadline.Equal(next.deadline) && ent.roleID < next.roleID) {
			next = ent
		}
	}
	if next == nil {
		return recheckEntry{}, false
	}
	delete(q.entries, next.roleID)
	q.m.SetEnforcerRecheckQueue(len(q.entries))
	return *next, true
}

func (q *recheckQueue) waiting(roleID string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	_, ok := q.entries[roleID]
	return ok
}

func (q *recheckQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.entries)
}

// roleChanged handles a committed change of a role to version: under the mutex it raises the role's tombstone
// (monotonic: a late, older version never lowers it), and only then queues the role for a pass (ADR-0067 item 6). A
// version that is not newer than the tombstone was already queued. It never reads the database.
func (e *Enforcer) roleChanged(roleID string, version int64, trigger metrics.RecheckTrigger, changedAt time.Time) {
	e.mu.Lock()
	t, ok := e.roleTomb[roleID]
	newer := !ok || version > t.version
	var hooks []func()
	if newer {
		e.roleTomb[roleID] = roleTombstone{version: version, at: e.svc.opts.Clock.Now()}
		for _, l := range e.byRole[roleID] {
			if l.OnRoleChanged != nil {
				hooks = append(hooks, l.OnRoleChanged)
			}
		}
	}
	e.mu.Unlock()
	// The hooks run outside the mutex, after the tombstone: an API tunnel drops its cached profiles so its next request
	// reads the new role at once (ADR-0067 item 9).
	for _, h := range hooks {
		h()
	}
	if newer {
		e.queue.push(recheckEntry{roleID: roleID, trigger: trigger, deadline: e.mono.Now().Add(e.budget), changedAt: changedAt})
	}
}

// reconcileRoles is the role cursor (ADR-0067 item 4): every role changed since the last pass whose version is newer
// than the one the enforcer knows is queued, as for a lost role.changed event. It pages with the same compound keyset,
// overlap and clock-step clamp as the grant cursor.
func (e *Enforcer) reconcileRoles(ctx context.Context) error {
	q := e.svc.s.R()
	e.roleCursor = min(e.roleCursor, e.svc.Clock().Now().UnixMicro())
	afterAt, afterID := e.roleCursor-overlap.Microseconds(), ""
	for {
		rows, err := q.RolesChangedAfter(ctx, db.RolesChangedAfterParams{AfterAt: afterAt, AfterID: afterID, Lim: int64(e.rolePage)})
		if err != nil {
			return err
		}
		for _, r := range rows {
			e.roleChanged(r.ID, r.Version, metrics.RecheckReconcile, ts(r.UpdatedAt))
			e.roleCursor = max(e.roleCursor, r.UpdatedAt)
		}
		if len(rows) < e.rolePage {
			return nil
		}
		last := rows[len(rows)-1]
		afterAt, afterID = last.UpdatedAt, last.ID
	}
}

// rechecker is the single worker that runs role passes. After each wake-up it drains the queue until it is empty,
// earliest deadline first, so a wake-up merged into the size-1 channel is never lost.
func (e *Enforcer) rechecker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.queue.wake:
		}
		for ctx.Err() == nil {
			ent, ok := e.queue.pop()
			if !ok {
				break
			}
			e.pass(ctx, ent)
		}
	}
}

// pass re-checks the live channels of one changed role (ADR-0067 item 7). It selects, under the mutex, the role's
// channels older than the tombstone, checks them outside the mutex within the entry's deadline, and applies the
// result under the mutex. If the deadline already passed when the worker takes the entry, the selected channels are
// ended at once without reading the database.
func (e *Enforcer) pass(ctx context.Context, ent recheckEntry) {
	checks := e.selectStale(ent.roleID, nil)
	if len(checks) == 0 {
		return // nothing live is older than the change: no query
	}
	start := e.mono.Now()
	res, err := e.runRecheck(ctx, ent.deadline, ent.roleID, checks)
	if ctx.Err() != nil {
		return // shutting down: TerminateAll ends every channel
	}
	ended, failed, terms := e.applyRecheck(ent, checks, res)
	result := metrics.RecheckPass
	switch {
	case err != nil:
		result = metrics.RecheckError
	case ended > 0:
		result = metrics.RecheckEnded
	}
	e.m().EnforcerRoleRecheck(ent.trigger, result, e.mono.Now().Sub(start))
	if err != nil {
		e.log.Warn("role re-check failed; unchecked channels ended (fail closed)", slog.String("role_id", ent.roleID),
			slog.Int("channels", failed), obs.Err(err))
	}
	if ended+failed > 0 {
		e.log.Info("terminated channels after a role change", slog.String("role_id", ent.roleID), slog.Int("channels", ended+failed))
	}
	// Last: the channels are ended and the pass counted; the audit writes must not delay either.
	e.auditRoleEnds(ctx, terms)
}

// selectStale copies out, under the mutex, the live channels of roleID whose RoleVersion is older than the role's
// tombstone and that match (nil: all). The tombstone is always recorded before the role is queued, so a channel that
// registers in between is either selected here or re-checked by Register.
func (e *Enforcer) selectStale(roleID string, match func(*Live) bool) []LiveCheck {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.roleTomb[roleID]
	if !ok {
		return nil
	}
	var out []LiveCheck
	for _, l := range e.byRole[roleID] {
		if l.RoleVersion < t.version && (match == nil || match(l)) {
			out = append(out, LiveCheck{ChannelID: l.ChannelID, Input: l.Input, Settings: l.Settings})
		}
	}
	return out
}

type recheckOut struct {
	res *RecheckResult
	err error
}

// runRecheck runs e.recheck for roleID bounded by deadline (monotonic). The wait is bounded even if the check does
// not return: at the deadline its context is canceled and runRecheck returns errRecheckDeadline (with no result).
func (e *Enforcer) runRecheck(ctx context.Context, deadline time.Time, roleID string, checks []LiveCheck) (*RecheckResult, error) {
	now := e.mono.Now()
	if !now.Before(deadline) {
		return nil, errRecheckDeadline
	}
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := e.mono.AfterFunc(deadline.Sub(now), cancel)
	defer stop()
	out := make(chan recheckOut, 1)
	go func() {
		res, err := e.recheck(pctx, roleID, checks)
		out <- recheckOut{res, err}
	}()
	select {
	case o := <-out:
		if o.err == nil && pctx.Err() != nil {
			o.err = errRecheckDeadline // finished, but only after the deadline: do not trust it
			o.res = nil
		}
		return o.res, o.err
	case <-pctx.Done():
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errRecheckDeadline
	}
}

// applyRecheck ends, under the mutex, the selected channels that failed their check (with their detail) and those
// not decided (DetailCheckFailed, fail closed), and raises RoleVersion of those that passed to the version the pass
// read. Channels that left meanwhile are skipped. It returns how many were ended with a detail and how many as
// check_failed.
func (e *Enforcer) applyRecheck(ent recheckEntry, checks []LiveCheck, res *RecheckResult) (ended, failed int, terms []roleTermination) {
	if res == nil {
		res = &RecheckResult{}
	}
	// After an error, res holds only the batches that finished before it, each checked consistently against
	// res.RoleVersion: their channels keep their outcome, all others end as check_failed.
	passed := make(map[string]bool, len(res.Passed))
	for _, id := range res.Passed {
		passed[id] = true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.svc.opts.Clock.Now()
	changed := ent.changedAt
	if !res.RoleUpdatedAt.IsZero() && !res.RoleUpdatedAt.After(now) {
		changed = res.RoleUpdatedAt
	}
	for _, c := range checks {
		l, ok := e.byID[c.ChannelID]
		if !ok {
			continue
		}
		detail, isEnded := res.Ended[c.ChannelID]
		switch {
		case isEnded:
			ended++
		case passed[c.ChannelID]:
			l.RoleVersion = max(l.RoleVersion, res.RoleVersion) // never lowered by a slow pass
			continue
		default:
			detail = DetailCheckFailed
			failed++
		}
		re := &RoleEnd{Detail: detail, RoleID: ent.roleID, RoleVersion: res.RoleVersion}
		e.endLocked(l, ReasonRoleChanged, re, now.Sub(changed))
		terms = append(terms, roleTermination{ChannelID: c.ChannelID, RoleEnd: *re})
	}
	return ended, failed, terms
}

// roleTermination is a channel ended by a role pass, for the audit record.
type roleTermination struct {
	ChannelID string
	RoleEnd
}

// auditRoleEnds records `activity.terminated` (actor system) for each channel a role pass ended (ADR-0067 item 11), in
// short write transactions of at most RecheckBatch events. The channels are already terminated: a failure is logged,
// never retried into the enforcement path.
func (e *Enforcer) auditRoleEnds(ctx context.Context, terms []roleTermination) {
	ctx = context.WithoutCancel(ctx)
	for len(terms) > 0 {
		n := min(len(terms), RecheckBatch)
		batch := terms[:n]
		terms = terms[n:]
		err := e.svc.s.W().TxNamed(ctx, "access.role_end_audit", func(tx *store.Tx) error {
			for _, t := range batch {
				if _, err := e.svc.audit.Append(ctx, tx, audit.Event{Actor: audit.System, Action: "activity.terminated",
					Target:  audit.Target{Type: "channel", ID: t.ChannelID},
					Details: map[string]any{"reason": ReasonRoleChanged, "detail": t.Detail, "role_id": t.RoleID, "role_version": t.RoleVersion}}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			e.log.Error("recording role_changed terminations failed", slog.Int("channels", len(batch)), obs.Err(err))
		}
	}
}
