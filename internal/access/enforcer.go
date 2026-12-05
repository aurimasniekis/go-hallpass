package access

import (
	"context"
	"database/sql"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

// EnforcementBound is the documented maximum delay between access ending and termination of affected channels
// (HP-GRT-008, ADR-0018).
const EnforcementBound = 5 * time.Second

// Live is a registered, running destination channel.
type Live struct {
	ChannelID     string
	ConnectionID  string
	AgentID       string
	KeyID         string
	GrantID       string
	CredentialRef string
	ExpiresAt     time.Time
	// Terminate ends the channel; it must return promptly (run any blocking work in its own goroutine) and be
	// idempotent. reason is one of the Reason* constants. For ReasonRoleChanged, EndDetail tells why.
	Terminate func(reason string)
	// OnRoleChanged, when set, is called (outside the enforcer mutex, promptly) when a newer version of the channel's
	// role is known, before its re-check pass. The API proxy drops its cached access profiles in it.
	OnRoleChanged func()

	// RoleID and RoleVersion are the channel's role and the server_roles.version read when it was registered;
	// Input is the RegisterInput it was registered with and Settings the fingerprint of the role settings it runs under
	// (ADR-0067 item 2). ChannelReg.FillLive sets all four. After Register the enforcer owns RoleVersion: it raises it
	// when the channel passes a re-check. A channel with an empty RoleID is not re-checked on role changes.
	RoleID      string
	RoleVersion int64
	Input       RegisterInput
	Settings    string

	// Upstream is the peer address of the channel's destination connection (ADR-0069 §3), set by sshproxy for shell,
	// exec, git and LFS channels (an LFS channel's SSH connection to the git host). Register refuses a channel whose
	// Upstream the egress policy denies, and a narrowing reload ends it with ReasonEgressChanged. The zero value (API
	// tunnel channels, whose upstream changes per request) is never checked.
	Upstream netip.Addr

	once          sync.Once
	roleEnd       atomic.Pointer[RoleEnd]
	egressRefused atomic.Bool
}

// EgressRefused reports whether Register refused the channel because the egress policy denies its Upstream (the policy
// was narrowed while the channel was opening). It is set before Register returns.
func (l *Live) EgressRefused() bool { return l.egressRefused.Load() }

// EgressPolicy is the current egress policy as the enforcer sees it: *egress.Guard, which loads its policy atomically
// on every call.
type EgressPolicy interface {
	AllowedAddr(ip netip.Addr) error
}

// RoleEnd describes a channel ended with ReasonRoleChanged (ADR-0067 item 11).
type RoleEnd struct {
	Detail string // one of the Detail* constants
	RoleID string
	// RoleVersion is the role version the re-check read (0 when the channel was ended without reading it).
	RoleVersion int64
}

// EndDetail returns why the channel ended with ReasonRoleChanged; ok is false for any other end. It is set before
// Terminate runs.
func (l *Live) EndDetail() (RoleEnd, bool) {
	if d := l.roleEnd.Load(); d != nil {
		return *d, true
	}
	return RoleEnd{}, false
}

// noteRoleRefusal records on l why Register refused it because of a role edit during open, so the caller can attribute
// the refusal (EndDetail): the check's detail, or check_failed when it did not finish or did not name one. A refusal
// the check blames on the grant (DetailAccessEnded: grant ended, expired, lockdown, ...) is not a role edit's doing and
// is left unattributed.
func (l *Live) noteRoleRefusal(res *RecheckResult, err error) {
	re := &RoleEnd{Detail: DetailCheckFailed, RoleID: l.RoleID}
	if res != nil {
		re.RoleVersion = res.RoleVersion
		if d, ok := res.Ended[l.ChannelID]; ok && err == nil && d != "" {
			if d == DetailAccessEnded {
				return
			}
			re.Detail = d
		}
	}
	l.roleEnd.Store(re)
}

func (l *Live) kill(reason string) { l.end(reason, nil) }

func (l *Live) end(reason string, re *RoleEnd) {
	l.once.Do(func() {
		if re != nil {
			l.roleEnd.Store(re)
		}
		go l.Terminate(reason)
	})
}

// Enforcer terminates live channels when their grant ends, their key or credential is revoked, or lockdown starts.
// Inputs: in-process events (fast path), a ticker over grant expiries, and a periodic database reconciliation of
// grants, keys and credentials changed since the last pass (safety net for lost events).
type Enforcer struct {
	svc  *Service
	bus  *eventbus.Bus
	tick time.Duration
	log  *slog.Logger

	mu      sync.Mutex
	byID    map[string]*Live
	byRole  map[string]map[string]*Live // role ID → channel ID → live channel (channels with a RoleID)
	ended   map[string]endedGrant       // recently ended grants → reason (guards registration races)
	revKeys map[string]time.Time
	revCred map[string]time.Time
	// roleTomb is the newest version of each recently changed role the enforcer knows of (ADR-0067 items 6 and 8).
	roleTomb map[string]roleTombstone

	grantCursor, keyCursor, credCursor, roleCursor int64
	rolePage                                       int

	// Role re-checks (ADR-0067 item 5): the loop only enqueues; one worker runs the passes.
	queue   *recheckQueue
	mono    monoClock     // pass deadlines
	budget  time.Duration // pass budget, counted from the enqueue
	recheck func(ctx context.Context, roleID string, chans []LiveCheck) (*RecheckResult, error)

	// egress is the destination egress policy (ADR-0069 §3): Register checks Live.Upstream against it under mu, and
	// EgressChanged sweeps under mu. Nil: upstreams are not checked.
	egress EgressPolicy

	hook func(s enfStage) // test hook; nil in production
}

// enfStage names the points where the enforcer's test hook runs (deterministic interleaving tests, ADR-0069 T4).
type enfStage int

const (
	stageRegisterStart enfStage = iota // Register entered, before it takes mu
	stageRegisterAdmit                 // Register holds mu, every admission check passed, before the channel is added
	stageSweepStart                    // EgressChanged entered, before it takes mu
	stageSweepLocked                   // EgressChanged holds mu, before it reads the live set
)

func (e *Enforcer) at(s enfStage) {
	if e.hook != nil {
		e.hook(s)
	}
}

// SetEgress sets the egress policy that Register checks upstreams against and EgressChanged sweeps with. Call it once,
// before Run and before the first Register.
func (e *Enforcer) SetEgress(p EgressPolicy) { e.egress = p }

type roleTombstone struct {
	version int64
	at      time.Time
}

type endedGrant struct {
	reason string
	at     time.Time
}

// NewEnforcer returns an enforcer ticking every tick (≤ 1s recommended).
func NewEnforcer(svc *Service, bus *eventbus.Bus, tick time.Duration) *Enforcer {
	if tick <= 0 {
		tick = time.Second
	}
	now := svc.opts.Clock.Now().UnixMicro()
	e := &Enforcer{
		svc: svc, bus: bus, tick: tick, log: obs.Component(svc.opts.Logger, "enforcer"),
		byID: map[string]*Live{}, byRole: map[string]map[string]*Live{}, ended: map[string]endedGrant{},
		revKeys: map[string]time.Time{}, revCred: map[string]time.Time{}, roleTomb: map[string]roleTombstone{},
		grantCursor: now, keyCursor: now, credCursor: now, roleCursor: now, rolePage: rolePage,
		mono: systemMono{}, budget: RecheckBudget, recheck: svc.RecheckLive,
	}
	e.queue = newRecheckQueue(e.m())
	return e
}

// Register adds a live channel. It fails with ErrAccessEnded if the grant already ended, its expiry passed, or
// its key or credential was revoked after RegisterChannel's transaction (closing the revocation race, PLAN §5.6).
//
// If the channel's role changed after RegisterChannel read it (a role tombstone newer than l.RoleVersion), Register
// first runs the channel's check again (RecheckLive for this channel, outside the mutex, bounded by the pass budget)
// and refuses the channel with ErrAccessEnded if the check fails, cannot finish in time, or the role changed once more
// meanwhile (ADR-0067 item 8). Register can therefore wait up to RecheckBudget; canceling ctx ends the wait and
// refuses the channel.
//
// Register also refuses, with ErrAccessEnded and EgressRefused set, a channel whose Upstream the current egress policy
// denies (ADR-0069 §3). The check runs under the enforcer mutex, and EgressChanged runs under the same mutex after a
// reload swapped the policy, so a channel registering concurrently with a narrowing is either in the set the sweep
// reads (and ended by it) or checked against the new policy (and refused).
func (e *Enforcer) Register(ctx context.Context, l *Live) error {
	e.at(stageRegisterStart)
	e.mu.Lock()
	if err := e.admitLocked(l); err != nil {
		e.mu.Unlock()
		return err
	}
	if !e.roleStaleLocked(l) {
		e.at(stageRegisterAdmit)
		e.addLocked(l)
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()

	start := e.mono.Now()
	res, err := e.runRecheck(ctx, start.Add(e.budget), l.RoleID, []LiveCheck{{ChannelID: l.ChannelID, Input: l.Input, Settings: l.Settings}})
	passed := false
	if res != nil {
		for _, id := range res.Passed {
			passed = passed || id == l.ChannelID
		}
	}
	result := metrics.RecheckPass
	switch {
	case err != nil:
		result = metrics.RecheckError
	case !passed:
		result = metrics.RecheckEnded
	}
	e.m().EnforcerRoleRecheck(metrics.RecheckRegister, result, e.mono.Now().Sub(start))
	if err != nil || !passed {
		e.log.Info("channel refused: its role changed during registration", slog.String("role_id", l.RoleID), obs.Err(err))
		l.noteRoleRefusal(res, err)
		return ErrAccessEnded
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.admitLocked(l); err != nil {
		return err
	}
	l.RoleVersion = max(l.RoleVersion, res.RoleVersion)
	if e.roleStaleLocked(l) {
		l.roleEnd.Store(&RoleEnd{Detail: DetailCheckFailed, RoleID: l.RoleID, RoleVersion: e.roleTomb[l.RoleID].version})
		return ErrAccessEnded // the role changed again: refuse rather than loop
	}
	e.at(stageRegisterAdmit)
	e.addLocked(l)
	return nil
}

// admitLocked makes Register's in-memory checks: ended grant, revoked key or credential, expiry, and the egress policy
// for the channel's upstream.
func (e *Enforcer) admitLocked(l *Live) error {
	if _, ok := e.ended[l.GrantID]; ok {
		return ErrAccessEnded
	}
	if _, ok := e.revKeys[l.KeyID]; ok {
		return ErrAccessEnded
	}
	if _, ok := e.revCred[l.CredentialRef]; ok && l.CredentialRef != "" {
		return ErrAccessEnded
	}
	if !e.svc.opts.Clock.Now().Before(l.ExpiresAt) {
		return ErrAccessEnded
	}
	if e.egressDeniedLocked(l) {
		l.egressRefused.Store(true)
		return ErrAccessEnded
	}
	return nil
}

// egressDeniedLocked reports whether the current egress policy denies l's upstream. A channel without an upstream (API
// tunnel channels) is never denied here.
func (e *Enforcer) egressDeniedLocked(l *Live) bool {
	return e.egress != nil && l.Upstream.IsValid() && e.egress.AllowedAddr(l.Upstream) != nil
}

// roleStaleLocked reports whether l's role changed after the version l was checked against.
func (e *Enforcer) roleStaleLocked(l *Live) bool {
	if l.RoleID == "" {
		return false
	}
	t, ok := e.roleTomb[l.RoleID]
	return ok && t.version > l.RoleVersion
}

func (e *Enforcer) addLocked(l *Live) {
	e.byID[l.ChannelID] = l
	if l.RoleID != "" {
		m := e.byRole[l.RoleID]
		if m == nil {
			m = map[string]*Live{}
			e.byRole[l.RoleID] = m
		}
		m[l.ChannelID] = l
	}
}

func (e *Enforcer) removeLocked(l *Live) {
	delete(e.byID, l.ChannelID)
	if m := e.byRole[l.RoleID]; m != nil && m[l.ChannelID] == l {
		delete(m, l.ChannelID)
		if len(m) == 0 {
			delete(e.byRole, l.RoleID)
		}
	}
}

// Unregister removes a channel (on normal close).
func (e *Enforcer) Unregister(channelID string) {
	e.mu.Lock()
	if l, ok := e.byID[channelID]; ok {
		e.removeLocked(l)
	}
	e.mu.Unlock()
}

// Count returns the number of live channels.
func (e *Enforcer) Count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.byID)
}

// TerminateAll ends every live channel (shutdown).
func (e *Enforcer) TerminateAll(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, l := range e.byID {
		l.kill(reason)
		e.m().EnforcerTerminated(metrics.EndReason(reason))
		e.removeLocked(l)
	}
}

func (e *Enforcer) m() *metrics.Metrics { return e.svc.opts.Metrics }

// endedNow is the access end time for terminations detected at the moment access ended.
func (e *Enforcer) endedNow() func(*Live) time.Time {
	now := e.svc.opts.Clock.Now()
	return func(*Live) time.Time { return now }
}

func endedAt(t time.Time) func(*Live) time.Time { return func(*Live) time.Time { return t } }

// Terminate ends one live channel (operator action); it reports whether the channel was live in this process.
func (e *Enforcer) Terminate(channelID, reason string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.terminateWhere(reason, e.endedNow(), func(l *Live) bool { return l.ChannelID == channelID }) > 0
}

// terminateWhere kills matching live channels. ended returns when access ended for a channel; the delay until
// termination is the enforcement latency (HP-GRT-008, bound EnforcementBound).
func (e *Enforcer) terminateWhere(reason string, ended func(*Live) time.Time, match func(*Live) bool) int {
	n := 0
	now := e.svc.opts.Clock.Now()
	for _, l := range e.byID {
		if match(l) {
			e.endLocked(l, reason, nil, now.Sub(ended(l)))
			n++
		}
	}
	return n
}

// endLocked kills one live channel and removes it from the index; latency is the enforcement latency.
func (e *Enforcer) endLocked(l *Live, reason string, re *RoleEnd, latency time.Duration) {
	l.end(reason, re)
	e.removeLocked(l)
	e.m().EnforcerTerminated(metrics.EndReason(reason))
	e.m().EnforcementLatency(latency)
}

// grantEnded handles a grant that is no longer active.
// at is when the grant ended (zero: now).
func (e *Enforcer) grantEnded(grantID, reason string, at time.Time) {
	if reason == "" {
		reason = ReasonExpired
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.svc.opts.Clock.Now()
	e.ended[grantID] = endedGrant{reason: reason, at: now}
	ended := endedAt(now)
	if !at.IsZero() && !at.After(now) {
		ended = endedAt(at)
	}
	if n := e.terminateWhere(reason, ended, func(l *Live) bool { return l.GrantID == grantID }); n > 0 {
		e.log.Info("terminated channels", slog.String(obs.FieldGrantID, grantID), slog.String("end_reason", reason), slog.Int("channels", n))
	}
}

func (e *Enforcer) grantExpiry(grantID string, expires time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, l := range e.byID {
		if l.GrantID == grantID && expires.Before(l.ExpiresAt) {
			l.ExpiresAt = expires
		}
	}
}

// at is when the key was revoked (zero: now).
func (e *Enforcer) keyRevoked(keyID string, at time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.svc.opts.Clock.Now()
	e.revKeys[keyID] = now
	e.terminateWhere(ReasonKeyRevoked, endedAt(earliest(at, now)), func(l *Live) bool { return l.KeyID == keyID })
}

// at is when the credential was revoked (zero: now).
func (e *Enforcer) credentialRevoked(credID string, at time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.svc.opts.Clock.Now()
	e.revCred[credID] = now
	e.terminateWhere(ReasonCredentialRevoked, endedAt(earliest(at, now)), func(l *Live) bool { return l.CredentialRef == credID })
}

// earliest returns at unless it is zero or in the future.
func earliest(at, now time.Time) time.Time {
	if at.IsZero() || at.After(now) {
		return now
	}
	return at
}

// expire terminates channels whose (time-authoritative) expiry has passed and prunes old tombstones.
func (e *Enforcer) expire(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.terminateWhere(ReasonExpired, func(l *Live) time.Time { return l.ExpiresAt }, func(l *Live) bool { return !now.Before(l.ExpiresAt) })
	for id, g := range e.ended {
		if now.Sub(g.at) > 10*time.Minute {
			delete(e.ended, id)
		}
	}
	for id, at := range e.revKeys {
		if now.Sub(at) > 10*time.Minute {
			delete(e.revKeys, id)
		}
	}
	for id, at := range e.revCred {
		if now.Sub(at) > 10*time.Minute {
			delete(e.revCred, id)
		}
	}
	for id, t := range e.roleTomb {
		if now.Sub(t.at) > 10*time.Minute && !e.queue.waiting(id) {
			delete(e.roleTomb, id)
		}
	}
}

// overlap re-reads a window before each cursor to tolerate commit/clock ordering skew; handling is idempotent.
const overlap = 5 * time.Second

// grantPage is the page size of the grant safety-net query.
const grantPage = 1000

// isEnded reports whether a grant's end was already handled (tombstones live 10 minutes, far beyond overlap).
func (e *Enforcer) isEnded(grantID string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.ended[grantID]
	return ok
}

// reconcile reads grants, keys and credentials changed since the last pass.
func (e *Enforcer) reconcile(ctx context.Context) error {
	q := e.svc.s.R()
	// Cursors are wall-clock timestamps. After a backward clock step new rows are stamped earlier than rows already
	// seen, so a cursor ahead of now would skip them (lost revocations, HP-GRT-008): never let a cursor exceed now.
	// Rows committed since the step are within the overlap window of now.
	now := e.svc.Clock().Now().UnixMicro()
	e.grantCursor, e.keyCursor, e.credCursor = min(e.grantCursor, now), min(e.keyCursor, now), min(e.credCursor, now)
	// Page with a compound (updated_at, id) keyset until a short page: one mass revocation stamps every row with the
	// same timestamp, and a single LIMITed page keyed by updated_at alone would re-read those rows forever (SR-13).
	afterAt, afterID := e.grantCursor-overlap.Microseconds(), ""
	for {
		grants, err := q.GrantsChangedAfter(ctx, db.GrantsChangedAfterParams{AfterAt: afterAt, AfterID: afterID, Lim: grantPage})
		if err != nil {
			return err
		}
		for _, g := range grants {
			if g.State != GrantActive {
				if e.isEnded(g.ID) {
					continue // already handled; Register refuses ended grants, so nothing can be live under it
				}
				reason, at := ReasonExpired, time.Time{}
				if full, err := q.GetGrant(ctx, g.ID); err == nil {
					if full.EndReason.Valid {
						reason = full.EndReason.String
					}
					if full.EndedAt.Valid {
						at = time.UnixMicro(full.EndedAt.Int64)
					}
				}
				e.grantEnded(g.ID, reason, at)
			} else {
				e.grantExpiry(g.ID, ts(g.ExpiresAt))
			}
			e.grantCursor = max(e.grantCursor, g.UpdatedAt)
		}
		if len(grants) < grantPage {
			break
		}
		last := grants[len(grants)-1]
		afterAt, afterID = last.UpdatedAt, last.ID
	}
	keys, err := q.RevokedKeysSince(ctx, nullMicros(e.keyCursor-overlap.Microseconds()))
	if err != nil {
		return err
	}
	for _, k := range keys {
		e.keyRevoked(k.ID, time.UnixMicro(k.RevokedAt.Int64))
		e.keyCursor = max(e.keyCursor, k.RevokedAt.Int64)
	}
	creds, err := q.RevokedCredentialsSince(ctx, nullMicros(e.credCursor-overlap.Microseconds()))
	if err != nil {
		return err
	}
	for _, c := range creds {
		e.credentialRevoked(c.ID, time.UnixMicro(c.RevokedAt.Int64))
		e.credCursor = max(e.credCursor, c.RevokedAt.Int64)
	}
	return nil
}

// Run processes events and ticks until ctx is canceled. With lost events, the reconciliation pass still terminates
// affected channels within one tick plus query time, inside the 5 s bound.
func (e *Enforcer) Run(ctx context.Context) {
	var sub *eventbus.Subscription
	if e.bus != nil {
		sub = e.bus.Subscribe(1024, eventbus.TopicGrantUpdated, eventbus.TopicAgentKeyRevoked, eventbus.TopicCredentialChange, eventbus.TopicLockdown,
			eventbus.TopicRoleChanged)
		defer sub.Close()
	}
	// Role re-check passes run on their own worker, so their database reads never delay grant revocations,
	// lockdown or expiry handled by this loop (ADR-0067 item 5).
	worker := make(chan struct{})
	go func() {
		defer close(worker)
		e.rechecker(ctx)
	}()
	defer func() { <-worker }()
	t := time.NewTicker(e.tick)
	defer t.Stop()
	var events <-chan eventbus.Event
	if sub != nil {
		events = sub.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			e.handle(ctx, ev)
		case <-t.C:
			e.expire(e.svc.opts.Clock.Now())
			if err := e.reconcile(ctx); err != nil && ctx.Err() == nil {
				e.m().EnforcerReconcileError()
				e.log.Warn("enforcer reconciliation failed", obs.Err(err))
			}
			if err := e.reconcileRoles(ctx); err != nil && ctx.Err() == nil {
				e.m().EnforcerReconcileError()
				e.log.Warn("enforcer role reconciliation failed", obs.Err(err))
			}
		}
	}
}

func (e *Enforcer) handle(ctx context.Context, ev eventbus.Event) {
	switch ev.Topic {
	case eventbus.TopicGrantUpdated:
		if g, ok := ev.Payload.(*Grant); ok {
			if g.State != GrantActive {
				var at time.Time
				if g.EndedAt != nil {
					at = *g.EndedAt
				}
				e.grantEnded(g.ID, g.EndReason, at)
			} else {
				e.grantExpiry(g.ID, g.ExpiresAt)
			}
		}
	case eventbus.TopicAgentKeyRevoked:
		e.keyRevoked(ev.Key, time.Time{})
	case eventbus.TopicCredentialChange:
		// Key is a credential ID for revocations; reconciliation confirms the state from the database.
		if ev.Key != "" {
			if c, err := e.svc.s.R().GetLoginCredential(ctx, ev.Key); err == nil && c.State == "revoked" {
				e.credentialRevoked(ev.Key, time.Time{})
			}
		}
	case eventbus.TopicRoleChanged:
		// Payload is the role's new version; a payload of another type is left to the role cursor.
		if v, ok := ev.Payload.(int64); ok && ev.Key != "" {
			e.roleChanged(ev.Key, v, metrics.RecheckEvent, e.svc.opts.Clock.Now())
		}
	case eventbus.TopicLockdown:
		if on, _ := ev.Payload.(bool); on {
			e.mu.Lock()
			e.terminateWhere(ReasonLockdown, e.endedNow(), func(*Live) bool { return true })
			e.mu.Unlock()
		}
	}
}

func nullMicros(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: true} }
