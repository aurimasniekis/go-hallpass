package recording

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
	"github.com/aurimasniekis/go-hallpass/internal/store"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

const day = 24 * time.Hour

// closedSession creates a session of a new role with the retention class, records one finalized segment in it and
// closes it (grant revoked, no live channel). It returns the session ID.
func (f *fx) closedSession(svc *Service, class string) string {
	f.t.Helper()
	reg, grantID := f.liveChannel(svc, class)
	must(f.t, f.access.CloseChannel(f.ctx, reg, access.CloseInfo{Reason: "exit_status"}))
	_, err := f.access.RevokeGrant(f.ctx, f.adminOp, grantID, "done")
	must(f.t, err)
	_, err = f.access.CloseFinishedSessions(f.ctx)
	must(f.t, err)
	if st := f.session(reg.SessionID).State; st != "closed" {
		f.t.Fatalf("session %s is %s", reg.SessionID, st)
	}
	return reg.SessionID
}

// liveChannel grants a new role with the retention class and registers a channel with one finalized segment; the
// channel stays open. It returns the channel and the grant ID.
func (f *fx) liveChannel(svc *Service, class string) (*access.ChannelReg, string) {
	f.t.Helper()
	role, err := f.inv.CreateRole(f.ctx, admin, f.srvID, inventory.RoleInput{Alias: ptr(fmt.Sprintf("r%d", f.clk.Now().UnixNano())),
		RemoteUser: ptr("ro"), MaxConcurrent: ptr(10), MaxConcurrentPerAgent: ptr(10), RetentionClass: ptr(class)})
	must(f.t, err)
	req, err := f.access.CreateRequest(f.ctx, access.CreateRequestInput{AgentID: f.agent.ID, KeyID: f.keyID, ServerID: f.srvID,
		RoleID: role.ID, Reason: "debug", Duration: time.Hour})
	must(f.t, err)
	dec, err := f.access.Decide(f.ctx, access.DecideInput{RequestID: req.Request.ID, Approve: true,
		Operator: policy.OperatorInfo{ID: f.opID, Roles: []string{"approver"}, Enabled: true}, Channel: access.ChannelWeb})
	must(f.t, err)
	reg, err := f.access.RegisterChannel(f.ctx, access.RegisterInput{ConnectionID: f.conn, AgentID: f.agent.ID, KeyID: f.keyID,
		GrantID: dec.Grant.ID, Kind: access.KindExec})
	must(f.t, err)
	rec, err := svc.Open(f.ctx, reg, access.KindExec, false)
	must(f.t, err)
	must(f.t, rec.Output(sshproxy.StreamStdout, []byte("x")))
	must(f.t, rec.Finalize("exit_status"))
	f.clk.Advance(time.Second) // distinct role aliases and close times
	return reg, dec.Grant.ID
}

type sessRow struct {
	State                 string
	ClosedAt, DeleteAfter int64
	Purged                bool
}

func (f *fx) session(id string) sessRow {
	f.t.Helper()
	var r sessRow
	var closed, del, purged *int64
	must(f.t, f.s.ReadDB().QueryRowContext(f.ctx, `SELECT state, closed_at, delete_after, purged_at FROM access_sessions WHERE id = ?`, id).
		Scan(&r.State, &closed, &del, &purged))
	if closed != nil {
		r.ClosedAt = *closed
	}
	if del != nil {
		r.DeleteAfter = *del
	}
	r.Purged = purged != nil
	return r
}

func (f *fx) deleteAfter(id string) time.Time {
	f.t.Helper()
	return time.UnixMicro(f.session(id).DeleteAfter)
}

func (f *fx) closedAt(id string) time.Time {
	f.t.Helper()
	return time.UnixMicro(f.session(id).ClosedAt)
}

// retentionEvents returns the details of every recording.retention_changed audit event, oldest first.
func (f *fx) retentionEvents() []map[string]any {
	f.t.Helper()
	rows, err := f.s.ReadDB().QueryContext(f.ctx, `SELECT actor_type, target_type, target_id, details_json FROM audit_events
		WHERE action = 'recording.retention_changed' ORDER BY seq`)
	must(f.t, err)
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var actor, tt, tid, details string
		must(f.t, rows.Scan(&actor, &tt, &tid, &details))
		if actor != audit.System.Type || tt != "config" || tid != "recording.retention" {
			f.t.Fatalf("event actor/target %s %s %s", actor, tt, tid)
		}
		m := map[string]any{}
		must(f.t, json.Unmarshal([]byte(details), &m))
		out = append(out, m)
	}
	must(f.t, rows.Err())
	return out
}

func (f *fx) segmentStates(sessionID string) []string {
	f.t.Helper()
	var out []string
	for _, s := range f.segments(sessionID) {
		out = append(out, s.State)
	}
	return out
}

// verifyAll checks the recording integrity (segments, chain, tombstones) and the audit chain.
func (f *fx) verifyAll(svc *Service) {
	f.t.Helper()
	vr, err := svc.Verify(f.ctx, "")
	must(f.t, err)
	if !vr.OK || !vr.ChainOK {
		f.t.Fatalf("recording verification: %+v", vr)
	}
	ar, err := audit.Verify(f.ctx, f.s.R())
	must(f.t, err)
	if !ar.OK {
		f.t.Fatalf("audit chain: %+v", ar)
	}
}

func fixed(d time.Duration) Retention {
	return Retention{Default: d, For: func(string) time.Duration { return d }}
}

func classes(def time.Duration, per map[string]time.Duration) Retention {
	r := Retention{Default: def, For: func(c string) time.Duration {
		if d, ok := per[c]; ok {
			return d
		}
		return def
	}}
	for c, d := range per {
		r.Classes = append(r.Classes, c+"="+d.String())
	}
	return r
}

// ADR-0073: a shortened retention applies to sessions already scheduled under the longer one. A session the new
// retention makes due is deleted only after the grace period; the change is audited with counts before anything is
// deleted; tombstones, audit events and the integrity chain are those of normal retention, and verify passes.
func TestRescheduleRetentionShorten(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	old := f.closedSession(svc, "default")
	_, err := svc.ApplyRetention(f.ctx, fixed(90*day).For)
	must(t, err)
	f.clk.Advance(10 * day)
	recent := f.closedSession(svc, "default")
	_, err = svc.ApplyRetention(f.ctx, fixed(90*day).For)
	must(t, err)
	f.clk.Advance(day)
	if got, want := f.deleteAfter(old), f.closedAt(old).Add(90*day); !got.Equal(want) {
		t.Fatalf("scheduled %v, want %v", got, want)
	}

	now := f.clk.Now()
	res, err := svc.RescheduleRetention(f.ctx, fixed(7*day))
	must(t, err)
	// Three sessions: old, recent and the fixture's own session (no recordings), closed when its 1h grant expired.
	if res.Shortened != 3 || res.ShortenedSegments != 2 || res.Due != 1 || res.DueSegments != 1 || res.Extended != 0 ||
		!res.EarliestDeletion.Equal(now.Add(RetentionChangeGrace)) || len(res.StuckOpen) != 0 {
		t.Fatalf("%+v", res)
	}
	// closed_at + 7d is 4 days ago: due after the grace period, not now.
	if got := f.deleteAfter(old); !got.Equal(now.Add(RetentionChangeGrace)) {
		t.Fatalf("old session: delete_after %v", got)
	}
	if got, want := f.deleteAfter(recent), f.closedAt(recent).Add(7*day); !got.Equal(want) {
		t.Fatalf("recent session: delete_after %v, want %v", got, want)
	}
	ev := f.retentionEvents()
	if len(ev) != 1 || ev[0]["sessions_shortened"] != 3.0 || ev[0]["segments_due"] != 1.0 || ev[0]["sessions_due"] != 1.0 ||
		ev[0]["default_retention"] != (7*day).String() || ev[0]["grace"] != RetentionChangeGrace.String() || ev[0]["earliest_deletion"] == nil {
		t.Fatalf("audit: %+v", ev)
	}

	// Nothing is deleted within the grace period, and a restart within it does not push the deletion further out.
	n, err := svc.ApplyRetention(f.ctx, fixed(7*day).For)
	must(t, err)
	if n != 0 {
		t.Fatalf("deleted %d during the grace period", n)
	}
	f.clk.Advance(12 * time.Hour)
	res, err = svc.RescheduleRetention(f.ctx, fixed(7*day))
	must(t, err)
	if res.Changed() || len(f.retentionEvents()) != 1 {
		t.Fatalf("second pass changed: %+v", res)
	}
	if got := f.deleteAfter(old); !got.Equal(now.Add(RetentionChangeGrace)) {
		t.Fatalf("restart moved delete_after to %v", got)
	}

	f.clk.Advance(12*time.Hour + time.Second)
	n, err = svc.ApplyRetention(f.ctx, fixed(7*day).For)
	must(t, err)
	if n != 1 || fmt.Sprint(f.segmentStates(old)) != "[deleted]" || fmt.Sprint(f.segmentStates(recent)) != "[finalized]" {
		t.Fatalf("n=%d old=%v recent=%v", n, f.segmentStates(old), f.segmentStates(recent))
	}
	if !f.session(old).Purged || f.session(recent).Purged {
		t.Fatal("purge marks")
	}
	seg := f.segments(old)[0]
	ts, err := f.s.R().GetTombstone(f.ctx, seg.ID)
	must(t, err)
	if ts.DeleteAfter != now.Add(RetentionChangeGrace).UnixMicro() {
		t.Fatalf("tombstone delete_after %d", ts.DeleteAfter)
	}
	var audited int
	must(t, f.s.ReadDB().QueryRowContext(f.ctx, `SELECT count(*) FROM audit_events WHERE action = 'recording.deleted' AND target_id = ?`, seg.ID).Scan(&audited))
	if audited != 1 {
		t.Fatalf("recording.deleted events: %d", audited)
	}
	f.verifyAll(svc)

	// The recent session is deleted at closed_at + 7d.
	f.clk.Set(f.closedAt(recent).Add(7*day + time.Second))
	n, err = svc.ApplyRetention(f.ctx, fixed(7*day).For)
	must(t, err)
	if n != 1 || !f.session(recent).Purged {
		t.Fatalf("recent: n=%d %v", n, f.segmentStates(recent))
	}
	f.verifyAll(svc)
}

// ADR-0073: a longer retention extends sessions that are not due yet; a session already past its delete_after is
// deleted as scheduled.
func TestRescheduleRetentionLengthen(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	due := f.closedSession(svc, "default")
	_, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	kept := f.closedSession(svc, "default")
	_, err = svc.ApplyRetention(f.ctx, fixed(7*day).For)
	must(t, err)
	f.clk.Advance(3 * day) // due is past its delete_after, but the job has not run yet

	res, err := svc.RescheduleRetention(f.ctx, fixed(90*day))
	must(t, err)
	if res.Extended != 1 || res.ExtendedSegments != 1 || res.Shortened != 0 || !res.EarliestDeletion.IsZero() {
		t.Fatalf("%+v", res)
	}
	if got, want := f.deleteAfter(kept), f.closedAt(kept).Add(90*day); !got.Equal(want) {
		t.Fatalf("kept: %v, want %v", got, want)
	}
	if got, want := f.deleteAfter(due), f.closedAt(due).Add(day); !got.Equal(want) {
		t.Fatalf("due session was rescheduled: %v", got)
	}
	if ev := f.retentionEvents(); len(ev) != 1 || ev[0]["sessions_extended"] != 1.0 || ev[0]["sessions_shortened"] != 0.0 {
		t.Fatalf("audit: %+v", ev)
	}
	f.clk.Advance(10 * day) // past the old 7d schedule of kept
	n, err := svc.ApplyRetention(f.ctx, fixed(90*day).For)
	must(t, err)
	if n != 1 || fmt.Sprint(f.segmentStates(due)) != "[deleted]" || fmt.Sprint(f.segmentStates(kept)) != "[finalized]" {
		t.Fatalf("n=%d due=%v kept=%v", n, f.segmentStates(due), f.segmentStates(kept))
	}
	f.verifyAll(svc)
}

// ADR-0073: each session is rescheduled with its own retention class; a class whose retention did not change keeps
// its schedule.
func TestRescheduleRetentionClassOverrides(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	before := classes(90*day, map[string]time.Duration{"sensitive": 365 * day, "short": 2 * day})
	def := f.closedSession(svc, "default")
	sens := f.closedSession(svc, "sensitive")
	short := f.closedSession(svc, "short")
	_, err := svc.ApplyRetention(f.ctx, before.For)
	must(t, err)
	if got, want := f.deleteAfter(sens), f.closedAt(sens).Add(365*day); !got.Equal(want) {
		t.Fatalf("sensitive scheduled %v", got)
	}
	f.clk.Advance(day)

	after := classes(7*day, map[string]time.Duration{"sensitive": 365 * day, "short": 30 * day})
	res, err := svc.RescheduleRetention(f.ctx, after)
	must(t, err)
	if res.Shortened != 1 || res.Extended != 1 || res.Due != 0 {
		t.Fatalf("%+v", res)
	}
	for id, want := range map[string]time.Time{def: f.closedAt(def).Add(7 * day), sens: f.closedAt(sens).Add(365 * day),
		short: f.closedAt(short).Add(30 * day)} {
		if got := f.deleteAfter(id); !got.Equal(want) {
			t.Fatalf("%s: delete_after %v, want %v", id, got, want)
		}
	}
	ev := f.retentionEvents()
	if len(ev) != 1 || fmt.Sprint(ev[0]["retention_classes"]) == "[]" {
		t.Fatalf("audit: %+v", ev)
	}
}

// ADR-0073: a session whose recordings retention already deleted is never rescheduled, and the job does not select
// it again.
func TestRescheduleRetentionAlreadyDeleted(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	sid := f.closedSession(svc, "default")
	_, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	f.clk.Advance(2 * day)
	n, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	if n != 1 || !f.session(sid).Purged {
		t.Fatalf("n=%d %+v", n, f.session(sid))
	}
	scheduled := f.session(sid).DeleteAfter
	ts, err := f.s.R().GetTombstone(f.ctx, f.segments(sid)[0].ID)
	must(t, err)

	res, err := svc.RescheduleRetention(f.ctx, fixed(90*day))
	must(t, err)
	if res.Changed() || len(f.retentionEvents()) != 0 || f.session(sid).DeleteAfter != scheduled {
		t.Fatalf("deleted session rescheduled: %+v %+v", res, f.session(sid))
	}
	if expired, err := f.s.R().ExpiredSessions(f.ctx, expiredParams(f.clk.Now(), 0, "")); err != nil || len(expired) != 0 {
		t.Fatalf("purged session selected again: %v %v", expired, err)
	}
	ts2, err := f.s.R().GetTombstone(f.ctx, f.segments(sid)[0].ID)
	must(t, err)
	if ts2.DeleteAfter != ts.DeleteAfter || ts2.DeletedAt != ts.DeletedAt {
		t.Fatal("tombstone changed")
	}
	f.verifyAll(svc)
}

// More due sessions than one batch: every one is deleted. Before purged_at, the job re-selected the same first
// batch of already deleted sessions on every run and never reached the rest.
func TestRetentionPastFirstBatch(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	defer func(b int64) { retentionBatch = b }(retentionBatch)
	retentionBatch = 2
	var sids []string
	for range 5 {
		sids = append(sids, f.closedSession(svc, "default"))
	}
	_, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	f.clk.Advance(2 * day)
	n, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	if n != 5 {
		t.Fatalf("deleted %d of 5", n)
	}
	for _, sid := range sids {
		if !f.session(sid).Purged || fmt.Sprint(f.segmentStates(sid)) != "[deleted]" {
			t.Fatalf("%s: %+v %v", sid, f.session(sid), f.segmentStates(sid))
		}
	}
	f.verifyAll(svc)
}

// ADR-0073: a session that stays open long after its grant ended (a channel never closed) never gets a
// delete_after; it is reported, and neither retention nor rescheduling touches it.
func TestRetentionStuckOpenSession(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	reg, _ := f.liveChannel(svc, "default")
	f.clk.Advance(30 * time.Minute)
	if ids, err := svc.StuckSessions(f.ctx); err != nil || len(ids) != 0 {
		t.Fatalf("active session reported: %v %v", ids, err)
	}
	f.clk.Advance(3 * time.Hour) // the 1h grant expired 2.5h ago
	_, _, err := f.access.ExpireDue(f.ctx)
	must(t, err)
	if st := f.session(reg.SessionID).State; st == "closed" {
		t.Fatal("session with a live channel closed")
	}
	ids, err := svc.StuckSessions(f.ctx)
	must(t, err)
	if fmt.Sprint(ids) != fmt.Sprint([]string{reg.SessionID}) {
		t.Fatalf("stuck: %v", ids)
	}
	_, err = svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	res, err := svc.RescheduleRetention(f.ctx, fixed(day))
	must(t, err)
	if fmt.Sprint(res.StuckOpen) != fmt.Sprint(ids) || res.Changed() {
		t.Fatalf("%+v", res)
	}
	if s := f.session(reg.SessionID); s.DeleteAfter != 0 || s.Purged {
		t.Fatalf("stuck session scheduled: %+v", s)
	}
	// Once the channel closes, the session closes and is scheduled as usual.
	must(t, f.access.CloseChannel(f.ctx, reg, access.CloseInfo{Reason: "exit_status"}))
	_, err = f.access.CloseFinishedSessions(f.ctx)
	must(t, err)
	_, err = svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	if ids, err := svc.StuckSessions(f.ctx); err != nil || len(ids) != 0 || f.session(reg.SessionID).DeleteAfter == 0 {
		t.Fatalf("after close: %v %v %+v", ids, err, f.session(reg.SessionID))
	}
}

// A segment with an invalid ID cannot be deleted: the session stays scheduled instead of being marked purged, so
// the recording is still reported by verify and retried by the job.
func TestRetentionInvalidSegmentIDNotPurged(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	sid := f.closedSession(svc, "default")
	good := f.closedSession(svc, "default")
	_, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	seg := f.segments(sid)[0]
	must(t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
		if _, err := tx.SQL.ExecContext(f.ctx, "PRAGMA defer_foreign_keys = ON"); err != nil {
			return err
		}
		_, err := tx.SQL.ExecContext(f.ctx, "UPDATE recording_segments SET id = ? WHERE id = ?", "../bad", seg.ID)
		return err
	}))
	f.clk.Advance(2 * day)
	if _, err := svc.ApplyRetention(f.ctx, fixed(day).For); err != nil {
		t.Fatal(err)
	}
	if f.session(sid).Purged {
		t.Fatal("session with a skipped segment was marked purged")
	}
	if !f.session(good).Purged {
		t.Fatal("the valid session was not purged")
	}
}

// Rescheduling reads sessions page by page in (delete_after, id) order and sees every one exactly once.
func TestRescheduleRetentionPaging(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	defer func(p int64) { scheduledPage = p }(scheduledPage)
	scheduledPage = 2
	var sids []string
	for range 5 {
		sids = append(sids, f.closedSession(svc, "default"))
	}
	_, err := svc.ApplyRetention(f.ctx, fixed(90*day).For)
	must(t, err)
	res, err := svc.RescheduleRetention(f.ctx, fixed(120*day))
	must(t, err)
	if res.Extended != len(sids) {
		t.Fatalf("extended %d of %d sessions", res.Extended, len(sids))
	}
}

// Both retention queries use the partial retention index instead of scanning every session.
func TestRetentionQueriesUseIndex(t *testing.T) {
	f := newFx(t)
	for name, q := range map[string]string{"ExpiredSessions": db.ExpiredSessionsSQL, "ScheduledSessions": db.ScheduledSessionsSQL} {
		args := make([]any, strings.Count(q, "?"))
		for i := range args {
			args[i] = 0
		}
		plan := func() string {
			rows, err := f.s.ReadDB().QueryContext(f.ctx, "EXPLAIN QUERY PLAN "+q, args...)
			must(t, err)
			defer func() { _ = rows.Close() }()
			var plan string
			for rows.Next() {
				var a, b, c int
				var d string
				must(t, rows.Scan(&a, &b, &c, &d))
				plan += d + ";"
			}
			must(t, rows.Err())
			return plan
		}()
		if !strings.Contains(plan, "ix_sessions_retention") {
			t.Fatalf("%s: plan %q", name, plan)
		}
	}
}

// Sessions that cannot be purged (a segment with an invalid ID) at the head of the queue do not starve the valid
// sessions behind them, and stay scheduled for the next run.
func TestRetentionUnpurgeableDoNotStarve(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	defer func(b int64) { retentionBatch = b }(retentionBatch)
	retentionBatch = 2
	bad1, bad2 := f.closedSession(svc, "default"), f.closedSession(svc, "default")
	good := f.closedSession(svc, "default")
	_, err := svc.ApplyRetention(f.ctx, fixed(day).For)
	must(t, err)
	for i, sid := range []string{bad1, bad2} {
		seg := f.segments(sid)[0]
		must(t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
			if _, err := tx.SQL.ExecContext(f.ctx, "PRAGMA defer_foreign_keys = ON"); err != nil {
				return err
			}
			_, err := tx.SQL.ExecContext(f.ctx, "UPDATE recording_segments SET id = ? WHERE id = ?", fmt.Sprintf("../bad%d", i), seg.ID)
			return err
		}))
	}
	// The bad sessions sort first.
	must(t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
		_, err := tx.SQL.ExecContext(f.ctx, "UPDATE access_sessions SET delete_after = delete_after - 1000 WHERE id IN (?, ?)", bad1, bad2)
		return err
	}))
	f.clk.Advance(2 * day)
	if _, err := svc.ApplyRetention(f.ctx, fixed(day).For); err != nil {
		t.Fatal(err)
	}
	if !f.session(good).Purged {
		t.Fatal("the valid session behind unpurgeable ones was starved")
	}
	for _, sid := range []string{bad1, bad2} {
		if f.session(sid).Purged || f.session(sid).DeleteAfter == 0 {
			t.Fatalf("unpurgeable session not kept scheduled: %+v", f.session(sid))
		}
	}
	if expired, err := f.s.R().ExpiredSessions(f.ctx, expiredParams(f.clk.Now(), 0, "")); err != nil || len(expired) != 2 {
		t.Fatalf("unpurgeable sessions not retried next run: %v %v", expired, err)
	}
}
