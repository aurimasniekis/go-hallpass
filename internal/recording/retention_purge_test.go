package recording

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// insertNumbered runs an INSERT ... SELECT over the numbers lo..hi-1 (the recursive table n) in short transactions.
func (f *fx) insertNumbered(total int, query string, args ...any) {
	f.t.Helper()
	const step = 500
	for lo := 0; lo < total; lo += step {
		must(f.t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
			_, err := tx.SQL.ExecContext(f.ctx, `WITH RECURSIVE n(i) AS (SELECT ? UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?) `+query,
				append([]any{lo, min(lo+step, total)}, args...)...)
			return err
		}))
	}
}

// execEvents adds n destination.exec timeline events with their destaudit records to the session.
func (f *fx) execEvents(sessionID string, n int) {
	f.t.Helper()
	must(f.t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
		_, err := tx.SQL.ExecContext(f.ctx, `INSERT OR IGNORE INTO destaudit_collectors (id, server_id, name, public_key, fingerprint, state, created_at, created_by)
			VALUES ('dac_test', ?, 'c', zeroblob(32), 'fp', 'active', 1, 'op')`, f.srvID)
		return err
	}))
	at := f.clk.Now().UnixMicro()
	f.insertNumbered(n, `INSERT INTO timeline_events (id, access_session_id, type, schema_version, at, data_json, idempotency_key)
		SELECT printf('evt_%s_%07d', ?, i), ?, 'destination.exec', 1, ? + i / 3, '{"pid":1}', printf('k_%s_%07d', ?, i) FROM n`,
		sessionID, sessionID, at, sessionID)
	f.insertNumbered(n, `INSERT INTO destaudit_records (id, collector_id, record_ref, batch_seq, access_session_id, timeline_event_id,
			correlation, confidence, after_session_end, reported_at, received_at, details_enc)
		SELECT printf('dar_%s_%07d', ?, i), 'dac_test', printf('%s_%07d', ?, i), 1, ?, printf('evt_%s_%07d', ?, i),
			'login', 'high', 0, ?, ?, zeroblob(200) FROM n`,
		sessionID, sessionID, sessionID, sessionID, at, at)
}

// explain returns the query plan of query.
func (f *fx) explain(query string) string {
	f.t.Helper()
	args := make([]any, strings.Count(query, "?"))
	for i := range args {
		args[i] = 0
	}
	rows, err := f.s.ReadDB().QueryContext(f.ctx, "EXPLAIN QUERY PLAN "+query, args...)
	must(f.t, err)
	defer func() { _ = rows.Close() }()
	var plan strings.Builder
	for rows.Next() {
		var a, b, c int
		var d string
		must(f.t, rows.Scan(&a, &b, &c, &d))
		plan.WriteString(d + ";")
	}
	must(f.t, rows.Err())
	return plan.String()
}

// The statement inside tr_destaudit_retention runs once per cleared destination.exec event: it must use the index on
// timeline_event_id (migration 0037), not scan destaudit_records. The statement is taken from the stored trigger.
func TestRetentionTriggerUsesIndex(t *testing.T) {
	f := newFx(t)
	var trigger string
	must(t, f.s.ReadDB().QueryRowContext(f.ctx, "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'tr_destaudit_retention'").Scan(&trigger))
	_, body, found := strings.Cut(trigger, "BEGIN")
	body, _, closed := strings.Cut(body, ";")
	if !found || !closed || !strings.Contains(body, "NEW.id") {
		t.Fatalf("unexpected trigger: %s", trigger)
	}
	if plan := f.explain(strings.ReplaceAll(body, "NEW.id", "?")); !strings.Contains(plan, "ix_dar_timeline_event") {
		t.Fatalf("trigger statement plan %q", plan)
	}
}

// Both statements that look for a session's uncleared events must read only those (ix_tl_uncleared), so that the final
// purge transaction does not grow with the events already cleared.
func TestRetentionPayloadQueriesUseUnclearedIndex(t *testing.T) {
	f := newFx(t)
	for _, query := range []string{
		"SELECT id FROM timeline_events WHERE access_session_id = ? AND data_json != '{}'",
		"UPDATE timeline_events SET data_json = '{}' WHERE access_session_id = ? AND data_json != '{}'",
	} {
		if plan := f.explain(query); !strings.Contains(plan, "ix_tl_uncleared") {
			t.Fatalf("%q: plan %q", query, plan)
		}
	}
}

// purgeFixture returns a due session with timeline payloads, to be cleared in chunks of 3, and the IDs of those
// payloads in the order the purge reads them.
func purgeFixture(t *testing.T) (f *fx, apply func(), sid string, ids []string) {
	f = newFx(t)
	svc := f.service(Options{})
	old := retentionChunk
	t.Cleanup(func() { retentionChunk = old })
	retentionChunk = 3
	sid = f.closedSession(svc, "default")
	f.execEvents(sid, 10)
	ret := fixed(day).For
	apply = func() {
		t.Helper()
		_, err := svc.ApplyRetention(f.ctx, ret)
		must(t, err)
	}
	apply()
	f.clk.Advance(2 * day)
	ids, err := f.s.R().TimelinePayloadIDs(f.ctx, sql.NullString{String: sid, Valid: true})
	must(t, err)
	if len(ids) <= 2*retentionChunk {
		t.Fatalf("%d payloads, want several chunks", len(ids))
	}
	return f, apply, sid, ids
}

const uncleared = "SELECT count(*) FROM timeline_events WHERE access_session_id = ? AND data_json != '{}'"

// An event added after the purge listed the session's events is cleared too, before the session is marked purged.
func TestRetentionPurgeClearsLateEvents(t *testing.T) {
	f, apply, sid, ids := purgeFixture(t)
	// The first chunk adds an event.
	f.exec(fmt.Sprintf(`CREATE TRIGGER test_late AFTER UPDATE ON timeline_events WHEN NEW.id = '%s'
		BEGIN INSERT INTO timeline_events (id, access_session_id, type, schema_version, at, data_json, idempotency_key)
		VALUES ('evt_late', '%s', 'destination.exec', 1, NEW.at, '{"pid":2}', 'k_late'); END`, ids[0], sid))
	apply()
	if f.count("SELECT count(*) FROM timeline_events WHERE id = 'evt_late'") != 1 {
		t.Fatal("the late event was not added")
	}
	if got := f.count(uncleared, sid); !f.session(sid).Purged || got != 0 {
		t.Fatalf("purged %v with %d payloads left", f.session(sid).Purged, got)
	}
}

// Each chunk checks again that the session is still due.
func TestRetentionPurgeStopsWhenNoLongerDue(t *testing.T) {
	f, apply, sid, ids := purgeFixture(t)
	// The first chunk postpones the session's deletion.
	f.exec(fmt.Sprintf(`CREATE TRIGGER test_postpone AFTER UPDATE ON timeline_events WHEN NEW.id = '%s'
		BEGIN UPDATE access_sessions SET delete_after = %d WHERE id = '%s'; END`, ids[0], f.clk.Now().Add(day).UnixMicro(), sid))
	apply()
	if got, want := f.count(uncleared, sid), len(ids)-retentionChunk; got != want || f.session(sid).Purged {
		t.Fatalf("payloads left %d, want %d; purged %v", got, want, f.session(sid).Purged)
	}
}

// Between chunks the purge holds no transaction and waits, so another writer commits.
func TestRetentionPurgeYieldsToOtherWriters(t *testing.T) {
	f, apply, sid, ids := purgeFixture(t)
	old := retentionWait
	t.Cleanup(func() { retentionWait = old })
	var seen []int // payloads left, as each of the other writer's transactions found them
	retentionWait = func(ctx context.Context, d time.Duration) error {
		if d <= 0 {
			t.Errorf("waited %s", d)
		}
		done := make(chan error)
		go func() { // a second writer; it would fail or block here if the purge still held the write transaction
			done <- f.s.W().Tx(ctx, func(tx *store.Tx) error {
				var n int
				if err := tx.SQL.QueryRowContext(ctx, uncleared, sid).Scan(&n); err != nil {
					return err
				}
				seen = append(seen, n)
				_, err := tx.SQL.ExecContext(ctx, "UPDATE access_sessions SET delete_after = delete_after WHERE id = ?", sid)
				return err
			})
		}()
		must(t, <-done)
		return old(ctx, d)
	}
	apply()
	var want []int // after each chunk, then after the session
	for left := len(ids) - retentionChunk; left > 0; left -= retentionChunk {
		want = append(want, left)
	}
	want = append(want, 0)
	if !slices.Equal(seen, want) {
		t.Fatalf("another writer found %v payloads left, want %v", seen, want)
	}
}

// pause waits at least as long as asked.
func TestPauseWaits(t *testing.T) {
	const d = 5 * time.Millisecond
	at := time.Now()
	must(t, pause(t.Context(), d))
	if took := time.Since(at); took < d {
		t.Fatalf("returned after %s", took)
	}
}

// A purge that fails between chunks leaves the session scheduled and unpurged; the next run finishes it, and only then
// is purged_at set.
func TestRetentionPurgeInterruptedBetweenChunks(t *testing.T) {
	f := newFx(t)
	var logs bytes.Buffer
	svc := f.service(Options{Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	defer func(n int) { retentionChunk = n }(retentionChunk)
	retentionChunk = 3
	sid := f.closedSession(svc, "default")
	f.execEvents(sid, 10)
	ret := fixed(day).For
	_, err := svc.ApplyRetention(f.ctx, ret)
	must(t, err)
	f.clk.Advance(2 * day)

	const payloads = "SELECT count(*) FROM timeline_events WHERE access_session_id = ? AND data_json != '{}'"
	const sealed = "SELECT count(*) FROM destaudit_records WHERE access_session_id = ? AND purged_at IS NULL"
	before := f.count(payloads, sid)
	ids, err := f.s.R().TimelinePayloadIDs(f.ctx, sql.NullString{String: sid, Valid: true})
	must(t, err)
	// The second chunk fails.
	f.exec(fmt.Sprintf(`CREATE TRIGGER test_fail BEFORE UPDATE ON timeline_events WHEN NEW.id = '%s'
		BEGIN SELECT RAISE(ABORT, 'interrupted'); END`, ids[retentionChunk]))
	if _, err := svc.ApplyRetention(f.ctx, ret); err == nil {
		t.Fatal("the interrupted run reported no error")
	}
	if got := f.count(payloads, sid); got != before-retentionChunk {
		t.Fatalf("payloads left %d, want %d (the first chunk committed)", got, before-retentionChunk)
	}
	if f.session(sid).Purged {
		t.Fatal("marked purged with payloads left")
	}

	f.exec("DROP TRIGGER test_fail")
	logs.Reset()
	_, err = svc.ApplyRetention(f.ctx, ret)
	must(t, err)
	if !f.session(sid).Purged || f.count(payloads, sid) != 0 || f.count(sealed, sid) != 0 {
		t.Fatalf("not finished by the next run: purged %v, payloads %d, sealed records %d",
			f.session(sid).Purged, f.count(payloads, sid), f.count(sealed, sid))
	}
	var line struct {
		Msg      string `json:"msg"`
		Sessions int    `json:"sessions"`
		Purged   int    `json:"sessions_purged"`
		Complete bool   `json:"completed"`
	}
	for dec := json.NewDecoder(&logs); line.Msg != "recording retention run finished"; {
		must(t, dec.Decode(&line))
	}
	if line.Sessions != 1 || line.Purged != 1 || !line.Complete {
		t.Fatalf("summary line %+v", line)
	}
}

// Clearing skips rows that are already cleared, so the retention trigger does not run for them again.
func TestDeleteTimelinePayloadsSkipsCleared(t *testing.T) {
	f := newFx(t)
	svc := f.service(Options{})
	sid := f.closedSession(svc, "default")
	f.execEvents(sid, 3)
	session := sql.NullString{String: sid, Valid: true}
	var first, second int64
	must(t, f.s.W().Tx(f.ctx, func(tx *store.Tx) (err error) {
		if first, err = tx.Q.DeleteSessionTimelinePayloads(f.ctx, session); err != nil {
			return err
		}
		second, err = tx.Q.DeleteSessionTimelinePayloads(f.ctx, session)
		return err
	}))
	if first < 3 || second != 0 {
		t.Fatalf("cleared %d rows, then %d", first, second)
	}
}

func (f *fx) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	must(f.t, f.s.ReadDB().QueryRowContext(f.ctx, query, args...).Scan(&n))
	return n
}

// Measurement of the purge with a large destaudit table (not a regression test):
// HP_PURGE_MEASURE=1 go test -run TestRetentionPurgeMeasure -v ./internal/recording
func TestRetentionPurgeMeasure(t *testing.T) {
	if os.Getenv("HP_PURGE_MEASURE") == "" {
		t.Skip("set HP_PURGE_MEASURE=1 to measure")
	}
	f := newFx(t)
	svc := f.service(Options{})
	const records, perSession = 100_000, 2000
	sid := f.closedSession(svc, "default")
	// HP_PURGE_NO_INDEX=1 measures the schema before migration 0037.
	if os.Getenv("HP_PURGE_NO_INDEX") != "" {
		f.exec("DROP INDEX ix_dar_timeline_event")
	}
	other := f.closedSession(svc, "long")
	f.execEvents(sid, perSession)
	f.execEvents(other, records-perSession)
	// What migration 0037 costs on this table.
	if os.Getenv("HP_PURGE_NO_INDEX") == "" {
		var ddl string
		must(t, f.s.ReadDB().QueryRowContext(f.ctx, "SELECT sql FROM sqlite_master WHERE name = 'ix_dar_timeline_event'").Scan(&ddl))
		f.exec("DROP INDEX ix_dar_timeline_event")
		at := time.Now()
		f.exec(ddl)
		t.Logf("creating the index over %d records: %s", records, time.Since(at))
	}
	ret := classes(day, map[string]time.Duration{"long": 365 * day}).For
	_, err := svc.ApplyRetention(f.ctx, ret)
	must(t, err)
	f.clk.Advance(2 * day)
	// Another writer, as channel activation would be: its longest wait is what the purge costs everyone else.
	stop, worst := make(chan struct{}), make(chan time.Duration)
	go func() {
		var longest time.Duration
		for {
			select {
			case <-stop:
				worst <- longest
				return
			case <-time.After(2 * time.Millisecond):
			}
			at := time.Now()
			if err := f.s.W().Tx(f.ctx, func(tx *store.Tx) error { return nil }); err != nil {
				t.Error(err)
			}
			longest = max(longest, time.Since(at))
		}
	}()
	start := time.Now()
	_, err = svc.ApplyRetention(f.ctx, ret)
	took := time.Since(start)
	close(stop)
	must(t, err)
	t.Logf("purge of one session with %d exec events, %d destaudit records: %s; longest wait of another writer: %s",
		perSession, records, took, <-worst)
	if f.count("SELECT count(*) FROM destaudit_records WHERE access_session_id = ? AND purged_at IS NULL", sid) != 0 {
		t.Fatal("not purged")
	}
}
