package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Migration 0036 adds access_sessions.purged_at (ADR-0073) and backfills it only for sessions retention already
// finished: past delete_after, no segment left that is not deleted and no timeline payload left.
func TestMigrationRetentionPurgedBackfill(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	ctx := context.Background()
	s, err := Open(ctx, Options{DataDir: dir, migrations: embeddedUpTo(t, "0035")})
	if err != nil {
		t.Fatal(err)
	}
	past, future := time.Now().Add(-time.Hour).UnixMicro(), time.Now().Add(time.Hour).UnixMicro()
	conn, err := s.wdb.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(q, err)
		}
	}
	exec("PRAGMA foreign_keys = OFF") // sessions without the grant, request and channel rows they reference
	session := func(id, state string, deleteAfter any) {
		exec(`INSERT INTO access_sessions (id, grant_id, state, opened_at, closed_at, retention_class, delete_after)
			VALUES (?, ?, ?, 1, 2, 'default', ?)`, id, "grt_"+id, state, deleteAfter)
	}
	segment := func(id, sess, state string) {
		exec(`INSERT INTO recording_segments (id, access_session_id, channel_id, ordinal, path, key_id, wrapped_dek, header_sha256, state, opened_at)
			VALUES (?, ?, ?, 0, ?, 'k', x'00', x'00', ?, 1)`, id, sess, "chn_"+id, id+".hprec", state)
	}
	timeline := func(id, sess, data string) {
		exec(`INSERT INTO timeline_events (id, access_session_id, type, schema_version, at, data_json, idempotency_key)
			VALUES (?, ?, 't', 1, 1, ?, ?)`, id, sess, data, id)
	}
	session("done", "closed", past)
	segment("seg_done", "done", "deleted")
	timeline("tl_done", "done", "{}")
	session("live_segment", "closed", past)
	segment("seg_live", "live_segment", "finalized")
	session("payload", "closed", past)
	timeline("tl_payload", "payload", `{"exit":0}`)
	session("not_due", "closed", future)
	session("unscheduled", "closed", nil)
	session("open", "open", nil)
	exec("PRAGMA foreign_keys = ON")
	_ = conn.Close()
	_ = s.Close()

	s = openTest(t, Options{DataDir: dir})
	want := map[string]bool{"done": true, "live_segment": false, "payload": false, "not_due": false, "unscheduled": false, "open": false}
	for id, purged := range want {
		var n int
		if err := s.rdb.QueryRowContext(ctx, "SELECT count(*) FROM access_sessions WHERE id = ? AND purged_at IS NOT NULL", id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if (n == 1) != purged {
			t.Errorf("%s: purged=%v, want %v", id, n == 1, purged)
		}
	}
}
