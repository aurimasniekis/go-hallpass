package destaudit

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/destaudit/wire"
	"github.com/aurimasniekis/go-hallpass/internal/recording"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// closeSession ends a's channel and grant, so that its access session closes.
func (f *fx) closeSession(a activity) {
	f.t.Helper()
	must(f.t, f.acc.CloseChannel(f.ctx, a.reg, access.CloseInfo{Reason: "exit_status"}))
	_, err := f.acc.RevokeGrant(f.ctx, f.approver, a.grant.ID, "done")
	must(f.t, err)
	_, err = f.acc.CloseFinishedSessions(f.ctx)
	must(f.t, err)
}

// retention runs the recording retention job with a 24 h retention.
func (f *fx) retention() {
	f.t.Helper()
	svc := recording.New(f.s, f.svc.kr, f.acc.Sequencer(), recording.Options{Clock: f.clk, Audit: f.svc.audit})
	_, err := svc.ApplyRetention(f.ctx, func(string) time.Duration { return 24 * time.Hour })
	must(f.t, err)
}

func (f *fx) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	must(f.t, f.s.ReadDB().QueryRowContext(f.ctx, query, args...).Scan(&n))
	return n
}

const (
	sealedDetails = "SELECT count(*) FROM destaudit_records WHERE access_session_id = ? AND details_enc IS NOT NULL"
	storedRecords = "SELECT count(*) FROM destaudit_records WHERE access_session_id = ?"
)

// HP-REC-013: a report that arrives after its session was purged is refused and nothing of it is stored; the rest of
// the batch is ingested, and the collector's sequence moves on (ADR-0075).
func TestIngestRejectsRecordsOfPurgedSessions(t *testing.T) {
	f := newFx(t)
	old := f.activity(f.a1, "ca:ca_test")
	f.closeSession(old)
	f.retention() // schedules the deletion
	f.clk.Advance(25 * time.Hour)
	f.retention() // purges
	sid := old.grant.SessionID
	if f.count("SELECT count(*) FROM access_sessions WHERE id = ? AND purged_at IS NOT NULL", sid) != 1 {
		t.Fatal("session not purged")
	}
	events := len(f.timeline(sid))
	live := f.activity(f.a2, "ca:ca_test")

	// Run by detached processes late in the post-session window, so within the age limit although the session is gone.
	late1 := f.record(certLogin(old, "ro"), f.clk.Now().Add(-2*time.Hour))
	ok := f.record(certLogin(live, "ro"), f.clk.Now())
	late2 := f.record(certLogin(old, "ro"), f.clk.Now().Add(-90*time.Minute))
	env := f.envelope(late1, ok, late2)
	res, err := f.svc.Ingest(f.ctx, f.collector.ID, body(t, env))
	must(t, err)
	if res.Records != 3 || res.Accepted != 1 || res.Rejected != 2 || res.Duplicates != 0 ||
		rejection(res, late1.ID) != RejectSessionPurged || rejection(res, late2.ID) != RejectSessionPurged {
		t.Fatalf("result %+v", res)
	}
	if n := f.count(storedRecords, sid); n != 0 {
		t.Fatalf("%d records stored for the purged session", n)
	}
	if n := len(f.timeline(sid)); n != events {
		t.Fatalf("purged session's timeline grew by %d", n-events)
	}
	if n := f.count("SELECT count(*) FROM destaudit_logins WHERE access_session_id = ?", sid); n != 0 {
		t.Fatalf("%d logins bound to the purged session", n)
	}
	if n := f.count(sealedDetails, live.grant.SessionID); n != 1 {
		t.Fatalf("live session has %d sealed records", n)
	}

	var raw string
	must(t, f.s.ReadDB().QueryRowContext(f.ctx, "SELECT details_json FROM audit_events WHERE action = 'destaudit.records.rejected'").Scan(&raw))
	var d map[string]any
	must(t, json.Unmarshal([]byte(raw), &d))
	if len(d) != 5 || d["reason"] != RejectSessionPurged || d["records"] != float64(2) || d["sessions"] != float64(1) ||
		d["seq"] != float64(res.Seq) || d["server_id"] != f.srv.ID {
		t.Fatalf("audit details %s", raw)
	}

	// An exact resend returns the stored result, and the next batch is accepted.
	again, err := f.svc.Ingest(f.ctx, f.collector.ID, body(t, env))
	must(t, err)
	if !again.DuplicateBatch || again.Accepted != 1 || again.Rejected != 2 {
		t.Fatalf("resend %+v", again)
	}
	if res := f.ingest(f.record(certLogin(live, "ro"), f.clk.Now())); res.Accepted != 1 || res.Rejected != 0 {
		t.Fatalf("next batch %+v", res)
	}
	if n := f.count("SELECT count(*) FROM audit_events WHERE action = 'destaudit.records.rejected'"); n != 1 {
		t.Fatalf("%d rejection events", n)
	}
}

// A purge that runs between a batch's correlation and its write transaction wins: the record is refused. A record
// written before the purge is cleared by it.
func TestIngestRacingRetentionPurge(t *testing.T) {
	f := newFx(t)
	a := f.activity(f.a1, "ca:ca_test")
	f.closeSession(a)
	f.retention()
	f.clk.Advance(23 * time.Hour)
	sid := a.grant.SessionID

	before := f.record(certLogin(a, "ro"), f.clk.Now())
	if res := f.ingest(before); res.Accepted != 1 {
		t.Fatalf("%+v", res)
	}

	// The steps of Ingest, with the purge between them.
	racing := f.record(certLogin(a, "ro"), f.clk.Now())
	env := f.envelope(racing)
	c, err := f.s.R().GetDestauditCollector(f.ctx, f.collector.ID)
	must(t, err)
	b, err := wire.DecodeBatch(env.Payload)
	must(t, err)
	res := &IngestResult{Seq: b.Seq, Records: len(b.Records)}
	accepted, err := f.svc.correlateAll(f.ctx, c, b, f.clk.Now(), res)
	must(t, err)
	must(t, f.svc.prepare(f.ctx, accepted))
	if len(accepted) != 1 {
		t.Fatalf("correlated %d, %+v", len(accepted), res)
	}

	f.clk.Advance(2 * time.Hour)
	f.retention()
	if n := f.count(sealedDetails, sid); n != 0 {
		t.Fatalf("purge left %d sealed records", n)
	}
	sum := sha256.Sum256(env.Payload)
	res, err = f.svc.commit(f.ctx, c, b, env, sum[:], accepted, res)
	must(t, err)
	if res.Accepted != 0 || res.Rejected != 1 || rejection(res, racing.ID) != RejectSessionPurged {
		t.Fatalf("result %+v", res)
	}
	if n := f.count(storedRecords, sid); n != 1 {
		t.Fatalf("%d records stored, want only the one from before the purge", n)
	}
	if n := f.count(sealedDetails, sid); n != 0 {
		t.Fatalf("%d sealed records", n)
	}
}

// The purge check must be made inside the write transaction. The trigger purges the session with the transaction's
// first statement, so a purged_at read made before the transaction misses it (ADR-0075).
func TestIngestReadsPurgedAtInWriteTransaction(t *testing.T) {
	f := newFx(t)
	a := f.activity(f.a1, "ca:ca_test")
	sid := a.grant.SessionID
	must(t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
		// SQLite takes no parameters in a trigger; sid is an ID that this test generated.
		_, err := tx.SQL.ExecContext(f.ctx, `CREATE TRIGGER test_purge AFTER UPDATE OF last_seq ON destaudit_collectors
			BEGIN UPDATE access_sessions SET purged_at = 1 WHERE id = '`+sid+`'; END`)
		return err
	}))

	rec := f.record(certLogin(a, "ro"), f.clk.Now())
	res := f.ingest(rec)
	if res.Accepted != 0 || res.Rejected != 1 || rejection(res, rec.ID) != RejectSessionPurged {
		t.Fatalf("result %+v", res)
	}
	if n := f.count(storedRecords, sid); n != 0 {
		t.Fatalf("%d records stored for the purged session", n)
	}
}

// A later record of a key login bound before the purge creates no binding, and is refused all the same.
func TestIngestRejectsBoundLoginOfPurgedSession(t *testing.T) {
	f := newFx(t)
	credID, fp := f.loginCredential(f.role.ID)
	a := f.activity(f.a1, credID)
	sid := a.grant.SessionID
	login := wire.Login{Ref: "1761220000.000:7/12", User: "ro", KeyFingerprint: fp, Time: f.clk.Now()}
	if res := f.ingest(f.record(login, f.clk.Now())); res.Accepted != 1 {
		t.Fatalf("%+v", res)
	}
	f.closeSession(a)
	f.retention() // schedules the deletion
	f.clk.Advance(25 * time.Hour)
	f.retention() // purges
	if f.count("SELECT count(*) FROM access_sessions WHERE id = ? AND purged_at IS NOT NULL", sid) != 1 {
		t.Fatal("session not purged")
	}
	if f.count("SELECT count(*) FROM destaudit_logins WHERE access_session_id = ?", sid) != 1 {
		t.Fatal("login not bound, so the record would not take the bound-login path")
	}
	events := len(f.timeline(sid))

	late := f.record(login, f.clk.Now().Add(-2*time.Hour))
	res := f.ingest(late)
	if res.Accepted != 0 || res.Rejected != 1 || rejection(res, late.ID) != RejectSessionPurged {
		t.Fatalf("result %+v", res)
	}
	if n := f.count(storedRecords, sid); n != 1 {
		t.Fatalf("%d records stored, want only the one from before the purge", n)
	}
	if n := f.count(sealedDetails, sid); n != 0 {
		t.Fatalf("%d sealed records", n)
	}
	if n := len(f.timeline(sid)); n != events {
		t.Fatalf("purged session's timeline grew by %d", n-events)
	}
}
