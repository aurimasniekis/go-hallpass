package recording

import (
	"context"
	"database/sql"
	"log/slog"
	"slices"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/store"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

// RetentionChangeGrace is the earliest a retention change can make recordings due (ADR-0073): a session that a
// shortened retention makes due now, or within this period, gets delete_after = now + RetentionChangeGrace (or its
// previous delete_after when that is earlier). The change is logged and audited when it is applied, so a mistaken
// value can be reverted (restart with the previous retention) before anything is deleted.
const RetentionChangeGrace = 24 * time.Hour

// StuckSessionAge is how long after its grant ended a session that is still not closed is reported as stuck.
// Sessions close within seconds of their grant ending once no channel is live (access.CloseFinishedSessions).
const StuckSessionAge = time.Hour

// Retention is the retention configuration in force (HP-REC-013).
type Retention struct {
	Default time.Duration
	Classes []string // the configured "class=duration" entries, for the audit event
	For     func(class string) time.Duration
}

// RescheduleResult summarizes a RescheduleRetention pass. Counts are sessions, *Segments their segments that are not
// deleted yet.
type RescheduleResult struct {
	Shortened, ShortenedSegments int
	// Due counts shortened sessions whose new delete_after is within RetentionChangeGrace: their recordings are
	// deleted at the end of the grace period at the latest.
	Due, DueSegments           int
	Extended, ExtendedSegments int
	// EarliestDeletion is the earliest new delete_after of a shortened session (zero when none was shortened).
	EarliestDeletion time.Time
	// StuckOpen lists sessions that are still not closed StuckSessionAge after their grant ended (at most 100).
	StuckOpen []string
}

// Changed reports whether the pass changed any session's delete_after.
func (r *RescheduleResult) Changed() bool { return r.Shortened+r.Extended > 0 }

// scheduledPage is how many scheduled sessions RescheduleRetention reads at a time (a variable for tests).
var scheduledPage int64 = 500

type reschedule struct {
	id       string
	old, new int64
}

// RescheduleRetention applies the retention in force to every closed session that already has a delete_after and
// whose recordings are not purged yet (ADR-0073): delete_after = closed_at + retention(class). A longer retention
// extends sessions that are not due yet; a shorter one brings them forward, but never to earlier than now +
// RetentionChangeGrace (a session already due within the grace period keeps its time). Sessions already past their
// delete_after are left as they are: the retention job deletes them as scheduled. Run it before ApplyRetention, from
// the same goroutine, whenever the retention configuration may have changed (at startup).
//
// The planned change is logged and audited (recording.retention_changed) before any session is updated. Updates are
// applied in short batches; if the process stops halfway, the next pass plans and audits the remainder.
func (svc *Service) RescheduleRetention(ctx context.Context, r Retention) (*RescheduleResult, error) {
	now := svc.opts.Clock.Now()
	nowUs, graceEnd := now.UnixMicro(), now.Add(RetentionChangeGrace).UnixMicro()
	res := &RescheduleResult{}
	var changes []reschedule
	var earliest int64
	// Keyset paging over (delete_after, id), the order of the retention index: every page is a range scan.
	var afterDue int64
	for afterID := ""; ; {
		rows, err := svc.s.R().ScheduledSessions(ctx, db.ScheduledSessionsParams{
			AfterDeleteAfter: sql.NullInt64{Int64: afterDue, Valid: true}, AfterID: afterID, Lim: scheduledPage})
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			afterDue, afterID = row.DeleteAfter.Int64, row.ID
			old := row.DeleteAfter.Int64
			if old <= nowUs || !row.ClosedAt.Valid {
				continue // already due: deleted as scheduled
			}
			target := time.UnixMicro(row.ClosedAt.Int64).Add(r.For(row.RetentionClass)).UnixMicro()
			next := target
			if target < old {
				next = max(target, min(old, graceEnd))
			}
			switch {
			case next == old:
				continue
			case next > old:
				res.Extended++
				res.ExtendedSegments += int(row.LiveSegments)
			default:
				res.Shortened++
				res.ShortenedSegments += int(row.LiveSegments)
				if next <= graceEnd {
					res.Due++
					res.DueSegments += int(row.LiveSegments)
				}
				if earliest == 0 || next < earliest {
					earliest = next
				}
			}
			changes = append(changes, reschedule{id: row.ID, old: old, new: next})
		}
		if int64(len(rows)) < scheduledPage {
			break
		}
	}
	if earliest != 0 {
		res.EarliestDeletion = time.UnixMicro(earliest).UTC()
	}
	stuck, err := svc.StuckSessions(ctx)
	if err != nil {
		return nil, err
	}
	res.StuckOpen = stuck
	if !res.Changed() {
		return res, nil
	}

	details := map[string]any{
		"default_retention": r.Default.String(), "retention_classes": slices.Clone(r.Classes),
		"sessions_shortened": res.Shortened, "segments_shortened": res.ShortenedSegments,
		"sessions_due": res.Due, "segments_due": res.DueSegments,
		"sessions_extended": res.Extended, "segments_extended": res.ExtendedSegments,
		"grace": RetentionChangeGrace.String(), "stuck_open_sessions": len(stuck),
	}
	attrs := []any{slog.Duration("default_retention", r.Default), slog.Any("retention_classes", r.Classes),
		slog.Int("sessions_shortened", res.Shortened), slog.Int("segments_shortened", res.ShortenedSegments),
		slog.Int("sessions_due", res.Due), slog.Int("segments_due", res.DueSegments),
		slog.Int("sessions_extended", res.Extended), slog.Int("segments_extended", res.ExtendedSegments)}
	if !res.EarliestDeletion.IsZero() {
		details["earliest_deletion"] = earliest
		attrs = append(attrs, slog.Time("earliest_deletion", res.EarliestDeletion))
	}
	if res.Shortened > 0 {
		svc.log.Warn("recording retention changed: recordings of closed sessions will be deleted earlier", attrs...)
	} else {
		svc.log.Info("recording retention changed: recordings of closed sessions are kept longer", attrs...)
	}
	if err := svc.s.W().TxNamed(ctx, "recording.retention_changed", func(tx *store.Tx) error {
		_, err := svc.opts.Audit.Append(ctx, tx, audit.Event{Actor: audit.System, Action: "recording.retention_changed",
			Target: audit.Target{Type: "config", ID: "recording.retention"}, Details: details})
		return err
	}); err != nil {
		return nil, err
	}
	for batch := range slices.Chunk(changes, 200) {
		if err := svc.s.W().TxNamed(ctx, "recording.retention_reschedule", func(tx *store.Tx) error {
			for _, c := range batch {
				if _, err := tx.Q.RescheduleSessionDeleteAfter(ctx, db.RescheduleSessionDeleteAfterParams{
					NewDeleteAfter: sql.NullInt64{Int64: c.new, Valid: true}, ID: c.id,
					OldDeleteAfter: sql.NullInt64{Int64: c.old, Valid: true}}); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// StuckSessions returns sessions (at most 100) that are still not closed StuckSessionAge after their grant ended.
// They never get a delete_after, so their recordings are kept until the session closes; it is logged.
func (svc *Service) StuckSessions(ctx context.Context) ([]string, error) {
	ids, err := svc.s.R().StuckOpenSessions(ctx, db.StuckOpenSessionsParams{
		EndedBefore: svc.opts.Clock.Now().Add(-StuckSessionAge).UnixMicro(), Lim: 100})
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		svc.log.Warn("access sessions are still open long after their grant ended; their recordings are not scheduled for deletion",
			slog.Int("sessions", len(ids)), slog.Any("session_ids", ids[:min(len(ids), 10)]))
	}
	return ids, nil
}
