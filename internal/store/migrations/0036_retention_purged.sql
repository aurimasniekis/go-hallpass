-- 0036_retention_purged: retention changes apply to closed sessions already scheduled (ADR-0073). purged_at records
-- when the retention job finished a session (segments deleted, timeline payloads cleared). The job selects only
-- sessions not yet purged, so finished sessions no longer fill its batch, and a changed retention is never applied to
-- a session whose recordings are already gone. Sessions that were finished before this migration are backfilled:
-- past delete_after, no segment left that is not deleted, and no timeline payload left.

-- +goose Up
ALTER TABLE access_sessions ADD COLUMN purged_at INTEGER;

UPDATE access_sessions SET purged_at = CAST(strftime('%s', 'now') AS INTEGER) * 1000000
WHERE state = 'closed' AND delete_after IS NOT NULL AND delete_after < CAST(strftime('%s', 'now') AS INTEGER) * 1000000
  AND NOT EXISTS (SELECT 1 FROM recording_segments r WHERE r.access_session_id = access_sessions.id AND r.state != 'deleted')
  AND NOT EXISTS (SELECT 1 FROM timeline_events t WHERE t.access_session_id = access_sessions.id AND t.data_json != '{}');

CREATE INDEX ix_sessions_retention ON access_sessions (delete_after) WHERE state = 'closed' AND purged_at IS NULL;

-- +goose Down
SELECT 'forward-only migrations: restore the pre-migration snapshot instead';
