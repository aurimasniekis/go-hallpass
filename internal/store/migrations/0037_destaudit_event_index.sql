-- 0037_destaudit_event_index: tr_destaudit_retention (0014) looks up the destaudit record of every destination.exec
-- timeline event that retention clears. Without an index on timeline_event_id each event scanned the whole table inside
-- the write transaction, which blocked all writers for minutes on a large purge. The index is partial on the trigger's
-- own "purged_at IS NULL", so purged tombstone rows leave it.

-- ix_tl_uncleared (ADR-0074) holds only the timeline events whose payload is not cleared, so finding what is left of a
-- session does not read its already cleared events: the purge's final transaction stays short for large sessions.

-- +goose Up
CREATE INDEX ix_dar_timeline_event ON destaudit_records (timeline_event_id) WHERE purged_at IS NULL;
CREATE INDEX ix_tl_uncleared ON timeline_events (access_session_id) WHERE data_json != '{}';

-- +goose Down
SELECT 'forward-only migrations: restore the pre-migration snapshot instead';
