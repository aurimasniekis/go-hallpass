-- 0035_role_updated_index: the enforcer's role reconciliation cursor (ADR-0067 §4) pages server_roles by
-- (updated_at, id), like the grant cursor; this index serves that keyset.

-- +goose Up
CREATE INDEX ix_role_updated ON server_roles (updated_at, id);

-- +goose Down
DROP INDEX ix_role_updated;
