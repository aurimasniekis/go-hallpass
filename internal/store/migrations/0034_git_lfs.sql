-- 0034_git_lfs: Git LFS through git remotes (R-18, ADR-0065). A git-lfs-transfer channel is an exec channel whose
-- git_service is 'git-lfs-transfer' and whose git_lfs_operation is the transfer direction ('download' needs git-read,
-- 'upload' needs git-write). Objects are recorded as timeline events (OID, size, result), never their content. A git
-- remote may restrict the host names its LFS and storage URLs may use (git_remote_json: {"lfs": {"hosts": [...]}}).
-- Access profiles opt in inside git_rules_json ("lfs": {"enabled": true}); absent means off, so no profile changes.
--
-- ssh_channels.git_service has a CHECK constraint, so the table is rebuilt (SQLite's documented procedure, with
-- foreign keys off so that dropping the old table does not cascade; recording_segments references it by name).

-- +goose NO TRANSACTION
-- +goose Up
PRAGMA foreign_keys = OFF;

BEGIN;

ALTER TABLE servers ADD COLUMN git_remote_json TEXT;

CREATE TABLE ssh_channels_new (
  id                TEXT PRIMARY KEY,
  connection_id     TEXT NOT NULL REFERENCES ssh_connections (id),
  access_session_id TEXT NOT NULL REFERENCES access_sessions (id),
  grant_id          TEXT NOT NULL REFERENCES grants (id),
  agent_id          TEXT NOT NULL,
  role_id           TEXT NOT NULL,
  kind              TEXT NOT NULL CHECK (kind IN ('shell', 'exec')),
  pty               INTEGER NOT NULL CHECK (pty IN (0, 1)),
  credential_ref    TEXT,
  state             TEXT NOT NULL CHECK (state IN ('opening', 'active', 'closed', 'failed', 'interrupted')),
  exit_status       INTEGER,
  exit_signal       TEXT,
  opened_at         INTEGER NOT NULL,
  closed_at         INTEGER,
  close_reason      TEXT,
  boot_id           TEXT NOT NULL,
  close_detail      TEXT,
  gateway_exit_code INTEGER,
  git_service       TEXT CHECK (git_service IS NULL OR
                      git_service IN ('git-upload-pack', 'git-receive-pack', 'git-upload-archive', 'git-lfs-transfer')),
  git_repo          TEXT,
  subsystem         TEXT CHECK (subsystem IS NULL OR subsystem IN ('sftp')),
  api_host          TEXT,
  git_lfs_operation TEXT CHECK (git_lfs_operation IS NULL OR git_lfs_operation IN ('download', 'upload')),
  CHECK ((coalesce(git_service, '') = 'git-lfs-transfer') = (git_lfs_operation IS NOT NULL))
) STRICT, WITHOUT ROWID;

INSERT INTO ssh_channels_new (id, connection_id, access_session_id, grant_id, agent_id, role_id, kind, pty, credential_ref,
  state, exit_status, exit_signal, opened_at, closed_at, close_reason, boot_id, close_detail, gateway_exit_code,
  git_service, git_repo, subsystem, api_host)
SELECT id, connection_id, access_session_id, grant_id, agent_id, role_id, kind, pty, credential_ref,
  state, exit_status, exit_signal, opened_at, closed_at, close_reason, boot_id, close_detail, gateway_exit_code,
  git_service, git_repo, subsystem, api_host
FROM ssh_channels;

DROP TABLE ssh_channels;

ALTER TABLE ssh_channels_new RENAME TO ssh_channels;

CREATE INDEX ix_chan_live_role ON ssh_channels (role_id, state);
CREATE INDEX ix_chan_live_agent_role ON ssh_channels (agent_id, role_id, state);
CREATE INDEX ix_chan_session ON ssh_channels (access_session_id, opened_at);
CREATE INDEX ix_chan_grant ON ssh_channels (grant_id, state);
CREATE INDEX ix_chan_state_boot ON ssh_channels (state, boot_id);
CREATE INDEX ix_chan_closed ON ssh_channels (closed_at) WHERE closed_at IS NOT NULL;

COMMIT;

PRAGMA foreign_keys = ON;

-- +goose Down
SELECT 'forward-only migrations: restore the pre-migration snapshot instead';
