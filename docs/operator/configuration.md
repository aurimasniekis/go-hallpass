# Configuration

HallPass reads one YAML file (`--config PATH` or `HALLPASS_CONFIG`) and then applies `HALLPASS_*` environment overrides.
The override name is the upper-cased YAML path joined with `_`, e.g. `ssh.listen` → `HALLPASS_SSH_LISTEN`. List values
are comma-separated (`HALLPASS_EGRESS_ALLOW_CIDRS=10.0.0.0/8,192.168.0.0/16`).

Validation is strict. Unknown YAML keys, unknown `HALLPASS_*` variables and out-of-range values are errors, and every problem
is reported at once. Run `hallpass config check --config FILE` before deploying, and `hallpass config env` to list every
override variable. Files over 1 MiB are refused.

Example: [`deploy/examples/hallpass.example.yaml`](../../deploy/examples/hallpass.example.yaml) (secret-free).

## Runtime modes

| Mode | Use | Restrictions |
|---|---|---|
| `production` (default) | All real deployments | `public_url` must be `https`. `kek.file` is required, absolute and outside `data_dir`. JSON logs only. All `dev.*` options, `storage.allow_network_fs` and development authentication are rejected. |
| `development` | Local development only | `public_url` may be `http` **only** for `localhost`/loopback. Without a KEK, a development KEK is generated inside the data dir (with a warning). `dev.*` features are allowed. |

## Reference

| Key | Default | Description |
|---|---|---|
| `mode` | `production` | Runtime mode. |
| `data_dir` | `/var/lib/hallpass` | Absolute path on a **local** filesystem (no NFS/SMB). Created `0700`. |
| `public_url` | — (required) | Externally reachable origin of the web console, e.g. `https://hallpass.example.com`. Used for OIDC callbacks and notification links. |
| `kek.source` | `file` | `file`, or `env` (base64 in `HALLPASS_KEK`; discouraged because environments leak into process listings and crash reports). |
| `kek.file` | `/etc/hallpass/kek` | Master key file (`0400`, outside `data_dir`). See `docs/operator/keys.md`. |
| `ssh.listen` | `:2222` | Agent-facing SSH listener. |
| `ssh.public_address` | — | Where agents connect, `host` or `host:port` (port 22 when omitted), e.g. `ssh.example.com` behind a 22 → 2222 redirect. Shown in the console's agent setup and `known_hosts` lines. Default: the `public_url` host with the `ssh.listen` port. |
| `ssh.max_unauthenticated` | `256` | Concurrent unauthenticated connections. |
| `ssh.max_unauthenticated_per_ip` | `16` | Concurrent unauthenticated connections per source IP. |
| `ssh.handshake_timeout` | `10s` | Deadline for handshake plus authentication. |
| `ssh.max_auth_tries` | `6` | Authentication attempts per connection. |
| `ssh.ban.enabled` | `true` | Ban sources after repeated failed authentication. Banned sources are disconnected before the SSH banner. |
| `ssh.ban.max_failures` / `ssh.ban.window` | `10` / `10m` | Failed authentications from one source (IPv4 address or IPv6 /64) within the window that trigger a ban. Plain TCP connects (health checks) never count. |
| `ssh.ban.duration` / `ssh.ban.max_duration` | `15m` / `24h` | First ban length; it doubles for each further ban of the source within 7 days, up to the maximum. |
| `ssh.ban.allow_cidrs` | `[]` | Sources never banned, for example agent subnets behind a shared NAT (one misconfigured agent would otherwise lock out the others). |
| `ssh.max_connections_per_agent` | `32` | Concurrent authenticated connections per agent. |
| `ssh.max_channels_per_connection` | `16` | Concurrent channels per connection. |
| `ssh.keepalive_interval` / `ssh.keepalive_max_missed` | `30s` / `3` | Keepalive probes on both SSH legs. |
| `ssh.idle_timeout` | `30m` | Close sessions with no traffic in either direction. |
| `ssh.dial_timeout` | `10s` | Outbound destination dial and handshake timeout. |
| `ssh.env_allow` | `TERM, LANG, LC_*` | Environment variables forwarded to destinations. Roles can extend it; a role edit to its `env_allow` applies to sessions that start after it. |
| `http.listen` | `:8080` | Web console, API and webhooks. |
| `http.tls_cert_file` / `http.tls_key_file` | — | Native TLS. Otherwise terminate TLS at a reverse proxy. |
| `http.trusted_proxies` | `[]` | CIDRs allowed to set `X-Forwarded-For`/`X-Forwarded-Proto`. |
| `http.metrics_listen` | — | Optional separate listener for `/metrics`. |
| `log.level` / `log.format` | `info` / `json` | `debug|info|warn|error`. `text` format is development-only. |
| `log.audit_file` | — | Optional file that receives every committed audit record as one JSON line (mode `0600`, append), for SIEM ingestion. The database hash chain stays authoritative. |
| `storage.min_free_bytes` / `storage.min_free_percent` | `2 GiB` / `5` | Free-space reserve. Below it, new sessions are refused. |
| `storage.alert_percent` | `80, 90` | Disk-usage alert thresholds. |
| `storage.pre_migration_snapshots` | `3` | Pre-migration `VACUUM INTO` snapshots kept. |
| `storage.allow_network_fs` | `false` | Development escape hatch. Rejected in production. |
| `recording.durability` | `group` | `group`: fsync at most every `flush_interval`. `strict`: fsync before forwarding. |
| `recording.flush_interval` | `250ms` | Group-commit interval (max 250 ms). |
| `recording.segment_max_bytes` / `recording.segment_max_age` | `64 MiB` / `1h` | Segment rollover thresholds. |
| `recording.queue_records` / `recording.queue_bytes` | `1024` / `1 MiB` | Bounded recorder queue per channel. |
| `recording.block_timeout` | `10s` | A channel blocked on recording longer than this is terminated. |
| `recording.default_retention` | `2160h` (90 days) | Default retention class. |
| `recording.retention_classes` | `[]` | Per-class retention overrides as `class=duration` entries, e.g. `sensitive=8760h`. Roles name their retention class; classes without an entry use `default_retention`. |
| `egress.allow_cidrs` | `[]` | Ranges destinations may resolve into. **Empty means no destination is reachable**. |
| `egress.allow_special_cidrs` | `[]` | Explicitly re-allow normally denied ranges (loopback, link-local, metadata). |
| `egress.source_addresses` | `[]` | The gateway's own egress IPs/CIDRs as destinations see them. Used for the suggested `from="…"` in login-key authorized_keys lines and firewall guidance. |
| `access.wait_timeout_default` / `access.wait_timeout_max` | `120s` / `15m` | How long `connect`/`exec` wait for approval. |
| `access.pending_expiry` | `30m` | Pending requests expire after this. |
| `access.duration_presets` | `5m,15m,30m,1h,3h,6h,24h` | Allowed grant durations (ascending). |
| `access.max_grant_duration` | `24h` | Global ceiling. |
| `access.requests_per_agent_hour` / `access.max_pending_per_agent` | `30` / `10` | Request rate limits. |
| `access.enforcement_tick` | `1s` | Enforcer ticker (bound: 5 s). |
| `access.min_remaining_to_connect` | `2s` | Grants closer to expiry than this don't start new channels. |
| `git.thin_push_bases.enabled` | `true` | Global switch for fetching a thin push's delta bases from the host (R-17, ADR-0064). `true`: access profiles may opt in. `false`: off for every profile. |
| `git.thin_push_bases.max_bases` | `256` | Bases wanted per fetch (1–256). |
| `git.thin_push_bases.max_fetch_bytes` | `8 MiB` | Whole upload-pack response per fetch (64 KiB–64 MiB). |
| `git.thin_push_bases.timeout` | `20s` | From the decision to fetch (revalidation and slot waits included) until the push's trailer decision (1s–2m). |
| `git.thin_push_bases.max_concurrent` | `4` | Simultaneous base fetches gateway-wide (1–64). |
| `git.thin_push_bases.max_concurrent_per_agent` | `1` | Simultaneous base fetches per agent, on top of `max_concurrent` (1–4; must not exceed `max_concurrent`). |
| `git.lfs.enabled` | `true` | Global switch for Git LFS through git remotes (R-18, ADR-0065). `true`: access profiles that opt in (`git.lfs.enabled` on the profile, default off) may use `git-lfs-transfer`. `false`: off for every profile; agents get "Git LFS is not supported through this gateway yet". See [Git LFS](#git-lfs-r-18). |
| `git.lfs.max_object_bytes` | `2 GiB` | Largest LFS object (1 MiB–64 GiB). A profile may only lower it. |
| `git.lfs.max_batch_objects` | `100` | Objects per batch command (1–1000). |
| `git.lfs.max_batches_per_channel` | `64` | Batch commands per `git-lfs-transfer` channel (1–10000); each is an authenticated call to the host. Further batches are answered with status 429. A profile may only lower it. |
| `git.lfs.max_bytes_per_channel` | `10 GiB` | Bytes one `git-lfs-transfer` channel may move in both directions, including discarded data of refused uploads (0 = unlimited, otherwise 1 MiB–1 TiB). A transfer that would exceed it is refused per object; a channel that overruns it by more than one object and 2 MiB is ended (exit 89). |
| `git.lfs.request_timeout` | `1m` | `git-lfs-authenticate` on the host and each batch and verify call (1s–10m). |
| `git.lfs.idle_timeout` | `1m` | Ends a channel while the gateway waits for the agent and nothing moves, and a storage transfer that makes no progress (5s–1h). |
| `git.lfs.allow_cidrs` / `git.lfs.allow_special_cidrs` | `0.0.0.0/0, ::/0` / `[]` | Ranges LFS and storage hosts may resolve into. These are separate from `egress.*`: the LFS guard is public-only, so private, loopback, link-local and metadata ranges stay denied unless re-allowed in `allow_special_cidrs`. |
| `auth.session_idle_timeout` / `auth.session_absolute_timeout` | `30m` / `12h` | Operator web sessions. |
| `auth.reauth_window` | `5m` | Recent-authentication window for sensitive actions. |
| `auth.password_min_bytes` | `12` | Minimum password length (max is fixed at 1024 bytes). |
| `telemetry.otlp_endpoint` | — | Optional OTLP/HTTP endpoint for traces. Metrics are exported only through Prometheus `/metrics`. |
| `telemetry.prometheus` | `true` | Expose Prometheus `/metrics`. |
| `shutdown.drain_timeout` | `30s` | Graceful drain before channels are closed. |
| `events.pulse.enabled` | `false` | Publish audit and session events to Pulse. See [events.md](events.md). |
| `events.pulse.url` | — | Pulse NATS endpoint, e.g. `tls://events.example.com:4222`. Production requires `tls://`. |
| `events.pulse.creds_file` | — | Pulse client `.creds` file; required when enabled. Keep it readable only by HallPass. |
| `events.pulse.ca_file` | — | Extra CA for the NATS TLS certificate. Empty uses the system roots. |
| `events.pulse.source` | `hallpass` | CloudEvents source of published events. |
| `console.terminal` | `true` | Administrators may open recorded web terminals on server roles from the console. `false` turns them off for everyone. |
| `rbac.auditor_address_read` | `false` | Auditors may read destination addresses. |
| `rbac.approver_recording_play` | `false` | Approvers may replay recordings. |
| `rbac.auditor_recording_export` | `false` | Auditors may export recordings. |
| `rbac.approvers_can_lockdown` | `false` | Approvers may enable lockdown (lifting stays administrator-only). |
| `dev.insecure_http`, `dev.auth`, `dev.seed_file` | off | Development-only features. Production rejects them. |

## Live reload (ADR-0069)

The keys below take effect on a reload (`systemctl reload hallpass` or `hallpass reload`) without a restart. Every other key needs a restart. How to reload, the exit codes and what a narrowing does to live sessions are in [reload.md](reload.md).

| Reloadable | Restart only |
|---|---|
| `egress.allow_cidrs`, `egress.allow_special_cidrs`, `egress.source_addresses`, `git.lfs.allow_cidrs`, `git.lfs.allow_special_cidrs`, `api_proxy.allow_cidrs`, `api_proxy.allow_special_cidrs` | Every other key, for example `ssh.dial_timeout`, `ssh.ban.allow_cidrs`, `api_proxy.enabled`, `git.lfs.enabled`, the listeners, `mode`, `kek.*` and `data_dir`. |

- A file that changes any restart-only key is rejected as a whole. Nothing is applied, and the lists in force stay.
- `HALLPASS_*` overrides apply on reload as they do at startup. A key that the environment sets keeps the environment's value, and the reload reports it as shadowed. Changing the environment needs a restart.
- `egress.source_addresses` changes the certificates issued after a reload and the `from=` lines suggested after it. Certificates already issued keep their `source-address` until they expire, and `from=` lines already installed on destinations do not change.
- Clients that do not use the egress guard are not affected: OIDC discovery and the remote-backup S3 client (they have their own `allow_private_network`), the Slack and Telegram notifiers, and the event shipper.

## Git LFS (R-18)

The gateway wiring, limits, recording, web console and REST API are implemented and tested, and the feature was verified against GitHub (ADR-0065; [evidence](../evidence/r18-lfs-github-2026-12-04.md)). An access profile uses
Git LFS only when its `git.lfs.enabled` is true (`download` needs git-read, `upload` git-write); a git remote may list
the LFS and storage host names it allows (`lfs.hosts`, exact names or `*.domain`). Both are set in the web console (the profile form and the git remote's **Git LFS hosts** card) or through the REST API
(the fields are in the OpenAPI schema); the Terraform provider follows separately. How-to:
[Git remotes](../../site/operators/git.md#git-lfs). A profile
is off unless it sets `git.lfs.enabled: true` explicitly, so agents get exit 82 for `git-lfs-transfer` on every
profile that has not opted in. Set `git.lfs.enabled: false` to keep the clearer "not supported" answer.
`git.lfs.max_batches_per_channel` (default 64, 1–10000; a profile may only lower it with `git.lfs.max_batches`) bounds the
batch commands of one channel, since each is an authenticated call to the host; further batches get status 429.

**Concurrency.** git-lfs opens up to 8 concurrent transfers by default (`lfs.concurrenttransfers`), for downloads as well as pushes. Each concurrent transfer is its own `git-lfs-transfer` SSH channel, and every such channel counts against `max_concurrent_per_agent` (default 2, `internal/inventory/roles.go`) for the role, so a multi-object upload or download can fail with `concurrency limit reached for this role`, depending on timing. During a push, the `git-receive-pack` channel counts too. Agents can run `git config lfs.concurrenttransfers 1` (a push then needs two channels), or operators can raise `max_concurrent_per_agent` (it must not exceed `max_concurrent`) on roles that use LFS. Design and limits:
[security/git-lfs.md](../security/git-lfs.md).

## Thin-push base fetch (R-17)

A thin push (git's default after a repack with bitmaps) can hide new commits behind deltas against commits that only the host
has. With this feature HallPass fetches those commits from the host and proves the push, instead of refusing it with the
`--no-thin` hint (ADR-0064, [security/thin-push-bases.md](../security/thin-push-bases.md)). It is **off by default**.

To allow it for one access profile:

1. Keep `git.thin_push_bases.enabled` at its default `true`. It is the operator switch: `false` turns the feature off for every
   profile, whatever the profiles say.
2. Set `thin_push_bases: true` on the git rules of the role (REST API, or the git profile fields of the web console). The role
   must also have `git-read` and `git-write`; otherwise the role is rejected with a `git.thin_push_bases` problem.

Rollback: set the profile's `thin_push_bases` back to `false`, or set `git.thin_push_bases.enabled` to `false`. A thin push is
then refused as in earlier versions, with the hint.

What a push of an opted-in profile does:

- It waits while HallPass asks the host for the missing commits, through a second session on the connection HallPass already
  has to the host (same credential and repository path). The host therefore logs one extra `git-upload-pack` under that
  credential. The request uses protocol v2 with `filter tree:0` and `deepen 1`, and asks for at most `max_bases` commits.
- The whole attempt, including revalidation and any wait for a slot, has `timeout` (20 s by default). After it the push is
  refused, and the pack checksum is withheld for no longer than that.
- Fetches are limited per agent (`max_concurrent_per_agent`) and gateway-wide (`max_concurrent`). A push that gets no slot
  within `timeout` is refused with result `busy`.
- Its outcome is recorded as `base_fetch` on the push event, with a result class (see
  [observability.md](observability.md#git-thin-push-base-fetches)). Bytes read from the host are added as `bytes_fetched` on
  `git.transferred`.
- Any failure leaves the push refused, with the hint.

Environment overrides: `HALLPASS_GIT_THIN_PUSH_BASES_ENABLED`, `HALLPASS_GIT_THIN_PUSH_BASES_MAX_BASES`,
`HALLPASS_GIT_THIN_PUSH_BASES_MAX_FETCH_BYTES`, `HALLPASS_GIT_THIN_PUSH_BASES_TIMEOUT`,
`HALLPASS_GIT_THIN_PUSH_BASES_MAX_CONCURRENT` and `HALLPASS_GIT_THIN_PUSH_BASES_MAX_CONCURRENT_PER_AGENT`.

Fixed limits, not configurable: a candidate delta's source and result must each be at most 1 MiB; retained candidate deltas
are capped at 16 MiB and 4096 entries, inside the 64 MiB commit-data budget.
