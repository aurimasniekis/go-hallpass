# Changelog

All notable changes to HallPass are documented in this file. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions follow the policy in
[docs/VERSIONING.md](docs/VERSIONING.md) (Semantic Versioning for the binary, with separate versioning for the REST API,
agent JSON schemas, the recording format and the database schema).

## [Unreleased]

### Fixed

- Destination audit reports that arrive after retention purged their session are no longer stored. Before, such a late
  report added a timeline event and sealed exec details that retention never cleared. HallPass now refuses the record
  as `session_purged`, ingests the rest of the batch and audits the count (`destaudit.records.rejected`, ADR-0075).
  Details already stored by such a report are not removed by this fix.

## [0.12.1] - 2026-12-22

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Upgrade notes

Migration 0037 builds two indexes before the server serves: about 6 s and 260 MB at 4 million timeline events. It also takes the automatic pre-migration snapshot and runs the integrity check, so allow startup time and disk space for them. The migration is forward-only: to go back, restore a backup taken before the upgrade with the previous binary.

### Added

- The recording retention job logs one summary line per run: sessions processed, purged and skipped, segments deleted,
  bytes freed and duration.

### Fixed

- A large retention purge no longer blocks new sessions and the writable readiness check. Clearing timelines scanned all
  destination audit records once per exec event; it now uses an index (migration 0037), skips events already cleared,
  and clears large sessions in short transactions with pauses between them (ADR-0074).

## [0.12.0] - 2026-12-20

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Upgrade notes

- **Take a backup first** (see [docs/operator/backup.md](docs/operator/backup.md)). Recordings are deleted permanently, and a
  backup made by this release cannot be restored by an older binary.
- **Overdue recordings are deleted about 10 minutes after the first start.** This includes the backlog that the purge bug
  below held back. Recordings older than the current retention are deleted about 24 hours after the first start at the
  earliest. See [docs/operator/recording.md](docs/operator/recording.md).
- **Migration 0036 is forward-only.** It adds `access_sessions.purged_at`. There is no down migration: to go back, restore
  a backup taken before the upgrade with the previous binary.
- **New backups are HPBAK1 v2** (zstd-compressed database snapshot). Older binaries cannot read them, so do not downgrade
  if you need to restore backups made by this release. Keep a 0.12.0 or later binary wherever you restore.

### Changed

- Recording retention: a changed `recording.default_retention` or `recording.retention_classes` now applies at the next
  start to every closed session that is scheduled and not yet due, not only to sessions closed after the change.
  Recordings that a shorter retention makes due are deleted 24 hours after the start at the earliest; the change is
  logged and audited (`recording.retention_changed`) with the number of sessions and segments affected before anything
  is deleted (ADR-0073, security-relevant). Database migration 0036 adds `access_sessions.purged_at`.
- Remote backups compress the database snapshot with zstd before it is sealed (ADR-0071, security-relevant). New
  backups are HPBAK1 header version 2 with `comp=zstd`, bound into the frame authentication data. Existing version 1
  backups and their manifests still restore. Older binaries refuse version 2 backups.

### Fixed

- `hallpass reload --status` exits 3 when the server needs a restart (ADR-0072, security-relevant). It used to exit 4
  whenever the process identity could not be checked, which hid that result from configuration management. Now only a
  proven mismatch (a status file from before a reboot, or a stale process) exits 4; an unverifiable identity prints a
  warning and reports the status file's result. A reload that signals the server is unchanged and still refuses when the
  identity cannot be verified.
- Retention queries use the retention index, and rescheduling pages through sessions by key instead of re-reading
  from the start.
- A session with a segment skipped for an invalid ID is no longer marked purged.
- Recording retention stopped deleting once more than 100 sessions were due: it re-selected the same, already deleted
  sessions on every run. Finished sessions are now marked purged and skipped.
- Sessions still open an hour after their grant ended are logged as a warning, since their recordings are never
  scheduled for deletion.

## [0.11.2] - 2026-12-13

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Changed

- The updated `golang.org/x/crypto/ssh` (v0.60.0) now rejects SSH host certificates that list no principals. Operators
  who use host certificates without principals must reissue them with principals.

### Fixed

- Git push gate: with force-push blocked, a fast-forward of an existing branch to a commit the host already has (for
  example, a merge first pushed to another branch) is still refused, because git does not send that commit and
  HallPass cannot read its history. The refusal now says so and tells the agent to merge it on top of the branch with
  `git merge --no-ff` and push that merge, instead of the generic "push new commits on top of the branch". A merge of
  main into a branch, pushed to that branch, was and is accepted; both cases now have end-to-end tests with real git
  (ADR-0070).

### Security

- GO-2026-7052: excessive CPU use in `ReverseProxy` when forwarding many trailers. HallPass now builds with Go 1.27.5
  (`go.mod`, `tools/go.mod`, the container build image and the helper images of the scripts) and `golang.org/x/net`
  v0.64.0, which fix the standard library and `x/net` HTTP/2 code the API proxy relies on. Also updated the
  `golang.org/x/crypto`, `sync`, `sys` and `text` modules to their latest releases.

## [0.11.1] - 2026-12-05

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

This is the first published release with the changes of 0.11.0 (not published), see 0.11.0 below: live reload of the
egress configuration (`systemctl reload hallpass`, `hallpass reload`, `SIGHUP`), `SIGHUP` now reloads instead of
stopping the gateway, config files over 1 MiB are refused, and the upgrade note about restarting once.

### Fixed

- API proxy: a request in flight when its tunnel channel ends (role edit, revocation, expiry) is always answered with
  `503 access_ended`. When the API's answer to the cancellation raced it, the proxy could close the tunnel connection
  without any response, so the client saw EOF, and an HTTP client retried an idempotent request on a new tunnel (where
  the policy refused it again). Response data the transport hands over after the cancellation is no longer forwarded.
- Git LFS: a download stops being forwarded once its channel has ended. A packet read before the cancellation is not
  written after it.

## [0.11.0] - 2026-12-05

> **Not published.** The release gate failed, so this version was not published; these changes ship in 0.11.1.

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- Live reload of the egress configuration (ADR-0069, R-20). `systemctl reload hallpass`, `hallpass reload` (exit codes 0–4, `--status`) and `SIGHUP` re-read the configuration file and apply the egress allow lists without a restart: `egress.allow_cidrs`, `egress.allow_special_cidrs`, `egress.source_addresses`, `git.lfs.allow_cidrs`, `git.lfs.allow_special_cidrs`, `api_proxy.allow_cidrs` and `api_proxy.allow_special_cidrs`. A file that changes any other key is rejected as a whole (exit 3: restart required).
- A reload that narrows a list ends live SSH channels to a destination that is no longer allowed (end reason `egress_changed`, exit 87) and closes pooled connections of the API proxy and Git LFS to such addresses. A widening applies to new connections only.
- `GET /api/v1/system/egress` serves the lists of the running guards and a `reload` object (generation, attempt, last result and error class, times). The console's egress view shows the same.
- Metrics `hallpass_config_reloads_total`, `hallpass_config_last_reload_successful`, `hallpass_config_last_reload_timestamp_seconds` and `hallpass_config_last_successful_reload_timestamp_seconds`; audit events `config.reloaded` and `config.reload_failed`; the status file `reload-status.json` in the data directory.
- Operator docs: [reload](docs/operator/reload.md) and [configuration management](docs/operator/configuration-management.md), with an Ansible pattern that validates, reloads, reads `--status` and restarts on exit code 3 only.

### Changed

- **`SIGHUP` reloads the configuration instead of stopping the gateway.** Before, an unhandled `SIGHUP` ended the process. systemd counts that as a clean exit, so `Restart=on-failure` did not bring the gateway back, and it stayed down until someone started it again. To stop the gateway, send `SIGTERM` (for example with `systemctl stop`).
- Configuration files over 1 MiB are refused with an error, instead of being truncated.
- `hallpass reload` (lock-probe path, without `--pid`) now refuses with exit 4, signalling nothing, unless it runs in the
  server's PID namespace and the lock holder's boot ID and start ticks match those in `reload-status.json`
  (ADR-0069). Run it inside the server's container (`docker exec`).
- **Upgrade note:** a server started before this change writes a status file without the identity fields, so
  `hallpass reload` without `--pid` exits 4 with "predates the identity check" until the server is restarted. `--pid`
  keeps working.

## [0.10.0] - 2026-12-04

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

This release makes role edits take effect on live work (ADR-0067, R-19): removing a capability or repository a running
channel uses, or changing its remote user, recording or push settings, now ends that channel within 5 seconds instead of
only affecting new ones. API tunnels also end per channel, so a grant that ends or a role that loses `api` no longer
takes down the tunnel's other profiles unless one of its responses is still streaming (the client then reconnects).

### Added

- Enforcer re-check of live channels after a role edit (ADR-0067 T3, R-19): a coalescing re-check worker whose deadlines
  count from the edit (from its detection when the database cursor finds it) (a pass that cannot finish within 2 s ends
  the unchecked channels, fail closed), the same admission check as for a new channel, a canonical fingerprint of the
  settings a running channel uses (an identical re-save ends nothing), and the end reason `role_changed`. New metrics:
  `hallpass_enforcer_role_rechecks_total`, `hallpass_enforcer_role_recheck_duration_seconds`,
  `hallpass_enforcer_role_recheck_queue` and `hallpass_enforcer_reconcile_errors_total` (failed reconciliation passes of
  every enforcer cursor).
- Database: migration 0035 adds an index on `server_roles (updated_at, id)` for the role cursor.

### Changed

- Role edits end the running work they change (ADR-0067). Removing a capability a channel uses (`shell` or `pty` for a
  shell, `exec`, `file-transfer`, `git-read`, `git-write`), the Git LFS opt-in, or a repository the channel covers,
  and changing its remote user, recording settings, push rules or Git LFS limits, ends that channel within 5 s, with
  exit 87 and the notice `access ended (role_changed)`. An identical re-save, a cosmetic edit, and changes to
  `env_allow`, durations, approvals, retention and concurrency limits end nothing; `env_allow` applies when a session
  starts.
- An SSH or git channel that is refused at open because its role was edited meanwhile is now recorded with the role,
  its version and a `role_changed` detail (`role_changed_detail` in the close data), instead of only "access ended
  before the channel started". The agent still sees `access_ended` (exit 87).
- API tunnels end per channel. A grant that ends or expires, or a role that loses the `api` capability, ends only the
  tunnel channel of that access profile; the tunnel and its channels for other profiles keep working (except when a
  response is cut, see below). A request of the ended channel that is in flight is cancelled, and one still waiting for
  its response gets the usual "access ended" response (HTTP 503 with `access_ended`, as a tunnel has no exit code).
  Triggers that concern the whole agent (a revoked key, lockdown, a disabled agent) still end every channel of the
  tunnel.
- API tunnels: a response that is already streaming when its access ends is cut off: a body that ends after its request
  was cancelled is always aborted, never passed off as complete, so the agent sees a broken stream and the timeline
  records the abort. Cutting a response closes the tunnel's connection, so the channels of the other access profiles end
  too, are recorded with the close reason `response_aborted` (not `client_closed`), and the client reconnects.
- Docs: the API descriptions of role edits and the `help exit-codes` text for exit 87 now match ADR-0067: a role edit
  that changes a running channel ends it within 5 s (not only new channels), and exit 87 covers lockdown and
  `role_changed`.

### Fixed

- A termination arriving while a channel registers with the enforcer can no longer race the channel close when
  registration fails (exec and Git LFS).
- A Git LFS session no longer races its own termination notice at session end: the final half-close of the agent
  channel now waits (bounded to 2 s) for a notice still being written, as the other session paths already did, and a
  termination that arrives after the channel was finished writes no notice at all.

### Security

- Role edits now end affected live channels (ADR-0067). `UpdateRole`, `SetRoleEnabled` and `DeleteRole` publish
  `role.changed`, and the enforcer re-checks the live channels of the changed role. A channel whose profile no longer
  allows what it does, or whose fingerprinted settings changed, ends within the 5 s enforcement bound with reason
  `role_changed` (gateway exit 87), an `activity.terminated` audit event by the system and a classified `detail` on
  the timeline's `channel.exited`. A check that fails or misses its deadline ends the channel (fail closed). A lost
  event is caught by a database cursor within one tick, but a failing reconciliation query is not fail-closed. An API
  tunnel drops its cached access profiles on the change. Server-level settings are not keyed by role; the two host
  bullets below and THREAT_MODEL T-27 to T-29 describe them.
- API tunnels: every request now checks that the target is still enabled and still covers the tunnel's host (the same
  check as at `CONNECT`), so a host removed from an API target is refused on the next request, within 2 s, instead of
  keeping the profile's credential flowing to it until the tunnel closes (R-19 (d)).
- Git LFS: the remote's LFS host list is re-read before every batch, so a host removed from the git remote while a
  channel is open is refused on the channel's next batch, and a disabled or deleted server refuses it (R-19 (d)).
- Git: a git command that waited for an access approval ran under the access profile as it was when the command
  started, not as it was when the request was approved (HP-SSH-025, G-3). An operator who narrowed the profile while
  the request was pending (removed the repository, forbade force-pushes, protected a branch, lowered or turned off the
  Git LFS limits) and then approved it did not get the narrower rules for that command. The channel admission check
  now re-matches the repository against the profile as it is when the channel is registered, after the wait, and the
  push rules and Git LFS limits come from that same profile. A repository the profile no longer covers is refused like
  an unknown one (exit 82, "repository not found or not permitted").

## [0.9.0] - 2026-12-04

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

This release adds two git features, thin-push base fetch (ADR-0064, R-17) and Git LFS through git remotes (ADR-0065,
R-18). **Both are opt-in per access profile and off by default**: a profile that does not enable them behaves as in
0.8.1 (thin pushes that cannot be proved are refused; Git LFS is refused).

### Added

- Thin-push base fetch (ADR-0064, R-17), opt-in per access profile and off by default. After a repack with bitmaps
  (`git gc`, `git maintenance`), git can send new commits as a thin pack, and a push of a branch update that HallPass
  cannot prove from the pushed commits used to be refused. With the profile's `thin_push_bases` opt-in (it needs
  `git-read` and `git-write`), HallPass fetches the missing commit delta bases from the git host over a second session
  on the same connection (protocol v2, `filter tree:0`, `deepen 1`), proves the fast-forward and lets the push
  through. Any other outcome is refused as before, with the `--no-thin` hint. The outcome is recorded on the push
  event as `base_fetch` and in `hallpass_git_base_fetch_total`.
  - Configuration: the `git.thin_push_bases` section and the per-profile `thin_push_bases` field were added in 0.8.0
    and now take effect. The section (`enabled`, `max_bases`, `max_fetch_bytes`, `timeout`, `max_concurrent`,
    `max_concurrent_per_agent`) is validated at load; the field is set in the REST API and the web console. See
    docs/operator/configuration.md and docs/operator/observability.md.
  - Metrics: `hallpass_git_base_fetch_total`, `hallpass_git_base_fetch_duration_seconds` and
    `hallpass_git_base_fetch_bytes` (registered in 0.8.0, not emitted then) are now emitted.
- Git LFS through git remotes (ADR-0065, R-18), opt-in per access profile and off by default. It is tested with
  git-lfs 3 against a local LFS server and verified against GitHub (see docs/evidence/r18-lfs-github-2026-12-04.md).
  The opt-in is available in the web console and through the REST API; the Terraform provider follows.
  - The gateway serves `git-lfs-transfer <remote>/<owner>/<repo>.git download|upload` and acts as the LFS client
    towards the host: it runs `git-lfs-authenticate` there over the profile's SSH connection and calls the host's
    batch API and storage URLs itself, through a public-only egress guard. Host tokens and URLs never reach the agent
    or the records.
  - Access: the profile's `git.lfs.enabled` opt-in (default off; accepted by the REST API and documented in the
    OpenAPI schema), `git-read` for downloads and `git-write` for uploads. The profile may lower the object limit,
    and the git remote may restrict LFS and storage host names (`lfs.hosts`). Database migration 0034 adds both,
    with the channel's LFS operation.
  - The `git.lfs` config section: `enabled` (default true), `max_object_bytes` (2 GiB), `max_batch_objects` (100),
    `max_batches_per_channel` (64; a profile may lower it with `git.lfs.max_batches`), `max_bytes_per_channel`
    (10 GiB), `request_timeout` and `idle_timeout` (1m), `allow_cidrs` and `allow_special_cidrs`.
  - `git.lfs.batch` is also published to Pulse as `evt.hallpass.session.git.lfs.batch` (counts, sizes and status
    only; no URLs, headers or tokens). `git.lfs.object` stays in the timeline, like `file.operation`.
  - Timeline events `git.lfs.batch` and `git.lfs.object` (OIDs, sizes, results, storage host names) and the
    metrics `hallpass_git_lfs_objects_total` and `hallpass_git_lfs_bytes_total`.
  - **Concurrency note.** git-lfs runs up to 8 concurrent transfers by default, for downloads as well as pushes, while
    the role default `max_concurrent_per_agent` is 2. A multi-object upload or download can therefore fail with
    `concurrency limit reached for this role`. Agents can run `git config lfs.concurrenttransfers 1`, or operators
    can raise the limit for roles that use LFS.

### Changed

- Git LFS: with `git.lfs.enabled` true (the default), `git-lfs-transfer` now gets exit 82 (`repository not found or
  not permitted`) unless a profile has opted in, instead of the "not supported" message. Set `git.lfs.enabled: false`
  to keep that message. `git-lfs-authenticate` from agents is still refused, now with a hint to use git-lfs 3.0 or
  newer.
- Docs: the threat model, security guarantees, test strategy and the Git LFS design document are brought up to date,
  and the operator and agent docs explain the LFS concurrency limit above.

### Fixed

- Git LFS upstream authentication: `git-lfs-authenticate` sent the repository path in single quotes, which GitHub
  rejects (`invalid repository`, exit 1), so LFS through the gateway failed against GitHub. The path is now sent bare,
  and only after it matches a strict allowlist (letters, digits, `.`, `_`, `-`, `/`). A path containing `..`, a
  segment that is `.` or a segment starting with `-` is refused before the command is built.

### Security

- Pack scanning memory budget: a delta that waits for its base is charged to the 64 MiB commit-data budget by the
  result size it declares before it is applied, and a delta that fails to apply is charged too, so candidate deltas
  cannot allocate past the budget. The change was made within the thin-push work and no release contains the code
  without it.

## [0.8.1] - 2026-12-03

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

0.8.0 was tagged but never published: the release image scan stopped it on the golang.org/x/net vulnerability below. Its
changes ship in this release; see the 0.8.0 section.

### Security

- Dependency `golang.org/x/net` is bumped from v0.61.0 to v0.62.0, fixing CVE-2026-78661 (HIGH): a denial of service
  through crafted HTML in `golang.org/x/net/html`.
- Dependency `github.com/klauspost/compress` is bumped from v1.20.1 to v1.20.2, fixing GO-2026-6865 /
  GHSA-fpmh-frq8-7rj8 (a zstd panic on two-block frames). It is linked in through the NATS client; HallPass does not
  call the affected code.

## [0.8.0] - 2026-12-03

> **Not published.** The release image scan found CVE-2026-78661 in golang.org/x/net; these changes ship in 0.8.1.

### Added

- Thin-push base fetch, **groundwork only. Stored and validated, nothing reads it yet, and no push fetches bases.**
  It prepares the design in ADR-0064 (accepted 2026-11-20, not implemented):
  - The `git.thin_push_bases` config section (`enabled`, `max_bases`, `max_fetch_bytes`, `timeout`,
    `max_concurrent`, `max_concurrent_per_agent`), validated at load (#16–#18).
  - The per-profile `thin_push_bases` field in the REST API and the web UI (off by default; it needs git-read and
    git-write).
  - The metrics `git_base_fetch_total`, `git_base_fetch_duration_seconds` and `git_base_fetch_bytes` (registered, not
    emitted yet).

### Changed

- Git LFS: `git-lfs-transfer` and `git-lfs-authenticate` now get a clear `Git LFS is not supported through this gateway
  yet` refusal (exit 81, usage) with no access request and no contact with the git host, instead of the server-alias
  error with a misleading `use: exec git-lfs-transfer -- …` hint. git-lfs 3 shows the message instead of failing
  obscurely. Work that does not touch LFS content can use `GIT_LFS_SKIP_SMUDGE=1` and `lfs.locksverify=false`. Real
  support is designed in ADR-0065 (accepted, not yet implemented).

### Fixed

- Git push gate: the fast-forward proof reads commit headers exactly as git does. A pushed commit whose headers git
  would read differently, or not at all, no longer counts toward the proof, so with force-push off a branch update
  that depends on it is refused.
- Git: when force-push is blocked, a real fast-forward pushed after a repack with reachability bitmaps (`git gc`,
  `git maintenance`) was refused with `cannot prove a fast-forward from the pushed commits` and no hint. In that
  case git sends new commits as deltas against commits already on the host (a thin pack), and HallPass cannot read
  them. Such updates are still refused, but the message now tells the agent to push again with
  `git push --no-thin`, which is proven and goes through. On 0.7.4, `git push --no-thin` works the same way. The
  agent guide, the operator git docs and ADR-0063 describe the case; reading the missing commits from the host
  is designed in ADR-0064 (accepted, not implemented); see Added.

### Security

- Dependabot alert #11 (critical, npm `cross-spawn` before 7.1.0: command injection when spawning batch files on
  Windows): the web UI's lockfile now resolves `cross-spawn` 7.1.2 through a pnpm override. It is a development-time
  dependency (of eslint) only. It is not in the HallPass binary or the embedded web UI, and the documentation site does
  not use it.
- Go 1.27.4 (GO-2026-6859, net/http): an HTTP/1 server could crash from a race in `MaxBytesReader` header handling.
  HallPass now builds and tests with Go 1.27.4 (`go.mod`, `tools/go.mod`, the container build image and the helper
  images in the smoke and recovery scripts). govulncheck reported the vulnerability on Go 1.27.3.

## [0.7.4] - 2026-10-29

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Fixed

- API proxy: a `hallpass-api` call to an auto-approved access profile that requires a reason was refused with
  `approval_pending` although policy approved it at once, so `hallpass-api` waited and ran the whole command a second
  time (non-idempotent commands ran twice). The proxy now uses the grant and forwards the first call.

## [0.7.3] - 2026-10-29

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Changed

- `hallpass-api` keeps the `NO_PROXY` entries you set (after its own `localhost`, `127.0.0.1`, `::1`; `*` is
  ignored) instead of replacing them, so `NO_PROXY=tuf-repo-cdn.sigstore.dev,… hallpass-api -- gh attestation verify …`
  reaches public hosts that are not API targets directly.
- `help api`, the agent guide and the skill explain how to reach such public hosts, which need no credentials, and
  never to add them to a target with a credential.
- The git docs say how the access profile is chosen without `<remote>+<profile>` (an active grant first, then
  auto-approved, then requestable, ties by name) and show how to keep two identities apart with pinned remotes and
  git's `includeIf`.

## [0.7.2] - 2026-10-29

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

0.7.1 was tagged but never published: the release image scan stopped it on the go-jose vulnerability below. Its
changes ship in this release: agents can name the git access profile in the SSH user
(`git clone github+acme-push@center:github/acme/api.git`); see the 0.7.1 section of the changelog.

### Changed

- The GitHub API target preset also lists `results-receiver.actions.githubusercontent.com`, where GitHub Actions logs
  (`gh run view --log`, `…/actions/{runs,jobs}/{id}/logs`) redirect. Without it the proxy refused the redirected
  request. Existing GitHub targets keep their hosts: add this one exact host to fetch logs, never
  `*.blob.core.windows.net` (it would send the GitHub token to any Azure storage account). The API targets page has
  complete GitHub and Cloudflare examples.

### Security

- go-jose 4.1.6 (CVE-2026-116587, HIGH): a crafted JWK set could make JWK parsing use excessive resources. HallPass
  parses the JWKs of configured SSO (OIDC) providers. govulncheck finds no reachable call; the release image scan
  (Trivy) flagged the dependency.

## [0.7.1] - 2026-10-28

> **Not published.** The release image scan found CVE-2026-116587 in go-jose; these changes ship in 0.7.2.

### Added

- **Git: pick the access profile in the SSH user.** `git clone github+acme-push@center:github/acme/api.git` uses only
  the access profile `acme-push` (reusing or requesting its grant), like `sftp <server>+<role>@center`. If that
  profile does not cover the repository or the operation, git gets `repository not found or not permitted`, with no
  fallback to another profile. The remote URL now carries the choice, so a wrapper or separate sessions per profile
  are no longer needed. Without `+<profile>` nothing changes.

### Changed

- For git, an SSH user containing `+` is no longer ignored: it must be `<remote>+<profile>` with the remote of the
  repository path, otherwise git gets a usage error (exit 81). Before, any user name was ignored for git.

## [0.7.0] - 2026-10-27

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- **Agent sessions.** Several conversations of one agent (for example several Claude Code sessions sharing a key) no
  longer share access. A command names its session with `HALLPASS_SESSION` or Claude Code's `CLAUDE_CODE_SESSION_ID`
  (add `SendEnv CLAUDE_CODE_SESSION_ID HALLPASS_SESSION` to the gateway's `Host` entry); requests and grants belong to
  that session and another session cannot use them. Approval messages and the request pages show the session, and
  `whoami` reports it. `hallpass-api` and `api env` carry it for API calls. Commands without a session share the
  agent's default session, as before. The session is stated by the agent: it separates conversations, it is not a
  security boundary.
- Database migration 0033 (adds the session to requests, grants and connections).

### Fixed

- The API proxy tunnel (`hallpass-api`, and the documented `ssh -fN -L …:hallpass:443`) never opened with the
  documented agent ssh configuration, whose `ClearAllForwardings yes` also drops forwards given on the command line.
  The tunnel now passes `-o ClearAllForwardings=no`.
- The Claude Code plugin version now follows HallPass releases (0.7.0), so installed plugins pick up skill updates; it
  had stayed at 0.1.0 since the first release.

## [0.6.1] - 2026-10-27

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- `hallpass-api --role <profile>` and `api env --role <profile>`: use one API access profile only. Without it the
  proxy picks a profile per call (active grant, then auto-approved, then requestable), so a target with an
  auto-approved profile never asked for another one that allows the same call. With a named profile, calls it does not
  allow are refused instead of falling back, and requests are filed for that profile. `api env --role` puts the
  profile into the proxy URL (`http://<profile>@127.0.0.1:18080`).

## [0.6.0] - 2026-10-27

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- **API targets.** Agents call HTTPS APIs (GitHub, Cloudflare, Google Cloud, or any API with a bearer, header or Basic
  credential) with their usual tools through the API proxy: `ssh -fN -L 18080:hallpass:443 <gateway>`, then
  `eval "$(ssh <gateway> api env)"`. HallPass replaces the agent's token with the access profile's credential, which
  agents never see, and allows each request only under a grant and the profile's rules (method, host, path patterns,
  and GraphQL query versus mutation). Every call is recorded in the session timeline (method, path, status, sizes;
  no bodies). Each target has its own CA, name-constrained to its hosts. New `api ca` and `api env` gateway commands,
  `kind: api` servers, `api` rules on roles and the `/roles/{id}/api-credential` and `/servers/{id}/api-ca` endpoints.
- **`hallpass-api`**, an agent-side wrapper in the release archives:
  `hallpass-api --gateway center --reason "…" -- gh issue comment 42 --body "…"` opens the tunnel and sets the proxy
  variables for that one command, and reports the command line. A call that needs approval is filed as a request that
  shows approvers the command next to the reason; `hallpass-api` waits for the decision and runs the command again.
  The reported command is also recorded with every API call in the session timeline.
- `api_proxy` configuration: `enabled` (default true), and the addresses API hosts may resolve to (public only by
  default).

### Security

- The gateway now accepts one kind of SSH forward: a local forward to the name `hallpass`, which reaches only the API
  proxy. Every other forward is still refused. HallPass holds API tokens and can read the API responses it forwards;
  give each access profile a least-privilege token.

## [0.5.0] - 2026-10-26

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- **Operators and API tokens from Terraform.** Administrator API tokens may create operators, set their roles,
  operator groups and enabled state, and link single sign-on identities and chat accounts; they may also issue, read and
  revoke tokens of their own. A token cannot change the roles or enabled state of the operator it acts for.
- `GET /api/v1/system/egress` shows the egress settings from the configuration file (read-only).

### Changed

- An administrator may issue an API token with **any** role, for example Auditor for a read-only integration, without
  holding that role. The token works while its creator stays an administrator.
- Revoking an API token also revokes the tokens it issued. A token issued by a token cannot issue tokens.

### Security

- Administrator API tokens can now manage operators without recent sign-in or MFA, so a leaked administrator token can
  create or re-link an approver account and approve requests with it. Use the least role an integration needs and
  review operator changes made through tokens.

## [0.4.0] - 2026-10-26

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- **Events to Pulse.** With `events.pulse` configured, HallPass publishes every audit event (`evt.hallpass.<action>`,
  for example `evt.hallpass.request.approved`) and agent session events (`evt.hallpass.session.*`: connections,
  channels, exec, git and file-transfer summaries, session closed) to [Pulse](https://github.com/aurimasniekis/go-pulse)
  over NATS JetStream. Events are written in the same transaction as the change, carry a stable ID for de-duplication
  and wait while Pulse is unreachable; HallPass never blocks on it. Encrypted audit details, command text and terminal
  content are never published. Off by default; see `docs/operator/events.md`.

## [0.3.0] - 2026-10-26

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- **Default sign-in provider.** The sign-in page can go straight to one SSO provider instead of showing the sign-in
  options (**Administration → Authentication → Default sign-in**, `direct_provider` in `/api/v1/settings/auth`).
  `/login/password` always shows every sign-in method, including email and password, as the fallback. The page still
  shows the options after a failed SSO sign-in and right after signing out.

## [0.2.1] - 2026-10-25

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Fixed

- **The console works on phones.** Below tablet width the navigation opens from a menu button and the header stays in
  place; on phones every table shows one card per row, with the row's actions and details kept. No page scrolls
  sideways any more.
- Re-authenticating through single sign-on before a sensitive action no longer shows a red "recent authentication
  required" error while the browser goes to the identity provider.
- A request the browser abandons (for example when a page navigates away) is no longer logged as an error; it is
  logged at debug level with status 499. Failed API operations log the status actually sent instead of 400.
- Startup no longer warns "recording key slot repaired from the database copy" for every recording made since the last
  start. Writing the second key slot of a healthy recording is routine and is now logged once, at info level; the
  warning stays for slots that actually stopped working.

## [0.2.0] - 2026-10-25

> **Recording format, backup format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- **Backups to object storage.** HallPass backs itself up on a schedule to an S3-compatible bucket (AWS S3,
  Cloudflare R2, MinIO and others): **Administration → Backups**, `/api/v1/system/backups`, or the Terraform
  `hallpass_backup_target` resource. The database snapshot is encrypted before upload; recordings, already encrypted,
  are uploaded once and shared by later backups. Retention keeps the newest backups plus one per day. Every run is
  listed with its result, and `hallpass_backup_remote_*` metrics track them. `hallpass backup remote-list` and
  `remote-download` restore a backup on a new host with the KEK.
- The agent page shows how to set up the agent's machine: the key command, the gateway's `known_hosts` lines and a
  `~/.ssh/config` block with the gateway address. `ssh.public_address` sets that address when agents connect to
  another name or port than the public URL host and the SSH listener.

### Security

- **Web terminals.** Administrators can open a recorded shell on a server role from the console (**Servers → Roles →
  Terminal**) without a request or approver, after a recent sign-in with two-factor authentication. It runs through
  the same recording and enforcement as agent sessions and ends on close, expiry, lockdown or a disabled target, or
  when the administrator loses the role. On by default; `console.terminal: false` turns it off.
- **API tokens that never expire.** Administrators can issue a token without expiry (**Never expires**,
  `never_expires: true`) for Terraform and break-glass automation. It still stops when revoked or when its operator is
  disabled or loses the role. This relaxes the mandatory 1–366 day expiry.

## [0.1.1] - 2026-10-25

> **Recording format and keyring not externally reviewed.** The known limitations of
> [0.1.0](https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0) still apply.

### Added

- The single sign-on groups claim can name a nested claim with a dotted path, such as `porch.groups` for Porch. A
  top-level claim with exactly that name still takes precedence, so names like `https://example.com/groups` keep
  working.

## [0.1.0] - 2026-10-25

First release. HallPass is a terminating SSH gateway for AI agents: agents use plain `ssh` with their own key,
policy and a human decide what they may reach and for how long, and HallPass logs in to the destination with a
credential the agent never sees and records the session. Agents can also use git and file transfer
through it.

> **Recording format and keyring not externally reviewed.** The HPREC1 format, the keyring and field encryption have
> had an internal review only.

### Known limitations

- Pre-1.0: interfaces may change between minor versions ([docs/VERSIONING.md](docs/VERSIONING.md)).
- No 24-hour soak test and no benchmarks on reference hardware. Short soak runs and smoke benchmarks
  passed.
- Slack and Telegram approvals are tested against recorded and fake provider APIs, not live workspaces.
- Browser end-to-end tests cover the main workflows in Chromium only. There are no visual regression snapshots.
- Not yet available: the Storage & keys page in the web console (use `hallpass keys status` and the storage
  metrics), OpenTelemetry metrics export (Prometheus `/metrics` works), visual regression tests, and a built-in
  connector for destinations behind NAT.

### Added

- **Agent SSH gateway.** A shell-free command grammar (`list`, `roles`, `request`, `status`, `cancel`, `connect`,
  `exec`, `sessions`, `whoami`, `version`, `help`) with versioned JSON output (`hallpass.*/v1`) and stable exit codes
  80–90. Exec, interactive shells and PTYs with an environment allowlist, signals and exit-status propagation.
  Port forwarding, agent forwarding, X11 and subsystems (except SFTP for file transfer) are refused and audited.
  Hidden and unknown servers give the same answer.
- **Destination credentials agents never see.** Managed Ed25519 login keys per server role, encrypted at rest, with
  a suggested `restrict,from="…"` line and overlap rotation, or OpenSSH user certificates from a HallPass CA that live
  about two minutes. Strict destination host-key pinning or host-CA trust, with no trust on first use. Anti-SSRF
  egress allowlist. A guided server-onboarding wizard.
- **Policy.** Default-deny rules by agent, server and role (names, groups or label selectors) with deny overrides,
  auto-approval limits, approver rules, an effective-access preview per agent or server, and a what-if preview of
  unsaved rule changes. Self-approval is prohibited by default.
- **Requests, approvals and grants.** Deduplicated requests with reasons, approvals in the web console, Slack and
  Telegram (chat buttons re-check the approver's authority at click time), time-bound grants that never extend,
  revocation, lockdown, and termination of live sessions within 5 seconds of expiry or revocation.
- **Git remotes.** Agents clone, fetch and push with plain git through the gateway
  (`git clone center:github/acme/api.git`), with requests, approvals and time-bound grants. Git remotes have their own
  page with presets for GitHub, GitLab.com and Bitbucket. Access profiles limit repositories with patterns
  (`acme/{api,web}`, `acme/*`, `**`) and pushes with branch, protected-branch and tag rules; refused pushes never
  reach the host. Force-pushes are refused unless a profile allows them: HallPass proves every branch update is a
  fast-forward from the pushed commits. Git operations are recorded as metadata (repository, ref updates, bytes),
  not as byte streams.
- **File transfer.** A role capability, `file-transfer`, lets agents use plain `scp` and `sftp`
  (`scp build.tar web1@center:/tmp/`, `web1+deploy@center` to name the role), with requests, approvals and grants as
  for shell access. Every upload, download, rename, deletion and failure is recorded with its path, size and SHA-256;
  file contents are not stored. Other SSH subsystems and the legacy scp protocol (`scp -O`) are refused.
- **Several approvers.** A role or git access profile can require 1–5 distinct approvers; the request stays pending
  until enough have approved, any denial ends it, and policy never auto-approves such roles.
- **Recording and audit.** Mandatory, fail-closed session recording in the encrypted, integrity-chained HPREC1
  format; reconciliation after crashes; retention classes; export; `hallpass verify`; browser replay next to a session
  timeline; a hash-chained audit log with integrity anchors. An optional destination-side exec collector
  (`hallpass-collector`) adds correlated, unverified destination records.
- **Operators.** Local accounts with Argon2id passwords, TOTP and recovery codes; OIDC single sign-on with PKCE and
  group mapping; administrator, approver, auditor and viewer roles; invitations; recent-authentication checks for
  sensitive actions; a break-glass recovery command.
- **Web console and API.** A React web console embedded in the binary (light and dark themes): dashboard, requests,
  sessions with live activities, agents, servers, policy, operators, integrations, audit and system pages. A REST API
  (`/api/v1`, OpenAPI 3.1) and server-sent events for live updates.
- **Lifecycle.** Disable, enable and delete servers, git remotes, roles and access profiles, and delete agents. Disabling
  ends active access and cancels pending requests. Deleting also revokes the login keys and frees the name; the record
  stays so past sessions and the audit log can still name it.
- **API tokens and Terraform.** Bearer tokens for automation (**Administration → API tokens**) that act for their
  creator with one of the creator's roles, expire after 1–366 days, and work only on configuration and read
  operations. Every configuration create honors `Idempotency-Key`. The
  [Terraform provider](https://github.com/aurimasniekis/terraform-provider-hallpass) manages agents, servers, git
  remotes, roles, keys, policy, single sign-on and chat approvals with them.
- **Operations.** One static Go binary with SQLite storage (WAL, `synchronous=FULL`), forward-only migrations with
  pre-migration snapshots, a KEK with purpose-key and KEK rotation, backup, restore and verification, Prometheus
  metrics, `/healthz` and `/readyz`, optional OpenTelemetry tracing, and ECS-aligned JSON logs with redaction.
- **Distribution.** Static binaries for linux/amd64, linux/arm64 and darwin/arm64 with SHA-256 checksums, SPDX SBOMs
  and GitHub build provenance attestations. A distroless, non-root, multi-arch container image on Docker Hub
  (`aurimasniekis/hallpass`) and GHCR (`ghcr.io/aurimasniekis/go-hallpass`). A Docker Compose example and a hardened
  systemd unit.
- **Documentation.** Operator, agent, destination-hardening, API and recording-format documentation, incident
  runbooks, a security guarantees page, and the website at <https://aurimasniekis.github.io/go-hallpass/>.
- **Agent skill.** A `hallpass` skill and Claude Code plugin that teach coding agents to use the gateway properly.

### Security

- An internal security review, performed by AI agents, not an external party: both HIGH and all MEDIUM findings fixed with regression tests. One LOW is accepted and one LOW is open.
- The recording format and keyring have not been externally reviewed.
- API tokens skip recent authentication and MFA on the operations they may use, because issuing one requires both.
  They cannot decide requests, revoke grants, read recordings, manage operators or tokens, or use lockdown.

[Unreleased]: https://github.com/aurimasniekis/go-hallpass/compare/v0.12.1...HEAD
[0.12.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.11.2...v0.12.0
[0.11.2]: https://github.com/aurimasniekis/go-hallpass/compare/v0.11.1...v0.11.2
[0.11.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.11.0...v0.11.1
[0.11.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.7.4...v0.8.0
[0.7.4]: https://github.com/aurimasniekis/go-hallpass/compare/v0.7.3...v0.7.4
[0.7.3]: https://github.com/aurimasniekis/go-hallpass/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/aurimasniekis/go-hallpass/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.6.1...v0.7.0
[0.6.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/aurimasniekis/go-hallpass/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/aurimasniekis/go-hallpass/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/aurimasniekis/go-hallpass/releases/tag/v0.1.0
