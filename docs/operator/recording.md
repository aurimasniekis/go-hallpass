# Recording operations

Every destination channel is recorded. Recording is mandatory by default: a session does not start until its
recording is established, and a session whose recording cannot be written is terminated (exit 80 to the agent). The
format is HPREC1 ([formats/hprec1.md](../formats/hprec1.md)), with one encrypted file per segment under
`<data_dir>/recordings/<shard>/<session>/<segment>.hprec` (`<shard>` is the last two characters of the session ID).
Reconciliation, verification, replay, both exports (plaintext and ciphertext bundle), retention, key-slot maintenance,
backup and restore derive this location from the segment and session IDs and never use the `path` column for file
I/O, so a modified row cannot point them at a file outside `recordings/`.

## Configuration (`recording:`)

| Key | Default | Meaning |
|---|---|---|
| `durability` | `group` | `group`: fsync at most every `flush_interval` (≤ 250 ms of output can be lost in a crash). `strict`: fsync every record before it is forwarded (slower). |
| `flush_interval` | `250ms` | Group-commit interval (maximum 250 ms). |
| `segment_max_bytes` | 64 MiB | Roll over to a new segment at this size. |
| `segment_max_age` | `1h` | Roll over to a new segment at this age. |
| `queue_records`, `queue_bytes` | 1024, 1 MiB | Bounded queue between the session and the writer. When full, the session is slowed (SSH window backpressure), never dropped. |
| `block_timeout` | `10s` | How long a full queue may block before the recording is declared failed. |
| `retention_classes` | – | Per-class overrides, `class=duration` entries matched to the role's `retention_class`, e.g. `["sensitive=8760h"]`. |
| `default_retention` | `2160h` (90 days) | Time after a session closes before its recordings are deleted (tombstones remain). A change applies to sessions already closed at the next start ([Changing the retention](#changing-the-retention)). |

Terminal input is not recorded unless a role enables `record_input`.

## Verification

```
hallpass verify [--session ses_…] [--json] [--adopt-chain-head] --config /etc/hallpass/config.yaml
```

`verify` takes the data-directory lock, so stop the server first (or run it against a restored copy). It checks:

- **Every segment file against the database:** the header hash, a key slot that unwraps, every frame, the ciphertext hash
  and, for finalized segments, the final frame. Files are read only at their canonical location. A row whose stored path
  differs from that location is reported `corrupt`.
- **The integrity chain:** contiguous sequence numbers, hash links and the MAC of every entry.
- **The chain against the segment rows.** For every chain entry, the manifest is recomputed from the segment's current row:
  IDs, header and ciphertext hashes, frame, byte and record counts, sequence range and state. A row that was changed,
  relabeled (for example `finalized` to `interrupted`, `failed`, `open` or `deleted`) or removed after it was chained is
  `corrupt` (or `missing` for a removed row). Every `finalized` or `interrupted` row must have a chain entry.
- **Deletions.** A `deleted` segment must have a retention tombstone (see [Retention](#retention)) whose MAC verifies, that
  matches its chain entry, records a deletion after the session's retention time, and refers to the `recording.deleted`
  audit event. A row merely set to `deleted` is `corrupt`.
- **The chain head.** Each chain entry also updates a separately MACed head record (seq and hash of the newest entry). If the
  newest entries are removed together with their segments, the head record names an entry that no longer exists and the
  chain fails. A missing, modified or stale head record is never repaired by new recordings: it keeps failing until an
  operator adopts the current head.

Exit 0 means everything verified. Exit 3 means at least one segment is `corrupt` or `missing`, or the chain failed. The
output ends with the chain head (`seq` and hash) to compare with exported anchors (`hallpass anchors verify`).

Statuses: `ok`; `interrupted` (an authentic prefix without a final frame, from a crash or an operator abort);
`corrupt` (authentication failed, or the file, row, chain entry or tombstone disagree); `missing`; `skipped` (deleted by
retention with a valid tombstone, failed, or still being written).

**What this protects against.** A party who can write the database and the recording files but holds no keys cannot hide,
truncate, remove or relabel a finalized segment, or remove the newest chain entries, without `verify` failing. Limits:

- A key holder (KEK or the manifest purpose key) can rewrite everything consistently. Only external anchors detect that, and
  only for history up to the latest exported anchor (`backup.md`).
- Restoring an older copy of the database together with its files (a rollback) is self-consistent. Compare the chain head
  with your newest anchor after every restore.

**Adopting the chain head.** Databases with recordings made before schema version 19 have no head record, and `verify`
reports `integrity chain head record is missing`. After you have compared the chain head printed by `verify` with your newest
exported anchor (or decided that you accept the current chain), run `hallpass verify --adopt-chain-head` once. It checks
every link and MAC, records the current newest entry as the authenticated head and writes a `recording.chain_head_adopted`
audit event. Use the same command only after investigating a reported head mismatch: adopting a truncated chain accepts the
truncation.

## Crash reconciliation

At startup, before accepting connections, HallPass:

1. Verifies final files whose row is still `open` and records them as `finalized`. This covers a crash between the
   rename and the database update. A final file that does not verify (no final frame, a failed frame, or a header that is
   not the one registered for the segment) was changed after the rename: it is moved to
   `<data_dir>/quarantine/<segment>.final.invalid`, recorded in `quarantine_files`, logged as an error, and its segment is
   marked `failed`. It is never added to the integrity chain.
2. Recovers `.partial` files to their last authentic frame and marks them `interrupted`. When trailing bytes are
   discarded, the original file is first copied to `<data_dir>/quarantine/`.
3. Moves `.partial` files whose header or key slots are unusable to quarantine and marks them `failed`.
4. Marks rows with no file on disk as `missing`.
5. Moves files under `recordings/` that are not the canonical file of any row to quarantine as orphans.
6. Repairs key slots: for every finalized or interrupted segment, if a key slot no longer unwraps but the database copy of
   the wrapped segment key does (under that segment's own associated data), the copy is written into the unusable slot
  . This also refreshes a slot that only holds a retired recording key. Repairs and segments whose slots could
   not be checked are logged; `verify` reports any segment that still cannot be read.
7. Leaves alone, and logs, an `open` row that already has an integrity-chain entry (relabeled after finalization);
   `verify` reports it.

Quarantined files are listed in the `quarantine_files` table with a reason. Review them and delete them manually.
HallPass never deletes quarantined data.

## Export

Operators with `recording.export` (Administrator by default) can export a session's decrypted recordings as JSON
(`GET /api/v1/access-sessions/{id}/export`). This requires recent authentication and MFA, is limited to 64 MiB of payload,
and is audited (`recording.exported`). Playback in the UI uses `recording.play` and is audited per page
(`recording.played`).

## Retention

A background job runs every 10 minutes. It gives each closed session `delete_after = closed_at + default_retention`
(or the role's retention class), then, for sessions past `delete_after`, deletes the recording files at their canonical
location, marks the segments `deleted`, clears timeline payloads and marks the session purged (`purged_at`). Rows and
integrity-chain entries are kept, so verification still proves what existed. Purged sessions are not selected again.

The job writes in short transactions and pauses between them, so sessions keep opening while it works. A session with
many timeline events is cleared 500 at a time and marked purged only when the last are gone (ADR-0074); if the gateway
stops in between, the next run finishes the session.

Each run logs one line at `info`, `recording retention run finished`, with `sessions` (due sessions processed),
`sessions_purged`, `sessions_skipped_unpurgeable` (a segment has an invalid ID; see the error logged for it),
`segments_deleted`, `bytes_freed` (the recorded sizes of those segments, where known), `duration` and `completed`
(`false` when the run stopped on an error; the next run continues).

**Large first purges.** A big backlog (thousands of overdue sessions, for instance right after lowering the retention)
is deleted in one run, which can take minutes. The job's own pauses add about a minute per 12,000 sessions, on top of
the time the disk needs for one or more commits per session. No action is needed; do not restart the gateway to stop
it. Upgrading to the schema that indexes destination audit records and uncleared timeline events takes a few seconds per
million rows at the first start.

Each deletion writes, in the same transaction as the `deleted` mark:

- a hash-chained audit event `recording.deleted` (actor `system`, target the segment, with the session, the prior state,
  the chain entry and `delete_after`);
- a retention tombstone in `recording_tombstones`: segment, session, prior state, chain entry, `delete_after`, deletion
  time and the audit event ID, MACed with the manifest key.

### Changing the retention

`default_retention` and `retention_classes` are restart-only (a reload that changes them is rejected with
`restart_required`). At every start, before the job deletes anything, HallPass applies the configured retention to
every closed session that is scheduled, not purged and not yet due: `delete_after = closed_at + retention(class)`
(ADR-0073).

- **Longer retention:** those sessions are kept until their new time.
- **Shorter retention:** those sessions are deleted earlier, but **never sooner than 24 hours after the start**. A
  session the new retention makes due already gets `delete_after = start + 24h`; one that was already due within those
  24 hours keeps its time, so restarting again does not postpone it.
- Sessions already past their `delete_after` keep it and are deleted as scheduled; purged sessions are never changed.

Before changing anything, HallPass logs the change (a warning when recordings will be deleted earlier) and writes the
audit event `recording.retention_changed` (actor `system`, target `config` `recording.retention`) with the new
`default_retention` and `retention_classes` and the counts:

| Detail | Meaning |
|---|---|
| `sessions_shortened`, `segments_shortened` | Sessions whose deletion comes earlier, and their segments not deleted yet. |
| `sessions_due`, `segments_due` | Of those, the ones deleted within the 24-hour grace period. |
| `sessions_extended`, `segments_extended` | Sessions kept longer. |
| `earliest_deletion` | The earliest new `delete_after` (microseconds since the epoch). |
| `stuck_open_sessions` | Sessions still not closed an hour after their grant ended (see below). |

**Upgrading to this version.** Take a backup first (`backup.md`): deletions are permanent.

- The first start after the upgrade applies the current retention to every scheduled session. A retention cut made
  earlier (a shorter `default_retention` or class) that never reached sessions already closed therefore takes effect
  24 hours after the upgrade.
- Sessions that were already overdue are not delayed by the grace period. Earlier versions stopped deleting once more
  than 100 sessions were due, so a backlog of overdue sessions may exist; the fix releases it and those sessions are
  deleted within about 10 minutes of the start, with no grace period.

If the counts are not what you intended, restore the previous values and restart within 24 hours: the old deletion
times come back, and nothing new has been deleted by the retention change (the overdue backlog above is deleted
on that first start regardless). The job does not delete anything until this pass has succeeded; a
failure is logged and retried every 10 minutes. Deleted recordings stay in older backups until those expire
(`backup.md`).

Example: lowering `default_retention` from `2160h` to `168h` deletes the recordings of every session that closed more
than 6 days ago 24 hours after the restart, and later sessions at 7 days after they closed.

**Sessions stuck open.** A session gets a `delete_after` only when it closes, which happens within seconds of its grant
ending once none of its channels is live. A session still not closed an hour after its grant ended (a channel row that
was never closed) is logged on every retention run (`access sessions are still open long after their grant ended`,
with up to 10 session IDs) and counted in `recording.retention_changed`. HallPass does not force-close it: a restart
marks channels of the previous process interrupted and closes such sessions, after which they are scheduled as usual.
A session still reported after a restart is a bug; report it with the session ID.

### Tombstones and verification

`verify` and `anchors verify` accept a `deleted` segment only with its tombstone (`verify` also checks the MAC and the audit
event). Recordings deleted before schema version 19 have no tombstone and are reported as `corrupt`; check them against
your audit log and anchors. Backups taken earlier still contain deleted recordings until they expire (`backup.md`).
