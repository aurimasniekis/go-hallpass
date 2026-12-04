# Agent commands

What an agent can run through the gateway: `ssh <gateway> <command>`. The examples use the host alias `center`.
`ssh center help [topic]` prints the same help from the gateway itself.

| Command | Purpose |
|---|---|
| `list [--json] [--server S]` | Visible servers and roles, with your access level and active grants. The default when no command is given. |
| `roles <server> [--json]` | Roles of one server. |
| `request <server> [options]` | Request access without connecting. Returns at once unless `--wait`. |
| `status <req_id> [--json] [--wait[=bool]] [--wait-timeout d]` | State of one of your requests, and its grant when approved. |
| `cancel <req_id> [--json]` | Cancel your pending request. |
| `connect <server> [options]` | Reuse a grant, or request access and wait, then open a shell. Use `ssh -t` for an interactive shell. |
| `<server> [options]` | Same as `connect`. |
| `exec <server> [options] -- <command>` | As `connect`, but run `<command>`. stdout and stderr stay separate; the remote exit status is returned. |
| `sessions [--json] [--all]` | Your active grants (and with `--all`, recent ended ones), remaining time and connection counts. |
| `whoami [--json]` | Your agent identity and key. |
| `version [--json]` | Gateway, grammar and schema versions. |
| `help [topic]` | Topics: `cancel`, `connect`, `exec`, `exit-codes`, `json`, `list`, `quoting`, `request`, `roles`, `sessions`, `status`, `version`, `whoami`. |

## Options for `request`, `connect` and `exec`

| Option | Meaning |
|---|---|
| `--role <role>` | Role to use. Required when the server has several. |
| `--reason <text>` | Why you need access (1–1000 characters). Shown to approvers, marked untrusted. |
| `--duration <d>` | Requested duration, e.g. `30m`. Policy limits apply. |
| `--wait[=true\|false]`, `--no-wait` | Wait for a decision. Default: `false` for `request`, `true` for `connect` and `exec`. |
| `--wait-timeout <d>` | How long to wait, `0s` to `15m` (default `2m`). |
| `--idempotency-key <key>` | 8–128 characters from `A-Z a-z 0-9 . _ -`, so retries never create duplicates. |
| `--json` | Machine-readable output (one JSON document). |

Options take `--opt value` or `--opt=value`, in any order, each at most once.

## Git and file transfer

These use the standard tools instead of a gateway command, and wait for approval like `connect`:

| Tool | Form | Notes |
|---|---|---|
| git | `git clone center:<remote>/<owner>/<repo>.git` | Git remotes are marked `(git)` in `list` (`"kind": "git"` in JSON). Fetch and push work the same way. `<remote>+<profile>@center:<remote>/…` picks the access profile. See [Git](/agents/#git). |
| scp | `scp <file> <server>@center:<path>` | Roles with the `file-transfer` capability. `<server>+<role>@center` picks the role. |
| sftp | `sftp <server>[+<role>]@center` | Same roles as scp. See [File transfer](/agents/#file-transfer). |

Neither git nor scp can send a reason. When a role requires one, run `request … --reason … --wait` first, then retry.
Git LFS works through a profile that has opted in (`git.lfs.enabled`, set by the operator): git-lfs 3.0 or newer moves the objects over the same SSH connection (the pure-SSH protocol, `git-lfs-transfer`), so there is nothing to configure on the client and you never see the host's LFS credential. `download` (clone, fetch, pull) needs a profile with git-read and `upload` (push) one with git-write; profile choice, requests and approvals are git's, and `<remote>+<profile>@center` pins the profile. A profile that has not opted in answers `git-lfs-transfer` with exit 82, like an unknown repository: ask an operator for LFS on the profile. When the gateway has LFS switched off, the answer is "Git LFS is not supported through this gateway yet" (exit 81; use `GIT_LFS_SKIP_SMUDGE=1` and `git config lfs.locksverify false` for work that does not touch LFS content). git-lfs older than 3.0 falls back to `git-lfs-authenticate`, which is refused (exit 81, "upgrade git-lfs to 3.0 or newer"). An object over the size limit, or batches beyond the per-channel limit, fail for that object or batch and `git lfs` exits non-zero. File locking is not supported: git-lfs prints that the remote does not support the locking API and carries on (`git config lfs.locksverify false` silences it). **Concurrency:** git-lfs runs up to 8 concurrent transfers by default (`lfs.concurrenttransfers`), for downloads as well as pushes, so a transfer of several objects can open several channels. Each concurrent transfer is its own `git-lfs-transfer` channel, and every channel counts against the role's `max_concurrent_per_agent` (default 2), next to the git channel that carries the push or fetch. A multi-object transfer can therefore fail with `hallpass: concurrency limit reached for this role`, depending on timing. Run `git config lfs.concurrenttransfers 1` in the repository (a push then needs two channels: `git-receive-pack` and one LFS channel; never set it higher than the role limit allows), or ask an operator to raise `max_concurrent_per_agent` for roles that use LFS.

## Quoting

Values with spaces must keep their quotes all the way to the gateway, so wrap the whole gateway command in single
quotes. Everything after the first unquoted `--` goes to the destination's login shell unchanged.

```sh
ssh center 'request web1 --role deploy --reason "Deploy 1.4.3" --duration 30m'
ssh center 'exec web1 --role inspect -- ls -l /var/log | head -5'
```

## JSON output

`--json` prints one document on stdout with a `schema` field: `hallpass.list/v1`, `hallpass.roles/v1`,
`hallpass.request/v1`, `hallpass.status/v1`, `hallpass.sessions/v1`, `hallpass.whoami/v1`, `hallpass.version/v1`.
Errors are one `hallpass.error/v1` line on stderr:

```json
{"schema":"hallpass.error/v1","source":"gateway","code":"wait_timeout","exit_code":86,"message":"request still pending after 2m0s","request_id":"req_01…"}
```

Within `/v1`, fields are only ever added, never removed, renamed or retyped. The JSON Schema files are in
[`api/ssh-schemas/`](https://github.com/aurimasniekis/go-hallpass/tree/main/api/ssh-schemas).
