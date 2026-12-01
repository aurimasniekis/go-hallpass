# Git LFS through the git gateway (R-18)

> **Status: accepted (2026-11-30, operator review), not yet implemented.** T1 starts now, T0 after. Security-relevant: HallPass would move repository content
> outside git packs and make HTTPS requests to URLs the git host chooses.
> Decision record: [DECISIONS.md ADR-0065](../DECISIONS.md#adr-0065--git-lfs-through-the-git-gateway-security-relevant-change)
> (review item R-18). Background: ADR-0047 (git remotes), ADR-0060 (API targets), ADR-0062 (profile in the SSH user).

## 1. Problem

Repositories that store large files with [Git LFS](https://git-lfs.com/) cannot be used fully through a HallPass git
remote. git itself works (clone, fetch, push of commits that contain LFS *pointer* files), but the LFS objects
themselves cannot be uploaded or downloaded.

For an SSH remote, git-lfs 3.x first tries the pure SSH protocol (`git-lfs-transfer <path> <operation>`) and then
`git-lfs-authenticate <path> <operation>`, which should answer with the HTTPS endpoint of the LFS batch API and a
short-lived authorization header. The gateway's git front (`internal/gitproto/command.go`) recognizes only
`git-upload-pack`, `git-receive-pack` and `git-upload-archive`, so both commands fall through to the gateway
grammar, which reads them as a server alias with an extra argument.

### 1.1 Observed (v0.7.4, the current `main`)

Checked against a deployed v0.7.4 gateway and against `main` built locally (in-process gateway with a git remote and
an auto-approved profile with `git-read` and `git-write`), git-lfs 3.8.0:

```text
$ GIT_TRACE=1 git lfs push --object-id origin <oid>          # origin = gateway:github/<owner>/<repo>.git
trace git-lfs: attempting pure SSH protocol connection (upload, origin)
trace git-lfs: exec: ssh … 'gateway' 'git-lfs-transfer github/<owner>/<repo>.git upload'
trace git-lfs: pure SSH protocol connection failed (upload, origin): Unable to negotiate version with remote side (unable to read capabilities): EOF
Failed to connect to remote SSH server: {"schema":"hallpass.error/v1","source":"gateway","code":"usage","exit_code":81,"message":"unexpected argument \"github/<owner>/<repo>.git\" after the server alias; use: exec git-lfs-transfer -- github/<owner>/<repo>.git upload","request_id":null}
trace git-lfs: exec: ssh 'gateway' 'git-lfs-authenticate github/<owner>/<repo>.git upload'
trace git-lfs: ssh: gateway failed, error: exit status 81, message: {… "message":"unexpected argument \"github/<owner>/<repo>.git\" after the server alias; use: exec git-lfs-authenticate -- github/<owner>/<repo>.git upload" …} (try: 0/6)
… (six attempts)
batch request: {… "exit_code":81 …}: exit status 81
```

`git lfs fetch` / `git lfs pull` fail the same way with `download` and end with
`error: failed to fetch some objects from 'https://gateway/github/<owner>/<repo>.git/info/lfs'` (git-lfs's guess of
an HTTPS endpoint on the gateway's name, which does not exist). In every case nothing reached the git host (no login on
the host), so there is no security problem today, only a missing feature and a misleading error: the agent is told to
use `exec`, which cannot work because a git remote has no `exec` capability.

What does work today:

- clone and fetch with `GIT_LFS_SKIP_SMUDGE=1` (pointer files are checked out instead of content);
- pushes that add **no new** LFS objects: git-lfs's pre-push hook finds nothing to upload, prints
  `Remote "origin" does not support the Git LFS locking API` and exits 0, so the push proceeds (set
  `lfs.locksverify=false` for that remote to drop the warning);
- a push that adds an LFS object fails in the pre-push hook with the error above, so git never pushes the pointer
  (git-lfs refuses to publish a pointer whose object it could not upload).

### 1.2 The API proxy is not a workaround

Pointing `lfs.url` at the host's HTTPS LFS endpoint and running git through `hallpass-api` (API target with the
host's token) does not work today and should not be made to work by configuration alone:

1. **Host not on the target.** API targets for GitHub list `api.github.com`, `uploads.github.com` and
   `results-receiver.actions.githubusercontent.com`. The LFS batch API is on `github.com` (`/<owner>/<repo>.git/info/lfs/objects/batch`)
   for HTTPS remotes. Observed: `CONNECT github.com:443` → `403 Forbidden` (`hallpass: github.com is not an API
   host you can reach (not found or not permitted)`), and git-lfs reports
   `batch response: Post "https://github.com/<owner>/<repo>.git/info/lfs/objects/batch": Forbidden`.
2. **Adding `github.com` puts the token on the whole website.** Path rules could restrict it to
   `/<owner>/*.git/info/lfs/**`, but the batch endpoint is `POST` for both `download` and `upload` (the operation is
   in the JSON body), so method/path rules cannot give a read-only profile. That needs a body classifier like the
   GraphQL one.
3. **The transfer step breaks.** The batch response sends the client to storage URLs (`actions.download.href` /
   `actions.upload.href`) with their own `header` (for example a short-lived `Authorization`) or a pre-signed
   query. The proxy always removes the agent's `Authorization` and adds the profile's credential (ADR-0060), so:
   - the storage host's own authorization is lost and the transfer is refused;
   - the profile's long-lived token is sent to the storage host. That is the reason the GitHub preset must never list
     `*.blob.core.windows.net` (CHANGELOG 0.7.2): a storage wildcard on a credentialed target sends the token to any
     account on that storage service. Pre-signed object-store URLs also reject a second authorization mechanism.
   - every profile has a credential: a "no credential, pass the agent's headers through" storage target does not exist.
4. Each agent needs the target CA, the proxy variables for git and a per-repository `lfs.url`, and the git
   profile's repository rules do not apply (the API profile's path rules would have to repeat them).

Verdict: **no safe workaround today** for uploading or downloading LFS objects. The partial workaround is
`GIT_LFS_SKIP_SMUDGE=1` for work that does not touch LFS content; anything else needs a person or HallPass support.

## 2. Options

| | (a) `git-lfs-authenticate` → gateway HTTPS endpoint + token | (b) pure SSH `git-lfs-transfer` terminated by the gateway | (c) HTTPS LFS proxy target (API proxy) |
|---|---|---|---|
| Agent side | git-lfs gets `href` = an HTTPS URL of HallPass and a bearer token; git-lfs talks HTTPS to it | git-lfs talks LFS over the same SSH connection it uses for git; nothing to configure | `lfs.url` per repository, git run under `hallpass-api` (CA, proxy variables) |
| New agent-facing surface | an HTTPS listener reachable by agents (or the API tunnel plus CA) | one more command on the existing SSH front | none new, but storage hosts on API targets |
| Secret held by the agent | **yes**: a short-lived bearer token, replayable by anything that reaches the listener while it lasts (ADR-0060 rejected new agent bearer secrets) | **none**: identity is the SSH key, as for git | none |
| Upstream credential | the profile's SSH credential runs `git-lfs-authenticate` on the host; the host's short-lived header stays in HallPass | same | a long-lived HTTPS token on an API profile, separate from the git profile |
| Read vs write | from the operation in the token's scope | from the command's operation: `download` needs `git-read`, `upload` needs `git-write`, checked again per command | needs a new body classifier for the batch API (`POST` for both) |
| Repository rules | git profile (same path parsing) | git profile (same path parsing, `+profile` in the SSH user, ADR-0062) | API path rules, duplicated by hand |
| Storage URLs | HallPass fetches them (host-issued headers, never its own credential) | same | proxy would send the profile token to storage hosts unless the proxy is redesigned |
| Recording | HTTP metadata per object | per object on the git channel: operation, OID, size, result, bytes | `api.request` events (method, host, path), no OIDs |
| Approval UX | one SSH request for the token, then HTTPS calls | same flow as `git fetch`/`git push`: wait for approval on the SSH command | API profile request with `hallpass-api` |
| Works for hosts with only `git-lfs-authenticate` (GitHub) | yes | yes (HallPass calls the host's `git-lfs-authenticate` itself) | yes, with the redesign |
| Complexity | HTTP server, token minting and revocation, TLS for the listener, routing | protocol server (pkt-line, documented by git-lfs), batch client, streaming transfer | body classifier, credential-less pass-through or response rewriting, CA and proxy setup per agent |

### Recommendation: (b)

HallPass terminates the pure SSH protocol from the agent and acts as an LFS client towards the host. It keeps the
property that makes git through HallPass work today: the agent holds no credential and uses plain tools, and the
gateway decides each operation under the git profile. No long-lived token is sent to any storage host; HallPass only
forwards to a storage URL the headers the host issued for that URL. (a) adds a network listener and a bearer secret
for the same result; (c) mixes git authorization into the API proxy and needs a riskier proxy redesign.

## 3. Design (option b)

### 3.1 Flow

1. The agent's git-lfs runs `ssh <gateway> git-lfs-transfer '<remote>/<owner>/<repo>.git' <download|upload>`.
   `gitproto.ParseCommand` recognizes `git-lfs-transfer` and `git-lfs-authenticate` (both quoting forms, same path
   rules, `SplitPath` unchanged).
2. Profile choice, request, approval and the wait are exactly those of git (ADR-0047, ADR-0062), with the capability
   `git-read` for `download` and `git-write` for `upload`, **and** the profile's opt-in `git.lfs.enabled` (default off;
   §5). A profile that may not do it answers like an unknown repository (exit 82). Decided by the operator on 2026-11-30
   (ADR-0065): exit 82 is kept; the specific "LFS not enabled for this profile" message was not chosen.
3. `git-lfs-authenticate` is answered with a clear refusal (`Git LFS uses the SSH protocol through this gateway:
   upgrade git-lfs to 3.0 or newer`, exit 81), never with an endpoint or token: the agent must not get a credential.
   git-lfs ≥ 3.0 does not get this far, because `git-lfs-transfer` succeeds first.
4. HallPass registers a git channel (concurrency, enforcer, recording as for any git channel) and speaks the [git-lfs
   SSH protocol](https://github.com/git-lfs/git-lfs/blob/main/docs/proposals/ssh_adapter.md) version 1 to the agent:
   capability/version negotiation, `batch`, `get-object`, `put-object`, `verify-object`, `quit`. The `locking`
   capability is **not advertised** in the first version, so git-lfs does not send `lock`, `list-lock` or `unlock`. A
   lock command an agent sends anyway is an unknown command and gets the protocol's generic error status; no
   lock-specific answer is added. A later task may advertise it and map `list-lock` to `git-read` and `lock`/`unlock` to
   `git-write`.
5. Upstream, on the first command that needs it, HallPass connects to the git host with the profile's credential
   (same `destssh.Target`, host-key verifier and egress guard as git) and runs
   `git-lfs-authenticate '<forward path>' <operation>` there. The JSON answer (`href`, `header`,
   `expires_in`/`expires_at`) stays in memory for this channel only, is never sent to the agent, logged or recorded,
   and is renewed when it expires. The operation sent upstream is the channel's operation, never the agent's text.
6. `batch`: HallPass checks the request (operation equals the channel's, `transfer=ssh` is required (any other
   value or none is refused), object count and declared sizes within limits, OIDs are 64 hex characters, `hash-algo=sha256` is required), calls the host's batch API at `href + /objects/batch` with the host's header, and answers the agent with
   each object's action (`download`, `upload`, `noop`) or error, **without** hrefs, headers or URLs. The storage actions
   stay in HallPass, keyed by OID, until they expire.
   **Resolved by T0 (observed, git-lfs 3.8.0):** over the pure SSH protocol the client sends `transfer=ssh` and `hash-algo=sha256` as
   batch arguments (see T0 findings), so the strict check above matches real clients. Towards the host (HTTPS) HallPass
   itself sends `transfers: ["basic"]` and `hash_algo: "sha256"`. T2 confirms with other git-lfs 3.x versions.
7. `get-object <oid>`: HallPass requests the stored `download` action (only for an OID the batch answered in this
   channel) and streams the body to the agent, hashing it on the way. A size or SHA-256 mismatch ends the transfer
   with an error status (the agent's git-lfs also verifies).
8. `put-object <oid>` with `size=`: only in an `upload` channel, only for an OID the batch answered with an
   `upload` action, only up to the declared size and the limit. HallPass streams the agent's data to the stored
   `upload` action with `Content-Length`, hashing on the way; on a mismatch it stops before the last byte so the
   storage request fails, and never calls `verify`. When the action has a `verify` URL it is called after a
   verified upload. Upstream LFS servers are expected to check the OID as well (to be confirmed per host in T0).
9. If the host itself serves `git-lfs-transfer` (some self-hosted servers do), a later task may relay commands to it
   instead of using HTTPS; the agent-side checks stay the same.

### 3.2 HTTPS requests to host-chosen URLs

The batch `href` and every action URL come from the git host (trusted for its own content, TB-2, but possibly
compromised, AD-4). HallPass:

- accepts only `https` URLs on port 443 with a host name (no IP literals, no userinfo);
- dials through a **public-only egress guard** like the API proxy's (`git.lfs.allow_cidrs`, private, shared and
  special ranges denied unless `git.lfs.allow_special_cidrs`), verifies certificates with the system roots, uses no
  environment proxy and follows no redirects except a bounded number (3) of same-scheme redirects that pass the same
  checks;
- **Redirects.** Every redirect target is checked like the original URL: https/443, host name, `lfs.hosts` (when set)
  and the egress guard. The host-issued per-URL headers are attached only to the host they were issued for and are
  **dropped on any change of host** (Go's `http.Client` drops only `Authorization` and `Cookie`, so the client sets this
  itself in `CheckRedirect`/by rebuilding the request; custom headers such as `x-ms-*` would otherwise follow);
- **DNS rebinding.** The egress check runs on the **resolved IP at dial time** (a `net.Dialer` `Control` hook or a
  `DialContext` that resolves, checks, then dials the checked address, as in the API proxy guard), not on the name
  before resolving, so a name that resolves to a public address when checked and to an internal one when dialed is
  refused;
- optionally restricts hosts per git remote (`lfs.hosts`, exact names or `*.domain`; empty means "any public
  host"). Because HallPass attaches only the headers the host issued for that URL, never a stored credential, a
  wildcard here does not leak a long-lived secret, unlike API targets;
- sends no agent-controlled headers: the agent controls only OIDs, sizes and object bytes.
- **T3 tests:** a redirect to another host drops the host-issued headers and re-checks `lfs.hosts` and the egress guard for its target.
- **T3 tests:** a name that resolves to a public address when checked and to an internal one when dialed is refused (DNS rebinding; the check runs on the dialed IP).

### 3.3 Limits

Gateway-wide defaults, validated at load. The global switch `git.lfs.enabled` defaults to **true**; each profile's
`lfs.enabled` defaults to **false**, so nothing changes on upgrade. Per-profile values may only lower the global limits:

```yaml
git:
  lfs:
    enabled: true                 # global switch, default true: profiles may opt in (each profile's own enabled defaults to false, so nothing changes on upgrade)
    max_object_bytes: 2147483648  # 2 GiB per object (1 MiB..64 GiB)
    max_batch_objects: 100        # objects per batch command (git-lfs sends ≤ 100)
    max_bytes_per_channel: 10737418240  # 10 GiB default (5 × max_object_bytes); total object bytes per channel; 0 = unlimited is allowed only explicitly
    request_timeout: 60s          # batch and verify calls; transfers time out on idle (60s), not on total time
    allow_cidrs: [0.0.0.0/0, ::/0]
    allow_special_cidrs: []
```

Per access profile (git remotes):

```yaml
git:
  repos: ["acme/**"]
  lfs:
    enabled: true                 # default false
    max_object_bytes: 524288000   # optional, ≤ the global limit
```

`max_bytes_per_channel` has a finite default because an unlimited default would leave threat #8 (storage quota abuse by
an agent with `git-write`) bounded only by the grant duration and the host's quota. 10 GiB is five maximum-size objects:
enough for a normal push of a few large assets. The limit bounds a single push; the grant duration and the host's quota
bound the rest. Some hosts' free LFS quota is about 10 GiB, so on such a host one channel can use all of it, and
operators there should lower the global value. Operators raise the global value when needed.

Objects are streamed, never written to the gateway's disk. Bytes count against the channel like git traffic.

### 3.4 Recording

Metadata only, like all git channels (ADR-0047). The channel row has service `git-lfs-transfer`, the operation and
the repository. Timeline events: `git.lfs.batch` (operation, object count, total declared size, result counts) and
`git.lfs.object` (operation, OID, size, bytes moved, duration, result class: `ok`, `refused`, `mismatch`,
`host_error`, `limit`, `timeout`). The object content, the host's `href`, headers and action URLs (signed) are not
recorded; storage host names are (in `git.lfs.object`) for egress review. Metrics: objects and bytes per operation and
result.

## 4. Threat analysis

Adversaries: AD-1/AD-3 (malicious agent, stolen agent key), AD-4 (malicious or compromised git host). Assets: host
credentials (the profile's SSH credential, host-issued LFS tokens), repository content the profile may not read or
write, gateway availability, the host's storage quota.

| # | Threat | Mitigation |
|---|---|---|
| 1 | **Credential exposure.** The agent gets the host's LFS token or a storage URL signature and uses it outside HallPass (or after the grant ends). | `git-lfs-authenticate` is never relayed; hrefs, headers and action URLs are never sent, logged or recorded; tokens live in memory per channel and die with it. Host-issued per-URL headers are sent only to the host they were issued for and dropped on any change of host, including by redirect (§3.2). |
| 2 | **Write through a read profile.** An agent with `git-read` uploads. | The operation is fixed by the command and checked against the capability before the channel exists; `put-object` is refused in a `download` channel; the upstream `git-lfs-authenticate` uses the channel's operation, so the host's token is read-only too where the host scopes it. |
| 3 | **Other repositories.** An agent asks for objects of a repository outside the profile's patterns, or a path that climbs out. | Same `SplitPath` and pattern checks as git; the upstream path is the validated forward path, quoted with `gitproto.Quote`. `get-object` only for OIDs the batch answered in the same channel. The host decides what the credential may read; LFS objects are per repository on common hosts. |
| 4 | **SSRF via the host.** A compromised host returns hrefs to internal services. | https only, host names only, egress guard on the resolved IP at dial time (DNS rebinding), bounded redirects whose every target passes the same checks including `lfs.hosts`, optional per-remote host list (§3.2). |
| 5 | **Leaking a long-lived credential to storage.** The `*.blob.core.windows.net` problem of API targets. | HallPass never adds its own credential to LFS requests; it sends only the host's per-URL headers, to the host they were issued for, and drops them on any change of host, including by redirect (§3.2). |
| 6 | **Content integrity.** A malicious host or storage serves wrong bytes; an agent uploads bytes under someone else's OID. | Size and SHA-256 checked while streaming in both directions; a mismatch ends the transfer before completion, `verify` is not called. Upstream servers are expected to check OIDs too (T0). |
| 7 | **Resource exhaustion.** Huge or endless objects, slow-loris transfers, many batches. | Per-object and per-channel limits, idle timeouts, the channel counts against concurrency limits and grant duration; the enforcer ends it on expiry, revocation or lockdown (HP-GRT-008). |
| 8 | **Storage quota abuse.** An agent with `git-write` uploads objects without pushing a ref (ref rules do not apply to LFS objects). | Opt-in per profile; per-object and per-channel byte limits; every object recorded with its size. The host's quota is the backstop. |
| 9 | **Hostile protocol input** (agent pkt-lines, host JSON). | Bounded pkt-line and JSON readers, strict OID and size syntax, fuzz targets for both parsers. |
| 10 | **Unrecorded content.** LFS content is not in the recording. | Same deviation as git packs (ADR-0047): the host keeps the content; OIDs and sizes are recorded so the exact objects can be retrieved from the host. |

**Residual risks.** HallPass handles LFS content in memory (it could read it; it already could read git packs).
Host-issued tokens are held by HallPass for their lifetime. A host that scopes its LFS token per repository but not per
operation still relies on HallPass's operation check. Locks are not supported: the `locking` capability is not
advertised in the first version.

## 5. Policy and compatibility

- Opt-in per profile (`git.lfs.enabled`, default **false**), so no existing profile gains LFS access on upgrade.
  With it on, `download` follows `git-read` and `upload` follows `git-write`. Rollback: turn it off (or the global
  switch); behaviour is then today's, with the clearer refusal (T1).
- Agents need git-lfs ≥ 3.0 (pure SSH protocol, released 2021). No client configuration; `<remote>+<profile>@gateway`
  pins the profile as for git.
- Hosts: any host whose SSH server answers `git-lfs-authenticate` (GitHub, GitLab and Gitea among others; confirmed
  per host in T0) with an HTTPS batch API. The profile's SSH credential must be allowed to use LFS on the host (for example a GitHub deploy key with
  write access for uploads; confirmed in T0).

## 6. Task split

| Task | Content | Depends on | Ships in |
|---|---|---|---|
| T0 | Spike (also: what `transfer` git-lfs 3.x sends over SSH): against a disposable repository on each target host, capture the `git-lfs-authenticate` answer, batch response shape, storage host names, redirect behaviour, whether a deploy key works for upload/download, and server-side OID verification. Record in `docs/evidence/`. | — | — |
| T1 | Clear refusal: `ParseCommand` recognizes `git-lfs-transfer`/`git-lfs-authenticate` and answers `Git LFS is not supported through this gateway yet` (exit 81, no host contact) instead of the grammar's `exec` hint. Unit and e2e tests. Docs: agent guide, operators' git page (with the `GIT_LFS_SKIP_SMUDGE` note). | — | patch release |
| T2 | `internal/gitproto/lfs`: pkt-line protocol server for the agent side (negotiation without the `locking` capability, batch, get/put/verify, quit), bounded parsers, fuzz targets; require `transfer=ssh` and `hash-algo=sha256` (answered by T0, git-lfs 3.8.0; re-check on other 3.x versions). No network. | — | minor release |
| T3 | LFS client: upstream `git-lfs-authenticate` over the profile's SSH connection, batch client, streaming transfers with hashing, URL checks and the egress guard (§3.2), token renewal. Tests against a local LFS reference server, including: a redirect to another host drops the host-issued headers and re-checks `lfs.hosts` and the egress guard; a name that resolves public at check time and internal at dial time is refused (DNS rebinding, check on the resolved IP). | T0 | minor release |
| T4 | Wiring in `internal/sshproxy`: profile choice and capability per operation, `git.lfs` profile rules (inventory, migration, REST API, web UI), config keys, limits, enforcer termination, recording events and metrics. | T1–T3 | minor release |
| T5 | End-to-end tests: real git-lfs through the in-process gateway against a local LFS server (upload, download, read-only refusal, other repository, size limit, mismatch, revocation mid-transfer, SSRF hrefs). External verification against a hosted service (T0's repository). | T4 | minor release |
| T6 | Docs and records: THREAT_MODEL entry, security-guarantees, TEST_STRATEGY rows, operator and agent docs, CHANGELOG, `ParseCommand` package comment; ADR-0065 status to implemented once T5 passes. | T5 | minor release |
| T7 (later) | Locks (`list-lock` with `git-read`, `lock`/`unlock` with `git-write`), relaying to hosts that serve `git-lfs-transfer`. | T6 | later |

## 7. Release and configuration-as-code scope

- **T1** is a bug-fix-sized change with no interface change: next patch release of the current line.
- **T2–T6** add configuration keys, a profile field, a database migration and timeline events: a **minor** release
  (VERSIONING.md), the next one after the current line.
- **Operators / Terraform** (once the minor release is out): the Terraform provider's git access-profile resource needs
  the `lfs` block (`enabled`, `max_object_bytes`); operators then set `lfs.enabled = true` on the profiles that
  should move LFS objects (read profiles for downloads, write profiles for uploads) and, optionally, `lfs.hosts` on
  the git remote. **No API target changes** are needed: do not add `github.com` or storage hosts to API targets for
  LFS. If the gateway's own network egress is filtered, allow HTTPS to the host's LFS and storage host names found in
  T0. Policy rules, roles and approvals are unchanged; agents need git-lfs ≥ 3.0.


## T0 findings (partial, 2026-11-30)

T0 was run without the gateway's credentials and without a disposable GitHub repository. Below, **observed** means seen locally with git-lfs 3.8.0
against a scripted fake SSH server; **documented/unverified** means public docs or prior knowledge, not checked against a live host. Nothing here
was exercised against GitHub.

### Observed: what git-lfs 3.x sends over the pure SSH protocol

- Connection order: git-lfs first tries `git-lfs-transfer <path> <operation>` (operation `upload` or `download`) over SSH, with
  `-oControlMaster=yes -oControlPath=…/lfs.sock` options. If the pure SSH negotiation fails (EOF, non-zero exit), it falls back to
  `git-lfs-authenticate <path> <operation>` and the HTTPS batch API, retrying that command several times (observed: 6 tries).
- Server speaks first: pkt-lines `version=1`, optional capabilities (e.g. `locking`), flush. The client answers `version 1` + flush, and the
  server must reply `status 200` + flush before the client continues.
- The batch request is: `batch`, then arguments `transfer=ssh`, `hash-algo=sha256`, `refname=<ref>`, flush, then one `<oid> <size>` line per
  object, flush. So the SSH adapter sees **`transfer=ssh`** (the value the proposal in §2 worried about) and **`hash-algo=sha256`** explicitly;
  the strict check (§3.1 step 6) requires both and rejects any other value or none. This answers the open question on the SSH `transfer` value. Observed `refname=refs/heads/` (a bare prefix) when the repository had no
  resolvable HEAD; with a normal checkout it is expected to be the full ref. T2 must not depend on its value (confirm with a real checkout).
- The capture was an upload; the download batch (same argument names expected) was not captured. T2 tests should cover both.
- Not captured: put/get/verify/lock exchanges (the fake server answered the batch with an empty `status 200`).

### Not observable without a disposable GitHub repository (open)

| Question | State |
|---|---|
| `git-lfs-authenticate` answer (href, header, expiry) | Documented/unverified: the git-lfs SSH spec says JSON with `href`, `header` map and optional `expires_in`/`expires_at`. GitHub's actual values and token lifetime not seen. |
| Batch answers for download/upload, storage host names | Not observed. GitHub is expected to return hrefs on a different storage host than the API host; the names must be recorded from a live run. |
| Deploy key vs user key may use LFS | Not observed. Needs a repository with each key type (read-only and write deploy key). |
| Server-side OID verification | Not observed. Needs an upload of a body that does not match its OID (to a disposable repository). |
| Pure SSH (`git-lfs-transfer`) support on GitHub | Not observed live; expected unsupported, so the fallback above would apply. Confirm. |

**Still pending (host side; Infra/operator):** the rows above stay open until a probe script has been run by a person against the disposable repository, once per key type. **Needed to finish T0:** a disposable private GitHub repository with LFS enabled, (a) one write deploy key and one
read-only deploy key whose SSH credentials stay in the gateway, (b) a gateway role letting the agent run `git-lfs-authenticate <repo> upload|download`
over `exec`, and (c) a person's approval to upload a few small test objects (including one whose bytes do not match the OID). Results then go in
`docs/evidence/` per the T0 row above.
