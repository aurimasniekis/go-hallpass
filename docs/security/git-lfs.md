# Git LFS through the git gateway (R-18)

> **Status: accepted (2026-11-30, operator review) and implemented (2026-12-04), T0–T6.** Tested with real git-lfs 3 against a local LFS server (T5a, `internal/app/git_lfs_e2e*_test.go`) and **externally verified against GitHub** (T5b: [evidence/r18-lfs-github-2026-12-04.md](../evidence/r18-lfs-github-2026-12-04.md)). The Terraform provider (separate repository, §7) and T7 (locks, relaying to hosts that serve `git-lfs-transfer`) are future work. Security-relevant: HallPass moves repository content
> outside git packs and makes HTTPS requests to URLs the git host chooses.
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
   and is renewed when it is used within 30 s of its stated expiry. The operation sent upstream is the channel's operation, never the agent's text.
   **Observed on GitHub (T0):** the host answers `git-lfs-authenticate` with an `https://lfs.github.com/<owner>/<repo>` `href` and the
   headers `Authorization: RemoteAuth …` and `Github-Deploy-Key`; the download token lives about 10 minutes (599 s) and the upload token
   about 6 hours (21599 s). A channel can outlive a download token, so renewal is a normal path, not an edge case: HallPass renews a token when it is used within 30 s of its stated expiry and once on a 401/403 from the batch or verify call, by running
   `git-lfs-authenticate` again on the same upstream SSH connection (a new session; no new approval, the grant is the same), and fails the
   command if the renewal itself is refused. Upstream, HallPass never tries `git-lfs-transfer`: GitHub does not support it, so
   `git-lfs-authenticate` + HTTPS is the baseline upstream path for every host. A key the host marks read-only makes an `upload`
   authenticate fail (exit 1, a `bad_permissions` JSON on stderr): HallPass maps that to a refusal (`refused`, not `host_error`) and does
   not pass the host's text to the agent.
6. `batch`: HallPass checks the request (operation equals the channel's, `transfer=ssh` is required (any other
   value or none is refused), object count and declared sizes within limits, OIDs are 64 hex characters, `hash-algo=sha256` is required), calls the host's batch API at `href + /objects/batch` with the host's header, and answers the agent with
   each object's action (`download`, `upload`, `noop`) or error, **without** hrefs, headers or URLs. The storage actions
   stay in HallPass, keyed by OID, until they expire. They are short: on GitHub an upload action lives 900 s, a download action 3600 s,
   and the token that the verify action carries is the `git-lfs-authenticate` one. HallPass repeats the batch for one OID itself (same channel, same checks; the agent sees nothing) when a `get-object`/`put-object`
   arrives and its storage action expires within 30 s (the same margin as tokens), and once more when a storage request returns 403 (clock skew). *T3 detail.*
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
   verified upload. Upstream LFS servers are expected to check the OID as well. **Observed on GitHub (T0):** the upload action carries
   `x-amz-content-sha256` (the OID), so the object store itself rejects a body that does not hash to it (400 `XAmzContentSHA256Mismatch`);
   `verify` then answers 404 and the object never becomes downloadable. That is defence in depth: HallPass's own check stays, because it
   is the one that works on every host, runs before the host sees the last byte and is what is recorded.
9. If the host itself serves `git-lfs-transfer` (some self-hosted servers do; **GitHub does not**, T0), a later task may relay
   commands to it instead of using HTTPS, as an optimisation for such hosts only. It is not on the path of the first version, and
   nothing may depend on it: the HTTPS path (steps 5–8) is the one every supported host has to work with. The agent-side checks stay
   the same.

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
  host"). For GitHub (T0): `lfs.github.com` (batch and verify), `github-cloud.s3.amazonaws.com` (upload) and
  `github-cloud.githubusercontent.com` (download), no redirects seen. Prefer these exact names to a wildcard such as `*.amazonaws.com`
  (any bucket of any account); the list is only what was observed on one day and may change, so a refusal must name the host in the
  `git.lfs.object` event to make the operator's update easy. Because HallPass attaches only the headers the host issued for that URL, never a stored credential, a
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
    max_batches_per_channel: 64   # batch commands per channel (1..10000); a profile may only lower it (git.lfs.max_batches)
    max_bytes_per_channel: 10737418240  # 10 GiB default (5 × max_object_bytes); total object bytes per channel; 0 = unlimited is allowed only explicitly
    request_timeout: 60s          # batch and verify calls; transfers time out on idle (60s), not on total time
    idle_timeout: 60s             # T4: the agent makes no progress while the gateway waits for it (5s..1h); also the storage-side idle timeout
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
    max_batches: 16               # optional, ≤ git.lfs.max_batches_per_channel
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
`host_error`, `limit`, `timeout`, and since T4 `aborted`: see "T4 notes"). The object content, the host's `href`, headers and action URLs (signed) are not
recorded; storage host names are (in `git.lfs.object`) for egress review. Metrics: objects and bytes per operation and
result.

## 4. Threat analysis

Adversaries: AD-1/AD-3 (malicious agent, stolen agent key), AD-4 (malicious or compromised git host). Assets: host
credentials (the profile's SSH credential, host-issued LFS tokens), repository content the profile may not read or
write, gateway availability, the host's storage quota.

| # | Threat | Mitigation |
|---|---|---|
| 1 | **Credential exposure.** The agent gets the host's LFS token or a storage URL signature and uses it outside HallPass (or after the grant ends). | `git-lfs-authenticate` is never relayed; hrefs, headers and action URLs are never sent, logged or recorded; tokens live in memory per channel and die with it. Host-issued per-URL headers are sent only to the host they were issued for and dropped on any change of host, including by redirect (§3.2). |
| 2 | **Write through a read profile.** An agent with `git-read` uploads. | The operation is fixed by the command and checked against the capability before the channel exists; `put-object` is refused in a `download` channel; the upstream `git-lfs-authenticate` uses the channel's operation, so the host's token is read-only too where the host scopes it. **Observed on GitHub (T0):** a read-only deploy key cannot obtain an `upload` token at all (exit 1, `bad_permissions`), and a download token gets 403 on an upload batch, so GitHub enforces it independently; operators should give read profiles read-only keys. |
| 3 | **Other repositories.** An agent asks for objects of a repository outside the profile's patterns, or a path that climbs out. | Same `SplitPath` and pattern checks as git; the upstream path is the validated forward path, quoted with `gitproto.Quote` for `git-upload-pack` and `git-receive-pack`; for `git-lfs-authenticate` it is sent unquoted behind an allowlist (see "T4/T5 note"). `get-object` only for OIDs the batch answered in the same channel. The host decides what the credential may read; LFS objects are per repository on common hosts. |
| 4 | **SSRF via the host.** A compromised host returns hrefs to internal services. | https only, host names only, egress guard on the resolved IP at dial time (DNS rebinding), bounded redirects whose every target passes the same checks including `lfs.hosts`, optional per-remote host list (§3.2). |
| 5 | **Leaking a long-lived credential to storage.** The `*.blob.core.windows.net` problem of API targets. | HallPass never adds its own credential to LFS requests; it sends only the host's per-URL headers, to the host they were issued for, and drops them on any change of host, including by redirect (§3.2). |
| 6 | **Content integrity.** A malicious host or storage serves wrong bytes; an agent uploads bytes under someone else's OID. | Size and SHA-256 checked while streaming in both directions; a mismatch ends the transfer before completion, `verify` is not called. GitHub also checks OIDs (T0: S3 rejects a mismatched body); that is a second layer, not the one relied on. |
| 7 | **Resource exhaustion.** Huge or endless objects, slow-loris transfers, many batches. | Per-object and per-channel limits, idle timeouts, the channel counts against concurrency limits and grant duration; the enforcer ends it on expiry, revocation or lockdown (HP-GRT-008). |
| 8 | **Storage quota abuse.** An agent with `git-write` uploads objects without pushing a ref (ref rules do not apply to LFS objects). | Opt-in per profile; per-object and per-channel byte limits; every object recorded with its size. The host's quota is the backstop. |
| 9 | **Hostile protocol input** (agent pkt-lines, host JSON). | Bounded pkt-line and JSON readers, strict OID and size syntax, fuzz targets for both parsers. |
| 10 | **Unrecorded content.** LFS content is not in the recording. | Same deviation as git packs (ADR-0047): the host keeps the content; OIDs and sizes are recorded so the exact objects can be retrieved from the host. |

**Residual risks.** HallPass handles LFS content in memory (it could read it; it already could read git packs).
HallPass holds host-issued tokens in memory for the channel, renewing a token when it is used within 30 s of its stated expiry and once after a 401/403 from the batch or verify call. A host that scopes its LFS token per repository but not per
operation still relies on HallPass's operation check. Locks are not supported: the `locking` capability is not
advertised in the first version.

## 5. Policy and compatibility

- Opt-in per profile (`git.lfs.enabled`, default **false**), so no existing profile gains LFS access on upgrade.
  With it on, `download` follows `git-read` and `upload` follows `git-write`. Rollback: turn it off (or the global
  switch); behaviour is then today's, with the clearer refusal (T1).
- Agents need git-lfs ≥ 3.0 (pure SSH protocol, released 2021). No client configuration; `<remote>+<profile>@gateway`
  pins the profile as for git.
- Hosts: any host whose SSH server answers `git-lfs-authenticate` (GitHub, GitLab and Gitea among others; confirmed
  per host in T0) with an HTTPS batch API. The profile's SSH credential must be allowed to use LFS on the host. Confirmed on GitHub (T0):
  a deploy key works for both operations; a **read-only** deploy key can `download` but its `upload` authenticate is refused by GitHub itself
  (and a download token cannot start an upload batch), so GitHub enforces read-only keys independently of HallPass's `git-read`/`git-write`
  check. The operator should still give a read profile a read-only key: that is what makes threat #2 hold even if HallPass's check had a bug.

## 6. Task split

| Task | Content | Depends on | Ships in |
|---|---|---|---|
| T0 | Spike (also: what `transfer` git-lfs 3.x sends over SSH): against a disposable repository on each target host, capture the `git-lfs-authenticate` answer, batch response shape, storage host names, redirect behaviour, whether a deploy key works for upload/download, and server-side OID verification. Recorded in git-lfs.md 'T0 findings'; the raw output stays outside the repository (it contains repository identifiers). | — | **done** for GitHub (2026-12-01, T0 findings); other hosts when they are added |
| T1 (**done**, #23, released in 0.8.1) | Clear refusal: `ParseCommand` recognizes `git-lfs-transfer`/`git-lfs-authenticate` and answers `Git LFS is not supported through this gateway yet` (exit 81, no host contact) instead of the grammar's `exec` hint. Unit and e2e tests. Docs: agent guide, operators' git page (with the `GIT_LFS_SKIP_SMUDGE` note). | — | patch release |
| T2 (**done**) | `internal/gitproto/lfs`: pkt-line protocol server for the agent side (negotiation without the `locking` capability, batch, get/put/verify, quit), bounded parsers, fuzz targets; require `transfer=ssh` and `hash-algo=sha256` (answered by T0, git-lfs 3.8.0; re-check on other 3.x versions). No network. See "T2 notes" below. | — | minor release |
| T3 (**done**) | `internal/gitproto/lfs/upstream`. LFS client: upstream `git-lfs-authenticate` over the profile's SSH connection, batch client, streaming transfers with hashing, URL checks and the egress guard (§3.2), token renewal. Tests against a local LFS reference server, including: a redirect to another host drops the host-issued headers and re-checks `lfs.hosts` and the egress guard; a name that resolves public at check time and internal at dial time is refused (DNS rebinding, check on the resolved IP). See "T3 notes" below. | T0 | minor release |
| T4 (**done**: T4a wiring and T4b web UI, operator and agent docs; the Terraform provider is separate, §7) | Wiring in `internal/sshproxy`: profile choice and capability per operation, `git.lfs` profile rules (inventory, migration, REST API, web UI), config keys, limits, enforcer termination, recording events and metrics. | T1–T3 | minor release |
| T5 (**done**: T5a local e2e in `internal/app/git_lfs_e2e*_test.go`; T5b external check, [evidence](../evidence/r18-lfs-github-2026-12-04.md), 2026-12-04) | End-to-end tests: real git-lfs through the in-process gateway against a local LFS server (upload, download, read-only refusal, other repository, size limit, mismatch, revocation mid-transfer, SSRF hrefs). External verification against a hosted service (a fresh disposable repository with write and read-only deploy keys (as in T0)), including that the read-only key downloads objects the write key uploaded. | T4 | minor release |
| T6 (**done**, 2026-12-04) | Docs and records: THREAT_MODEL entry, security-guarantees, TEST_STRATEGY rows, operator and agent docs, CHANGELOG, `ParseCommand` package comment; ADR-0065 status to implemented once T5 passes (done). | T5 | minor release |
| T7 (later) | Locks (`list-lock` with `git-read`, `lock`/`unlock` with `git-write`), relaying to hosts that serve `git-lfs-transfer`. | T6 | later |

## 7. Release and configuration-as-code scope

- **T1** is a bug-fix-sized change with no interface change: next patch release of the current line.
- **T2–T6** add configuration keys, a profile field, a database migration and timeline events: a **minor** release
  (VERSIONING.md), the next one after the current line.
- **Operators / Terraform** (future work; the provider lives in a separate repository, the REST API and the web console already carry the fields): the Terraform provider's git access-profile resource needs
  the `lfs` block (`enabled`, `max_object_bytes`); operators then set `lfs.enabled = true` on the profiles that
  should move LFS objects (read profiles for downloads, write profiles for uploads) and, optionally, `lfs.hosts` on
  the git remote. **No API target changes** are needed: do not add `github.com` or storage hosts to API targets for
  LFS. If the gateway's own network egress is filtered, allow HTTPS to the host's LFS and storage host names found in
  T0. Policy rules, roles and approvals are unchanged; agents need git-lfs ≥ 3.0.
- **Concurrency.** git-lfs opens up to 8 concurrent transfers by default, for downloads as well as pushes. Each concurrent transfer is its own `git-lfs-transfer` SSH channel and counts against the role's `max_concurrent_per_agent` (default 2), which limits all of an agent's concurrent channels for the role. So a multi-object upload or download can fail with `concurrency limit reached for this role`, depending on timing (observed on a push to GitHub, evidence file). During a push, the `git-receive-pack` channel counts too. Agents set `git config lfs.concurrenttransfers 1` (a push then needs two channels: `git-receive-pack` and one LFS channel), or operators raise `max_concurrent_per_agent` on roles that use LFS.


## T0 findings (2026-12-01)

T0 ran in two steps: a local run of git-lfs 3.8.0 against a scripted fake SSH server (the protocol facts below), then a probe run outside the gateway at the operator's request against
a disposable private GitHub repository with one write deploy key and one read-only deploy key (git-lfs 3.8.0 client; github.com over SSH,
host key pinned). **Observed** means seen in one of these runs; the probe used tiny objects (37 bytes) and one run per key. The raw output
is not in this repository (it carries repository identifiers); the facts below are what the design relies on. Re-run the probe when a
host's behaviour is in doubt; GitHub's values are not a contract.

### Observed: what git-lfs 3.x sends over the pure SSH protocol

- Connection order: git-lfs first tries `git-lfs-transfer <path> <operation>` (operation `upload` or `download`) over SSH, with
  `-oControlMaster=yes -oControlPath=…/lfs.sock` options. If the pure SSH negotiation fails (EOF, non-zero exit), it falls back to
  `git-lfs-authenticate <path> <operation>` and the HTTPS batch API, retrying that command several times (observed: 6 tries).
- Server speaks first: pkt-lines `version=1`, optional capabilities (e.g. `locking`), flush. The client answers `version 1` + flush, and the
  server must reply `status 200` + flush before the client continues.
- The batch request is: `batch`, then arguments `transfer=ssh`, `hash-algo=sha256`, `refname=<ref>`, flush, then one `<oid> <size>` line per
  object, flush. So the SSH adapter sees **`transfer=ssh`** and **`hash-algo=sha256`** explicitly; the strict check (§3.1 step 6)
  requires both and rejects any other value or none. Observed `refname=refs/heads/` (a bare prefix) when the repository had no
  resolvable HEAD; with a normal checkout it is expected to be the full ref. T2 must not depend on its value.
- The capture was an upload; the download batch (same argument names expected) was not captured. T2 tests should cover both.
- Not captured: put/get/verify/lock exchanges (the fake server answered the batch with an empty `status 200`).

### Observed on GitHub

| Question | Answer |
|---|---|
| Pure SSH (`git-lfs-transfer`) on the host | **Not supported**: `Invalid command`, exit 1, for both operations and both keys. git-lfs falls back to `git-lfs-authenticate` (fallback observed in the local run). |
| `git-lfs-authenticate` answer | JSON with `href` (`https://lfs.github.com/<owner>/<repo>`), `header` (`Authorization: RemoteAuth …`, `Github-Deploy-Key`), `expires_at`, `expires_in`. Lifetime: **599 s** for `download`, **21599 s** for `upload`. |
| Deploy keys | Both a write and a read-only deploy key get a download token. The write key gets an upload token. The **read-only key's `upload` authenticate fails** (exit 1, stderr `{"auth_status":"bad_permissions",…}`, "marked as read only"). An upload batch sent with a download token gets **403** "Bad credentials". So GitHub enforces read-only keys, at the token and at the batch API. User keys were not tested. |
| Batch, upload | Per object: an `upload` action on `github-cloud.s3.amazonaws.com` (an S3 PUT; `expires_in` 900; headers `Authorization`, `x-amz-content-sha256`, `x-amz-date`) and a `verify` action on `lfs.github.com` (carries the `RemoteAuth` token). |
| Batch, download | Per object a `download` action on `github-cloud.githubusercontent.com` (signed query string, `expires_in` 3600, no header). An unknown object gets a per-object error `404 Object does not exist on the server` in a 200 batch answer. |
| Redirects | None on the download requests (the signed URL answered directly). Not recorded for the other requests. |
| Server-side OID check | **Yes.** A body that does not hash to its declared OID is rejected by S3 at the PUT (400 `XAmzContentSHA256Mismatch`, because the signed `x-amz-content-sha256` is the OID); `verify` for it answers 404 and the object never appears in a download batch. Correct bodies: PUT 200, verify 200, download body equals the OID. |

### Not covered

- The read-only key was not tested against objects the write key had uploaded (each run used its own objects), so "a read-only key can
  actually fetch a real object" is inferred from its download token, not seen.
- User (non-deploy) keys, other hosts (GitLab, Gitea, self-hosted), redirect behaviour of other hosts, large objects (transfer longer than
  the 900 s upload action), repositories with LFS quota exhausted. The probe also did not capture the shape of GitHub's refusal when a
  repository has LFS disabled.
- The download batch argument values over SSH (see above) and other git-lfs 3.x versions.

### Consequences for the design

Checked against the results; no requirement was relaxed.

- **Upstream is `git-lfs-authenticate` + HTTPS** (§3.1 step 5). The agent-facing side stays HallPass's own pure SSH server (§3.1 step 4).
  Relaying to hosts that serve `git-lfs-transfer` (T7) stays a later optimisation for those hosts only (§3.1 step 9).
- **Storage hosts** for `lfs.hosts` examples: §3.2.
- **OIDs:** S3 checks them too; HallPass still verifies (§3.1 step 8, threat 6).
- **Lifetimes:** the download token is short (10 min), so renewal is on the normal path; storage actions are short (900 s upload) and are
  re-requested per OID when expired (§3.1 steps 5 and 6).
- **Read-only keys:** GitHub enforces them (threat 2, §5).

## T2 notes (`internal/gitproto/lfs`)

Implemented against the proposal (git-lfs v3.8.0, `docs/proposals/ssh_adapter.md`) and verified with the real git-lfs 3.8.0 client (`TestRealGitLFS`: upload and
download of a 1.3 MB object through a fake ssh that runs the server; skipped when git-lfs is not installed). Facts observed from the real client that the
proposal does not state, and that the tests pin:

- Success responses without data are `status 200` + flush-pkt (no delim-pkt); errors are `status <code>`, delim-pkt, message lines, flush-pkt.
- A batch is `batch`, arguments, delim-pkt, one `<oid> <size>` line per object, flush-pkt (T0's "flush" before the object lines is a delim-pkt).
  This also holds for `download` (`transfer=ssh`, `hash-algo=sha256`, `refname=…` as for upload).
- `get-object` and `verify-object` carry `size=` as well; the server checks it against the batch. `put-object` sends `size=`, delim-pkt, data, flush-pkt.
- git-lfs sends `list-lock` (with `refname=`) before an upload even though `locking` is not advertised. The server answers it as an unknown
  command (`status 400`), keeps the session, and git-lfs prints "does not support the Git LFS locking API" and goes on.
- `noop` means "nothing to do" to git-lfs: `fetch`, `pull` and `push` then exit 0 without the object. A per-object backend refusal (a missing download, a refused upload) is therefore **never** answered as `noop`: the batch offers the session's action and the refusal is returned as the `status` of `get-object`/`put-object` for that OID (without a call to the backend; `put-object` data is drained), which makes git-lfs fail. `TestRealGitLFS` pins both directions (`fetch`/`pull` of a missing object and `push` of a refused upload exit non-zero). `noop` is only for an upload of an object that is already stored.
- Not covered: other git-lfs 3.x versions; the byte stream was captured with one client version.

Behaviour of the server beyond the proposal: `get-object`/`put-object`/`verify-object` only for an OID of a batch of the same session, with the matching action
and declared size (`verify-object` only after a verified `put-object`); a session is fixed to one operation; `put-object` withholds the last byte from the backend until
size and SHA-256 match; `get-object` withholds the last packet until they match and, if the stream is bad after the `status 200` header went out, the session
ends without the final flush-pkt (the status line cannot be taken back); framing violations (bad or oversize pkt-line, too many arguments, control characters)
end the session; the object count, object size, argument and distinct-OID counts are bounded; only `StatusError` text from the backend reaches the agent.
The per-channel byte limit, idle timeouts, recording and metrics belong to T4 (the server offers `OnBatch`/`OnObject` callbacks for the recorder).

## T3 notes (`internal/gitproto/lfs/upstream`)

`upstream.Client` implements T2's `lfs.Backend` for one channel (one repository, one operation). The SSH side is the `Runner`
interface (run a command line on the host, bounded stdout/stderr, exit status), so T4 can plug in a session on the profile's existing
connection; the HTTPS side has its own transport (no environment proxy, certificates verified, dials through an `egress.Guard`).
Configuration keys (`git.lfs.*`, `lfs.hosts` on the remote) are T4: the client takes the guard, the host list and the timeouts as options.

Tested against a local reference server (TLS, HTTP/1.1 and HTTP/2; batch API and verify on one host name, an object store on another
with signed download URLs and an S3-like upload that checks the OID, as observed in T0) and through T2's server: download and upload
sessions, token renewal at the 30 s margin and once after a 401/403, re-batch of one OID near expiry and once after a storage 403,
redirects (host change drops the host-issued headers, same host keeps them, too many, to http, to an IP literal, to another port, outside
`lfs.hosts`, to private and metadata addresses), the egress guard on the batch href, DNS rebinding (public at check time, metadata address
at dial time), size and SHA-256 mismatches in both directions, bounded authenticate and batch output, idle storage transfers, and that no
URL, token or signature appears in an error. Fuzz targets: the batch response parser and the authenticate answer.

How the design was read where it leaves room (no requirement relaxed):

- **Errors.** The agent only sees fixed texts (and, for a policy refusal, the validated host name so the operator can update
  `lfs.hosts` or the egress ranges). The host's messages (authenticate stderr, per-object `error.message`, HTTP bodies) are never passed
  on. Causes kept for the caller's logs have URLs removed. Result classes follow T2's mapping: policy and host refusals are 4xx (`refused`),
  host failures 502 (`host_error`), size or SHA-256 mismatches `mismatch`, an idle transfer 504.
- **Token renewal.** On first use within 30 s of `expires_at`/`expires_in` (the earlier of the two; lifetimes are capped at a year),
  and once after a 401/403 from the batch call. A token without a stated expiry is used until the host refuses it. The verify action
  carries its own header (on GitHub the `git-lfs-authenticate` token), so a 401/403 from verify renews the token **and** repeats the
  batch for that OID to get a fresh verify action, then retries once.
- **Storage 403 on upload.** The upload is retried after a repeated batch only when the storage refused it before HallPass read any
  byte of the agent's data (the request sends `Expect: 100-continue`): a streamed object cannot be sent twice. A 403 after data was
  sent fails the `put-object`; git-lfs retries it as a new command, which then re-batches if the action is close to expiry.
- **Redirects.** At most 3, each checked like the original URL; on a change of host the host-issued headers, `Authorization` and
  `Cookie` are removed, and `Referer` (the previous, possibly signed URL) is never sent. A redirect of an upload (PUT) is never followed,
  whatever its status: Go would turn a 301/302/303 into a body-less GET (a size 0 `put-object` would then "succeed" with nothing
  stored) and cannot replay a streamed body for a 307/308. It fails the command as a host error (tests for 301, 302, 303, 307 and 308,
  with sizes 0 and more, check that the target is never contacted and that `Verify` is not allowed afterwards).
- **`lfs.hosts` patterns.** Exact names or `*.domain`, where `*.` matches one or more labels in front of the domain but not the domain
  itself, and the domain needs at least two labels (`*.com` is refused). Host names whose last label is numeric are refused as IP spellings.
- **The agent's ref.** The `ref` of the agent's batch request is passed on to the host's batch body after validation (§3.2 says the
  agent controls only OIDs, sizes and bytes: the validated ref is the one further agent-chosen value that reaches the host). It is
  sent only when it is a full `refs/…` name of at most 1024 bytes without control characters, spaces or a trailing slash (otherwise it is
  left out); nothing else of the agent's request is forwarded.
- **Host-issued headers.** Validated (count, size, syntax); framing, hop-by-hop and proxy headers (`Host`, `Content-Length`,
  `Transfer-Encoding`, `Connection`, `Expect`, `Referer`, …) are dropped. HallPass adds only its own `Accept`/`Content-Type`,
  `User-Agent` and, on uploads, `Expect`.
- **Integrity.** Downloads are checked again in the client (length, Content-Length, no content encoding, SHA-256 at EOF). Uploads are
  checked by the client as well: like T2's reader it withholds the last byte until the agent's data has ended with the declared size and
  SHA-256, so a body that is too long, too short or different never completes a storage request, independent of T2. `Verify` is only
  called after a matching `Put` of the same client; an upload batch that answers "already there" on re-batch counts as uploaded.
- **Timeouts.** `RequestTimeout` (60 s) bounds `git-lfs-authenticate`, batch and verify calls and response headers; `IdleTimeout`
  (60 s) ends a transfer only while the storage side makes no progress. Time spent waiting for the agent is T4's idle timeout.

Not covered yet: a real host (T5 runs against a hosted service), hosts other than the GitHub shapes seen in T0, and the wiring, limits per
channel and recording (T4).

### T4/T5 note: the upstream `git-lfs-authenticate` path is sent unquoted (T5b finding)

GitHub answers `ERROR: invalid repository: 'owner/repo.git'` (exit 1) when the path of `git-lfs-authenticate` is quoted; the bare
`owner/repo.git` and `/owner/repo.git` work. The local test host split on whitespace and accepted quotes, so T3 to T5a never saw it.
Since the command is an SSH exec string parsed by the host's shell, the bare path is built only by `authCommand`
(`upstream/auth.go`), which refuses (instead of escaping) any path outside `^/?[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`, any `..`, any
segment that is `.` or starts with `-`, and any operation other than `download`/`upload`. Layers, in order: the remote's forward path is
split by `gitproto.SplitPath` (same character set, no `..`, no leading `-`) when `ParseCommand` parses the agent's command; `upstream.New`
re-checks it with `SplitPath`; `authCommand` checks it again at the point of use. Tests: the allowlist accepts and rejects the right
paths, including `a; rm`, `$(x)`, backticks, newlines, `--upload-pack=`, spaces and quotes; `lfstest` now rejects a quoted path as GitHub
does, so the old code fails the e2e tests. The other upstream commands (`git-upload-pack`, `git-receive-pack` in `sshproxy`, the thin-push base
fetch) still quote the path with `gitproto.Quote`: git hosts accept quoted paths there by design, and their paths pass the same validation.

## T4 notes (wiring, `internal/sshproxy`)

T4 is split: **T4a** (this part) wires T2 and T3 into the SSH proxy; **T4b** adds the web UI, Terraform, inventory
import/export and operator documentation for the profile's `git.lfs` block and the remote's `lfs.hosts`. The data model, validation, enforcement and the REST API
(`git.lfs` on roles and `lfs.hosts` on git remotes, in the OpenAPI schema) are in place, so an administrator can opt a
profile in through the API; the web UI, Terraform and operator docs follow in T4b. A profile is off unless it sets
`git.lfs.enabled: true` explicitly (omitted, empty and false all mean off, in the model, in JSON decoding and in
stored rows; migration 0034 adds no opt-in), and every `git-lfs-transfer` of a profile that has not opted in is
answered with exit 82 (the ADR-0065 answer) instead of T1's "not supported" message. `git.lfs.enabled: false` keeps T1's message.

What T4a does:

- **Commands.** `git-lfs-transfer <remote>/<owner>/<repo>.git download|upload` is parsed like the git services (same
  quoting, same repository rules); a malformed command is exit 81. `git-lfs-authenticate` from agents is still
  refused (exit 81) with a hint to use git-lfs ≥ 3.0, which speaks the SSH protocol; it is never relayed.
- **Access.** Profile choice, requests, approvals and grants are git's. Only profiles whose `git.lfs.enabled` is true are
  candidates; `download` needs `git-read`, `upload` `git-write`. The channel row stores service
  `git-lfs-transfer` and the operation (migration 0034), and registration re-checks both. As with every git channel, the
  enforcer ends a live channel on grant revocation, key or credential revocation, lockdown and expiry; since ADR-0067 it also ends a live channel when a role edit removes or changes what the channel uses (the opt-in, the capability, a repository pattern, `remote_user`, the LFS limits), and a removed `lfs.hosts` entry is refused from the next batch (ADR-0067 item 12).
  Role edits through the REST API replace the profile's `git` block as a whole: a client must send `git.lfs` again,
  or the profile is off.
- **Upstream.** `git-lfs-authenticate` runs in a new session on the profile's existing SSH connection to the host (one
  per call, bounded output). HTTPS goes through a dedicated public-only egress guard built from
  `git.lfs.allow_cidrs`/`allow_special_cidrs` and the remote's `lfs.hosts` (validated when stored: at most 32
  patterns, T3's rules).
- **Limits.** The object limit is the lower of `git.lfs.max_object_bytes` and the profile's `max_object_bytes`.
  `max_bytes_per_channel` counts the bytes moved on the agent's side in both directions, including upload data the
  gateway reads and discards after refusing an object. Before each transfer the backend checks the declared size
  against what is left and answers **413 (result `limit`)**, so git-lfs gets a per-object error and the stream
  stays in sync. As a backstop, a channel that moves more than the limit plus one maximum object plus 2 MiB (framing,
  commands, drained data) is ended (close reason `lfs_byte_limit`, exit 89).
- **Timeouts.** `git.lfs.idle_timeout` (default 60 s) ends a channel only while the gateway waits for the agent (the
  next command, upload data, or a write the agent does not take) and nothing moves (close reason `idle_timeout`, exit
  87). Waiting for the host is bounded by `request_timeout` and by the same idle value on storage transfers.
- **Batch commands.** Each batch is an authenticated call to the host, so a channel may send at most
  `git.lfs.max_batches_per_channel` (default 64; a profile may lower it with `git.lfs.max_batches`); further batches are
  answered with status 429 and recorded, without calling the host.
- **Termination.** Grant, key and credential revocation, expiry, lockdown (the enforcer) and destination keepalive failures close the agent's
  stream at once (an in-flight transfer is cut, recorded `aborted`), and the channel exits 87 (88 for keepalive).
  A session that ends normally exits 0; one that ends with a protocol error exits 1.
- **Recording.** `git.lfs.batch` (operation, object count, total declared size, batch status, counts of download,
  upload and no-op answers) and `git.lfs.object` (command, OID, size, bytes, status, result, `duration_ms`, and the
  storage host name when known, including the host `lfs.hosts` refused). `git.requested` and `git.transferred`
  carry the operation. No URL, token, header or object content is recorded; the tests check timeline and channel rows
  for them. Metrics: `hallpass_git_lfs_objects_total` and `hallpass_git_lfs_bytes_total` by operation and result
  (verify commands are not counted). The new events are not published to Pulse yet (T4b decides).

How the design was read where it leaves room (no requirement relaxed):

- **Result `aborted`.** §3.4 lists six result classes. A transfer cut by the agent (it stopped reading or sent less
  data than declared) or by the session ending (revocation, idle timeout) is recorded as `aborted` rather than
  `host_error`, so the record does not blame the host for the agent or the gateway. A get-object stream the storage
  side breaks is `host_error`, or `timeout` when it made no progress (504); a refusal by `lfs.hosts` is
  `refused`.
- **`git.lfs.idle_timeout`** is a new key (§3.3 named only idle behaviour): 5 s–1 h, default 60 s.
- **Global switch off.** With `git.lfs.enabled: false` the gateway keeps T1's exit-81 message instead of exit 82, since
  no profile can use LFS then and the message is the useful answer.

Tested (`go test -race`, `internal/app/git_lfs_e2e_test.go` and the package tests) against `internal/gitproto/lfs/lfstest`
(a local TLS LFS server on reserved test names, resolved through the guard to loopback): a real git-lfs 3 push and clone
through the gateway; access refusals (no opt-in, other repository, read-only profile uploading, malformed commands,
`git-lfs-authenticate`); the per-channel limit answered with 413 and then the hard cap; revocation mid-upload;
the idle timeout; a broken download stream and an `lfs.hosts` refusal. Not covered: a real host (T5), the web UI (T4b). The REST API is covered by `TestGitLFSAPI` (omitted, false and true; validation of
`lfs.hosts`), the batch-command cap by `TestBatchCommandLimit`. The end-to-end tests fail instead of skipping when
`CI` is set and `git-lfs` is missing.
