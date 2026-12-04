# Git remotes

Agents can clone, fetch and push with plain git through HallPass, with the same requests, approvals and time-bound
grants as for servers. HallPass holds the key that logs in to the git host, decides which repositories and branches
an agent may touch, and records what was pushed. Git remotes live on their own **Git** page, separate from servers.

<Shot name="git-remotes" themed alt="The Git page listing a git remote" />

## How it works

```
git clone center:github/acme/api.git      # "center" is the agent's Host entry for the gateway
```

1. The agent's git connects to HallPass over SSH and asks for `git-upload-pack` (clone, fetch) or `git-receive-pack`
   (push) of `github/acme/api.git`.
2. HallPass reads `github` as the git remote and `acme/api` as the repository, and picks the **access profile** of
   that remote that covers the repository and the operation. An agent can name one profile in the SSH user
   (`github+acme-push@center:github/acme/api.git`); only that profile is then considered. Without it, the profile
   comes from the agent session's grants: an active grant first, then auto-approved, then requestable, ties going to
   the profile name. Agents that push as two identities (say a bot account and a person's) should pin each remote to
   its profile, as the [agent guide](/agents/#git) shows.
3. It reuses the agent's active grant, or creates a request and waits for approval like `connect` does.
4. It runs the git service on the real host with the profile's login key, which the agent never sees.
5. For a push, it checks every ref update before anything reaches the host (see [Push rules](#push-rules)).

A remote the agent may not see, a repository no profile covers and an operation no profile allows all get the same
answer: `repository not found or not permitted`.

## Add a git remote

**Git → New git remote**, then pick a preset (GitHub, GitLab.com, Bitbucket Cloud) or **Other host** for your own
server. The name you choose (for example `github`) is the first part of every repository path agents use.

1. **Allow the host's addresses.** HallPass only connects inside `egress.allow_cidrs`. Add the git host's published
   SSH address ranges (GitHub, GitLab and Bitbucket publish theirs).
2. **Pin the host key.** Under **Host identities**, **Scan host keys**, compare each fingerprint with the ones the
   provider publishes (linked on the page; keys that match a preset's published fingerprints exactly are marked), and
   confirm. HallPass never trusts a key on first use.
3. **Create access profiles** (below), and install each profile's login key on the host.

## Access profiles

An access profile is like a server role: agents request it, policy rules decide who may use it, and it has its own
login key. Instead of a remote account and shell capabilities it has:

<Shot name="git-remote" themed alt="A git remote with a read profile for every acme repository and a push profile limited to agent branches" />

| Setting | Meaning |
|---|---|
| **Repositories** | Patterns for the repositories it covers, matched without `.git` and case-insensitively. |
| **Allow pushing** | Off: clone and fetch only. On: push, limited by the push rules. |
| **Push rules** | Which branches and tags may change; see below. |
| **Git LFS** | Off by default. On: the profile may use Git LFS, see [Git LFS](#git-lfs). |
| **Approvers needed** | How many distinct approvers each request needs (1–5). |
| **Durations** | Default and maximum grant length. |

### Patterns

| Pattern | Matches |
|---|---|
| `acme/api` | exactly `acme/api` |
| `acme/{api,web}` | `acme/api` and `acme/web` |
| `acme/*` | any repository directly under `acme` |
| `acme/**` | anything under `acme`, including subgroups such as `acme/team/tool` |
| `team-*/infra` | `team-a/infra`, `team-blue/infra`, … |
| `v?.*` | one character for `?`: `v1.2`, `v2.0-rc.1` |

`*` never crosses a `/`; `**` does. Patterns are entered one per tag in the form: press Enter after each.

### Login keys

Expand a profile and **Generate key**, then install it on the host:

- **GitHub:** add it as a **deploy key** on each repository (tick *Allow write access* for push profiles), or to a
  machine user that has access to the repositories.
- **GitLab:** a deploy key per project (with *Grant write permissions* for push), or a bot user.
- **Bitbucket:** an access key per repository (read-only), or a bot account for pushing.
- **Your own host:** the `authorized_keys` of the account that owns the repositories.

The profile shows the **Public key** to copy (`ssh-ed25519 AAAA… hallpass:<remote>/<profile>`), without the
`authorized_keys` options that git hosts reject. **Probe** checks that the host accepts the key; then **Activate** it.

### Disabling and deleting

Each profile row has **Disable** and **Delete**; the git remote's page has the same for the whole remote. Disabling
ends active access and cancels pending requests until you enable it again. Deleting also revokes the profile's login
keys (remove the deploy keys on the git host too) and cannot be undone. The name can be used again, and past sessions
and the audit log still show the deleted profile or remote. Deleting a remote deletes all of its profiles.

## Push rules

HallPass reads the list of ref updates at the start of every push and refuses the whole push if any update breaks a
rule. A refused push never reaches the host, so nothing changes there.

| Rule | Effect |
|---|---|
| **Branches agents may create and update** | Branch patterns relative to `refs/heads/`, for example `agent/**`. Any other branch is refused. |
| **Protected branches** | Never created, updated or deleted, even when an allowed pattern matches (for example `main`, `release/*`). |
| **Tags agents may create** | Tag patterns, for example `v*-rc.*`. Existing tags are never moved or deleted. Empty: no tags. |
| **Branch deletion** | Off by default. On: allowed branches may be deleted. |
| **Force-push** | Off by default: see below. |

Notes, pull request refs and other refs are always refused. Signed pushes (push certificates) are not supported.

### Force-push

With **Force-push** off, every update of an existing branch must be a fast-forward. HallPass reads the commits in the
pushed pack as they stream to the host and follows their parents, read exactly as git reads them, from the new branch
tip back to the old one. It holds back the last bytes of the pack until that succeeds; if it does not, it ends the
connection, the host rejects the incomplete pack, and the branch stays where it was.

An update HallPass cannot prove from the pushed commits alone, such as moving a branch to a commit the host already
has, is refused too. The agent sees:

```
hallpass: push refused: refs/heads/agent/fix: cannot prove a fast-forward from the pushed commits; force-push is blocked
```

By default git sends a *thin* pack, which may hold objects as deltas against objects the host already has. After a
repack with reachability bitmaps (`git gc` or `git maintenance` in a repository that writes bitmaps), git can reuse
a stored delta of a new commit against a commit on the host. HallPass cannot read such a commit, so it cannot prove
the update and refuses it. The message then ends with `push again with git push --no-thin`: `--no-thin` makes git
send every new commit whole, and the push goes through. The check is not relaxed for thin packs. A profile can also be allowed to fetch the missing commits from the host while the push waits, and prove the push as usual; then the plain push goes through without `--no-thin`. This needs `thin_push_bases` on the profile, with git-read and git-write. The fetch is one extra read from the host under the profile's credential, bounded in time and size. If it fails for any reason, the push is refused with the same hint.

Branch protection on the host itself remains a good second layer.

## Git LFS

Repositories that keep large files in [Git LFS](https://git-lfs.com/) work through a git remote when the access
profile opts in. HallPass speaks the pure-SSH LFS protocol to the agent (`git-lfs-transfer`, git-lfs 3.0 or newer)
and acts as the LFS client towards the git host: it asks the host for its LFS endpoint with the profile's login key,
calls the batch API and moves the objects itself. The host's LFS token and storage URLs never reach the agent.

**Turn it on per profile.** Edit the profile and switch on **Git LFS** (`git.lfs.enabled` in the API). A profile
never gains LFS on its own: an omitted block, an omitted `enabled` and `false` all mean off. With it on, clone,
fetch and pull may download LFS objects (the profile needs git-read) and push may upload them (git-write). Agents
whose profile has not opted in get `repository not found or not permitted` (exit 82) for LFS, like any operation the
profile does not allow.

| Profile setting (`git.lfs`) | Meaning |
|---|---|
| `enabled` | Opt in. Default off. |
| `max_object_bytes` | Largest object for this profile, 1 MiB to 64 GiB (the form takes MiB). Empty or 0 uses the gateway's `git.lfs.max_object_bytes` (default 2 GiB). A profile can only lower the gateway's limit. |
| `max_batches` | Batch commands per channel, 1 to 10000. Empty or 0 uses `git.lfs.max_batches_per_channel` (default 64). Only lowers. |

**Restrict the host names (optional).** On the git remote's page, **Git LFS hosts** lists the host names the git
host may send in its LFS batch, verify and storage URLs: exact names (`lfs.example.com`) or `*.domain` patterns, at
most 32. IP addresses, ports, URLs, `localhost` and top-level wildcards such as `*.com` are refused. Empty allows any
public host name. Check the names your repositories actually use in the session timeline (`storage_host` of
`git.lfs.object`) before narrowing the list; an object whose URL is outside the list is refused.

**Gateway limits and switch** are configuration keys (`git.lfs.*`, see
[Configuration](/reference/configuration#git-lfs-git-lfs)): `git.lfs.enabled: false` turns LFS off for every
profile, and agents then see "Git LFS is not supported through this gateway yet". HallPass only reaches LFS and
storage hosts inside `git.lfs.allow_cidrs` (default: any public address; private, loopback and link-local ranges stay
denied unless listed in `git.lfs.allow_special_cidrs`), separately from `egress.*`.

**Limits to know.**

- The git host must answer `git-lfs-authenticate` over SSH with an HTTPS batch API (GitHub, GitLab and Gitea do), and
  the profile's login key must be allowed to use LFS there. A read-only deploy key on GitHub can download but not
  upload.
- File locking is not supported; git-lfs prints that and carries on.
- **Concurrency.** git-lfs opens up to 8 concurrent transfers by default, for downloads as well as pushes. Each concurrent transfer is its own `git-lfs-transfer` SSH channel that counts against the role's `max_concurrent_per_agent` (default 2), so a multi-object upload or download can fail with `concurrency limit reached for this role`, depending on timing. During a push, the `git-receive-pack` channel counts too (observed on pushes to GitHub). Either have agents run `git config lfs.concurrenttransfers 1` (a push then needs two channels), or raise `max_concurrent_per_agent` (and `max_concurrent` if needed) on the roles that use LFS.
- Editing a profile ends the running channels it changes, within 5 seconds, with exit 87 (`role_changed`): removing `git-read` or `git-write`, narrowing the repositories a channel uses, the Git LFS opt-in, the remote user, the push rules or the Git LFS limits. Cosmetic edits, durations and concurrency limits end nothing. Edit a profile while no push is running if you want to avoid interrupting one.
- Through the REST API, a role edit replaces the whole `git` block, so send `git.lfs` again or the profile turns off.
  The web form keeps it (and every other git field) when you save.

Design, limits and threat analysis: [Git LFS design](https://github.com/aurimasniekis/go-hallpass/blob/main/docs/security/git-lfs.md).

## Several approvers

Set **Approvers needed** to 2 or more for sensitive profiles (for example any profile that pushes). Each approver
decides separately in the web console, Slack or Telegram; the request stays pending until enough distinct approvers
have approved, and any one denial ends it. Such profiles are never approved automatically by policy. See
[Approving requests](/operators/approvals#several-approvers).

## What is recorded

Git operations are recorded as metadata, not as byte streams:

- the repository, the operation and the bytes transferred;
- for every push, each ref update with the old and new commit IDs and whether it was a fast-forward;
- every refused push, with the reason;
- for a thin push that needed the fetch of missing commits, its result, the commit IDs requested and the bytes read from the host (IDs and counts only, never content).
- for Git LFS, one `git.lfs.batch` per batch (operation, object count, declared size, status) and one
  `git.lfs.object` per object (OID, size, bytes moved, duration, result: `ok`, `refused`, `mismatch`, `host_error`,
  `limit`, `timeout` or `aborted`, and the storage host name). No object content, URL or token is stored.

These appear in the session timeline and the audit log. The pushed code itself is not stored by HallPass: it is in the
repository.

<Shot name="git-timeline" themed alt="Session timeline: a push of a new agent branch, then a refused push to the protected main branch" />

## Agents

Agents need nothing beyond their usual `Host` entry for the gateway; see the
[agent guide](/agents/#git). A profile that requires a reason cannot get one from plain git, so the agent requests
access first and then retries the git command.
