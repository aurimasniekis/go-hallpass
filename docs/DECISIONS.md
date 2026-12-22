# HallPass — Architectural Decisions

> ADR log plus unresolved review items. Format per ADR: **Status · Context · Decision · Alternatives · Consequences**.
> Statuses: `accepted`, `proposed`, `superseded by ADR-NNNN`, `withdrawn`. ADR numbers are never reused.
> A decision that weakens a GOAL.md security requirement must be labeled **security-relevant change** and needs operator review.

## 1. Decision log

### ADR-0001 — Modular monolith, single active instance
- **Status:** accepted (WP00, 2026-10-23)
- **Context:** The brief requires SQLite, prefers minimal infrastructure, and requires a clearly supported topology. SSH sessions are
  stateful inside the process.
- **Decision:** One Go binary `hallpass` (`serve` plus admin subcommands) structured as internal packages with explicit interfaces.
  Exactly one active process per data directory, enforced by an exclusive `flock` on `<data>/hallpass.lock`. Recovery is cold standby:
  restore a backup on a new host. Writable SQLite on NFS/SMB is refused.
- **Alternatives:** microservices (operational overhead, distributed state for no benefit at A-7 scale); active-active with
  PostgreSQL (contradicts the SQLite requirement); active-passive with replicated SQLite (Litestream/LiteFS: adds failure modes,
  LiteFS needs FUSE and a lease service; Litestream is kept as optional backup, R-04).
- **Consequences:** Simple deployment and reasoning. Host loss → downtime ≈ RTO (target ≤ 15 min). Established SSH sessions cannot
  migrate, because transport keys, sequence numbers and channel windows live in process memory. Agents must reconnect after failover.

### ADR-0002 — SQLite via `modernc.org/sqlite`, WAL, `synchronous=FULL`, split pools
- **Status:** accepted
- **Context:** Need a durable, embedded, CGO-free database with predictable concurrency.
- **Decision:** `modernc.org/sqlite` (pure Go). Pragmas on every connection through the DSN: WAL, `synchronous=FULL`, `foreign_keys=ON`,
  `busy_timeout=5000`, `trusted_schema=OFF`. One writer connection using `BEGIN IMMEDIATE`, plus N `query_only` readers. Bounded jittered
  retries. No transaction spans network I/O, waits or SSH traffic, which an analyzer and tx-duration tests enforce. Queries are generated with `sqlc`,
  migrations use `pressly/goose` (embedded, forward-only, under the flock, after a `VACUUM INTO` snapshot). `quick_check` runs at startup and
  `integrity_check` in maintenance. Disk-full and I/O errors fail closed. File modes `0700`/`0600`.
- **Alternatives:** `mattn/go-sqlite3` (CGO: faster, but complicates static, multi-arch and distroless builds); `ncruces/go-sqlite3`
  (wasm, CGO-free, a viable fallback if modernc benchmarks disappoint, K-1); `synchronous=NORMAL` (can lose recent commits on
  power loss, unacceptable for audit).
- **Consequences:** Static binaries and simple cross-compiles. Some write throughput is lost, which is acceptable because payloads live in files.

### ADR-0003 — Application-level encryption of sensitive SQLite columns (no SQLCipher)
- **Status:** accepted
- **Context:** Stock SQLite doesn't encrypt. SQLCipher requires CGO, which conflicts with ADR-0002.
- **Decision:** AEAD-encrypt sensitive columns with keyring purpose keys (AAD binds table, column, row ID and key version): reasons, comments,
  TOTP secrets, OIDC client secrets, provider tokens and secrets, private keys, SMTP password. Hash high-entropy tokens. Document the plaintext
  metadata (topology, timestamps, identities, policy) in PLAN §4.8. Recommend full-disk encryption as the baseline.
- **Alternatives:** SQLCipher (CGO, single key, all-or-nothing); a SQLite VFS encryption layer in pure Go (immature, and harder to review).
- **Consequences:** DB-file readers learn topology and access metadata but not secrets or content. Some columns can't be
  queried or indexed, which is acceptable.

### ADR-0004 — Keyring: KEK → purpose DEKs, `KeyWrapper` abstraction
- **Status:** accepted
- **Decision:** A 32-byte master KEK from a file (`0400`, outside the data dir), an env var, or a secret mount. Purpose keys (`field`, `credential`,
  `recording`, `manifest`, `token`) are wrapped with AES-256-GCM and versioned. Each recording segment gets a random DEK wrapped by the recording key.
  `KeyWrapper` interface for future KMS/Vault transit (R-03). Production refuses to start without the KEK, and a canary detects a wrong KEK.
  KEK rotation is offline (rewrap purpose keys), and purpose-key rotation is online with background re-encryption.
- **Alternatives:** a single key for everything (no rotation granularity); keys stored in the DB unwrapped (useless); OS keychains
  (not portable to containers).
- **Consequences:** Losing the KEK makes encrypted data unrecoverable, so the KEK must be backed up separately (operator guide).
  Backups exclude the KEK by design.

### ADR-0005 — HPREC1 recording format (STREAM over ChaCha20-Poly1305)
- **Status:** accepted; **external review required (R-02)**
- **Context:** Need streaming, bounded, authenticated, truncation-detecting encrypted files with crash-tolerant appends and
  rewrappable keys, built only from vetted primitives.
- **Decision:** PLAN §13.3. Versioned plaintext header (authenticated as frame AAD via its SHA-256). Two fixed-size key slots for
  crash-safe rewrap. Random per-segment DEK, HKDF-derived payload key. Frames ≤ 64 KiB sealed with `x/crypto/chacha20poly1305`
  using nonce = 88-bit big-endian counter ‖ final flag (the STREAM construction, as in age). A footer record in the final frame.
  Ciphertext SHA-256 and a hash-chained, MAC'd manifest entry in SQLite at finalization. Group-commit fsync ≤ 250 ms by default, strict
  per-frame mode optional.
- **Alternatives:** the age library directly (recipient model, and no control of frame flushing or slot rewrap); AES-GCM with random
  per-frame nonces (no structural truncation detection); per-record DB storage (unbounded DB growth, violates the brief); Tink
  streaming AEAD (adds a large dependency and key-management model mismatch).
- **Consequences:** Small custom format to specify, fuzz and review. Format version bump path defined (`HPREC2`).

### ADR-0006 — Destination login: managed Ed25519 key per server-role binding (default), OpenSSH user certificates (alternative)
- **Status:** accepted
- **Context:** HallPass needs gateway-controlled login credentials that agents never see, with safe rotation.
- **Decision:** Default: a distinct Ed25519 key per server-role binding, generated in HallPass, sealed at rest, with the public key shown as a
  `restrict,from="<egress>"` authorized_keys line. Rotation `pending → probe → active → retiring → retired`, with immediate revocation.
  Alternative: a HallPass user CA signing per-connection certificates (TTL 120 s, explicit principals, minimal extensions) behind a `Signer`
  interface. Host keys, login credentials and CAs are separate types, tables, APIs and UI pages. Strict host verification, with
  `InsecureIgnoreHostKey` banned by lint.
- **Why the per-binding key is the default:** it works with any stock sshd without configuration beyond authorized_keys, gives
  per-binding revocation and blast-radius isolation, and needs no CA trust distribution. Certificates suit fleets that already
  manage `TrustedUserCAKeys`.
- **Alternatives:** one shared gateway key (large blast radius, no per-role revocation); passwords (weak, not supported);
  agent forwarding of the agent's own key (violates the credential boundary).
- **Consequences:** Operators install one public key per binding. The UI provides copyable lines and probe verification.

### ADR-0007 — Domain: request → decision → grant ↔ access session (1:1)
- **Status:** accepted
- **Decision:** Separate entities for request, decision, grant, access session, connection, channel, segment and timeline/audit events. Grant to
  access session is 1:1, created in the approval transaction. The grant duration starts at commit. Reconnecting never extends it, and there are
  no implicit extensions. Overlapping grants are selected by the latest expiry, then the lowest ID. Every channel revalidates the grant, and concurrency is reserved
  atomically in the writer transaction.
- **Alternatives:** session = SSH connection (breaks reconnect semantics and the unified timeline); many sessions per grant (no benefit,
  more complex UI).
- **Consequences:** A single, clear unit for UI, retention and audit. Approval after expiry creates a new session.

### ADR-0008 — Policy model: default deny, deny overrides, level lattice, separate approver rules
- **Status:** accepted
- **Decision:** PLAN §9. Rules map subject × target × role selectors to `deny` or an allow level (`visible` < `requestable` <
  `auto_approve(max)`). Selector clauses union, label requirements AND, and an empty selector matches nothing. `all: true` is explicit and includes future
  objects. Approval authority comes from separate approver rules, and **administrators also need an approver rule** so authority is
  always explicit and reviewable. The policy version is stored on grants. Policy changes cancel pending requests or revoke grants that are no longer
  permitted, and clamp durations.
- **Alternatives:** first-match ordered rules (fragile under edits); OPA/Rego (powerful, but adds a language and runtime to audit);
  implicit admin approval (surprising authority).
- **Consequences:** Order-independent, explainable evaluation, and a straightforward effective-access preview.

### ADR-0009 — SSH command grammar, exit codes 80–90, JSON schemas
- **Status:** accepted
- **Decision:** PLAN §7. A gateway-side tokenizer (quotes and backslash only, no expansion, no shell). Reserved words. Raw-substring
  forwarding after `--`, interpreted by the destination shell (documented). Gateway messages go to stderr and stdout passes through untouched.
  Exit codes 80–90 with a single-line `hallpass.error/v1` JSON on stderr. A missing reason without a PTY → exit 90. Wait timeout
  (120 s default, 15 m max), pending expiry (30 m) and grant duration are independent. Requests are deduplicated per agent+server+role.
- **Alternatives:** a subsystem-based protocol (incompatible with plain `ssh center …` UX); exit codes in the 1–3 range
  (collide with common destination codes more often); interpreting commands through `sh -c` on the gateway (unsafe).
- **Consequences:** Agents can script reliably. Remote quoting requires care, which the agent guide explains.

### ADR-0010 — Identifiers and time
- **Status:** accepted
- **Decision:** Type-prefixed, lowercase Crockford base32 UUIDv7 IDs (`req_…`), sortable and non-guessable enough for display (never
  used as secrets). Persisted times are INTEGER µs UTC. In-process deadlines use monotonic timers. API/JSON times are RFC 3339 UTC.
- **Alternatives:** integer autoincrement (leaks volume, merges badly across restores); ULID (equivalent; UUIDv7 is standardized in RFC 9562).
- **Consequences:** IDs are readable in logs and Slack and safe to expose to agents.

### ADR-0011 — Approvals through one decision service; action tokens; Slack and Telegram verification
- **Status:** accepted
- **Decision:** PLAN §10. Web, Slack, Telegram and policy auto-approval call one transactional `Decide`. Action tokens are 128-bit, hashed,
  bound to request/action/duration/provider/expiry and single-use, and never authorize alone. Slack: v0 HMAC, ±300 s window, replay
  cache. Telegram: `secret_token` header, chat/user allowlists, opaque ≤ 64-byte `callback_data`. Provider identities link to operators only
  through a verified link-code flow or an audited admin action. Durable outbox with bounded retries and delivery history. Failure never approves.
- **Alternatives:** callback URLs carrying signed approve links (possession becomes authorization); per-provider decision logic (divergence).
- **Consequences:** Uniform guarantees across channels, and chat approvers must link accounts first.

### ADR-0012 — Live updates via Server-Sent Events
- **Status:** accepted
- **Context:** The brief requires SSE or WebSockets with a justified choice.
- **Decision:** SSE (`GET /api/v1/events`). Traffic is server-to-client only. SSE works over plain HTTP/1.1 and HTTP/2 through standard
  reverse proxies, uses the same cookie auth and CSRF-free GET semantics, and has built-in reconnect with `Last-Event-ID`. Mutations
  stay on REST. Events carry only invalidation hints, and clients refetch via authorized REST. Replay data is fetched in REST chunks.
- **Alternatives:** WebSockets (bidirectional not needed, separate auth and origin handling, proxy configuration burden); polling (latency
  and load).
- **Consequences:** A per-browser connection limit (HTTP/1.1, 6 per origin) is mitigated by a single shared stream per tab and recommending HTTP/2.

### ADR-0013 — Frontend: React + TS + Vite, TanStack, Ant Design, ECharts, xterm.js, Playwright
- **Status:** accepted
- **Decision:** PLAN §14. **Ant Design v5** with theme tokens (radius 4–6, dense tables, light and dark). It is mature, has a comprehensive
  table/form set suited to operator consoles, an algorithmic dark theme, and good keyboard support. **Apache ECharts** for charts,
  **xterm.js** for replay with link handlers, OSC 8/52 and title changes disabled. Playwright for E2E and visual regression, axe for accessibility.
  The UI is embedded in the binary.
- **Alternatives:** MUI (strong, but Material styling needs heavier restyling for a dense console); Mantine (smaller enterprise table
  ecosystem); Chakra (less suited to dense data). Recharts (less capable for time-series density).
- **Consequences:** CSS-in-JS needs `style-src 'unsafe-inline'` unless a nonce or static extraction works (R-11).

### ADR-0014 — Operator authentication: local + OIDC, server-side sessions
- **Status:** accepted
- **Decision:** PLAN §12. Local accounts with Argon2id (versioned, calibrated), 12–1024-byte passwords without truncation,
  progressive throttling without permanent lockout, TOTP with encrypted secret, and hashed recovery codes. OIDC via `coreos/go-oidc/v3` +
  `x/oauth2`: code + PKCE, state/nonce, exact redirect, identity `iss`+`sub`, no email auto-merge, preprovisioned or restricted JIT,
  allowlisted group mapping synced at login. Sessions are server-side, in a `__Host-` cookie with SameSite=Lax (needed for the top-level callback
  redirect carrying the state-binding cookie), CSRF token + Origin checks, rotation, and idle/absolute expiry. Recent-auth gates. Break-glass only via the
  local CLI with the lock and KEK.
- **Alternatives:** JWT sessions (hard to revoke); SameSite=Strict (breaks the OIDC callback cookie binding); email-based account linking
  (account takeover risk).
- **Consequences:** Session revocation is immediate, and group removals take effect at next login (bounded by the absolute expiry).

### ADR-0015 — Operator RBAC: four internal roles plus scoped approver rules
- **Status:** accepted
- **Decision:** Administrator, Approver, Auditor, Viewer with the matrix in PLAN §12.5. Permission checks are generated from OpenAPI
  `x-permission`. Address visibility is Administrator-only by default. Recording export is Administrator plus reauth. New users get no privilege.
- **Consequences:** Identical enforcement regardless of auth method, verified by a parameterized suite.

### ADR-0016 — Spec-first OpenAPI 3.1 with generated server and client types
- **Status:** accepted
- **Decision:** `api/openapi.yaml` is authoritative. `oapi-codegen` (strict `net/http` server) and `openapi-typescript`. CI fails on drift.
  `/api/v1` is additive-only, RFC 9457 errors, cursor pagination.
- **Alternatives:** code-first annotations (spec drifts from behavior); gRPC + gateway (unnecessary for a browser console).

### ADR-0017 — Observability: slog JSON (ECS-aligned) + OpenTelemetry + Prometheus
- **Status:** accepted (log schema naming pending R-07)
- **Decision:** `log/slog` JSON with stable ECS-aligned field names and a redaction layer (`LogValuer` types plus a key denylist). OTel
  traces and metrics, an OTLP exporter optional, Prometheus `/metrics`. Audit events are separate from debug logs (DB hash chain plus an optional JSON
  sink). `/healthz` and `/readyz`.
- **Consequences:** Logs ingest into OpenSearch/Elastic without custom parsing, and OpenSearch is not required.

### ADR-0018 — Enforcement bound of 5 seconds
- **Status:** accepted
- **Decision:** The enforcer reacts to in-process events, runs a 1 s expiry ticker, and runs a 1 s DB reconciliation of changed grants. The documented
  and tested bound from a grant becoming invalid to channel termination is ≤ 5 s. Channel registration requires ≥ 2 s of remaining validity.
- **Alternatives:** per-channel timers only (miss revocations); a tighter bound (marginal value, more load).
- **Consequences:** Up to 5 s of residual activity after revocation, which is documented in the guarantees.

### ADR-0019 — Mandatory recording by default; input recording off; group-commit durability
- **Status:** accepted
- **Decision:** Roles default to `recording_mode=mandatory`. Forwarding starts only after a durable segment header, write failures
  terminate the channel, and full queues apply backpressure instead of dropping. Input recording defaults off (privacy: input can contain secrets).
  Durability: `group` (fsync ≤ 250 ms) by default, `strict` optional. `best_effort` is a per-role opt-in, prominently flagged.
- **Consequences:** Interactive latency depends on the disk, which the performance suite measures. A storage outage blocks access (fail closed).

### ADR-0020 — Host identity verification and gateway host-key rotation
- **Status:** accepted
- **Decision:** Destinations: explicit enrollment (paste or scan-plus-operator-confirm), states `pending/active/retired`, duplicate detection
  with audited exceptions, optional host CA with principal bindings, `HostKeyAlgorithms` restricted to enrolled types. Gateway: Ed25519 host
  key sealed in the DB. Rotation by second-algorithm overlap or a gateway host certificate (`@cert-authority`), because `x/crypto/ssh` lacks
  `hostkeys-00@openssh.com`.
- **Consequences:** Agents must update known_hosts during rotation unless they use a host CA. Documented.

### ADR-0021 — Egress guard against inventory-based SSRF
- **Status:** accepted
- **Decision:** Destinations must resolve into operator-configured egress allow CIDRs. Loopback, link-local, unspecified, multicast and
  cloud-metadata ranges (including IPv4-mapped IPv6) are denied unless explicitly allowlisted. Resolution happens at dial time and the connection
  goes to the validated IP (no second resolution). Host-key scans and probes use the same guard.
- **Consequences:** Operators must configure egress ranges before adding servers, and the UI explains the error.

### ADR-0022 — Distribution and supply chain
- **Status:** accepted
- **Decision:** `CGO_ENABLED=0` static binaries (linux amd64/arm64, darwin for dev). A distroless `static-debian12:nonroot` image, a Compose
  example, and a systemd unit with sandboxing. GitHub Actions CI: golangci-lint, race tests, fuzz smoke, OpenSSH integration, frontend
  tests, govulncheck, Trivy, gitleaks. Release: SBOM (syft), checksums, `actions/attest-build-provenance`. Actions are pinned by SHA.
- **Consequences:** Reproducible, scannable artifacts. Cosign keyless signing can be added later.

### ADR-0023 — Backup model: `VACUUM INTO` + segment copy + manifest; KEK separate
- **Status:** accepted
- **Decision:** PLAN §13.10. Online consistent snapshot, segments copied according to the snapshot's view, a manifest with hashes and the KEK ID. The KEK is never
  in backups. Restore only into an empty directory, followed by verification and reconciliation. Forward-only migrations, so rollback = restore the pre-upgrade backup.
- **Alternatives:** filesystem snapshots only (good complement but not portable); copying the live DB file (unsafe).
- **Consequences:** Host-loss RPO equals the backup interval unless continuous segment sync and Litestream (R-04) are used.

### ADR-0024 — Local commits per work package; never push
- **Status:** accepted
- **Context:** The brief requires `/cc`-based commits and forbids pushing without explicit instruction. On 2026-10-23 the user explicitly
  authorized agents to create local commits on their own, but not to push.
- **Decision:** At each completed WP: inspect the tree, stage explicit paths, generate the message with the `/cc` skill (verified to only print
  a message, never commit or push), run `git commit`, and report the hash. Never `git push`. No history rewriting.
- **Consequences:** Work is preserved incrementally, and publishing stays a human decision.
- **Recorded deviation (WP00):** `/cc` could not run for the root commit because its `git log` step fails when a repository
  has no commits. With the user's explicit approval, the WP00 commit used a hand-written Conventional Commits message.
  Later commits use `/cc` as normal.

### ADR-0025 — Configuration loader: YAML + reflective HALLPASS_* overrides, no framework
- **Status:** accepted (WP02)
- **Context:** PLAN WP02 left the choice between `knadh/koanf` and a minimal loader open.
- **Decision:** `go.yaml.in/yaml/v3` with `KnownFields(true)` into one typed `Config` struct, plus a small reflective walker that maps
  each YAML path to `HALLPASS_<PATH>` and rejects unknown `HALLPASS_*` variables (except `HALLPASS_KEK`, `HALLPASS_CONFIG`). Validation
  collects all problems. Production mode is the default.
- **Alternatives:** koanf/viper (more dependencies and looser unknown-key handling).
- **Consequences:** One small dependency, strict typo detection, and override names derived mechanically (`hallpass config env`).

### ADR-0026 — HPREC1 format refinements
- **Status:** accepted (WP12). Not security-relevant: no requirement is relaxed.
- **Context:** PLAN §13.3 sketched the segment format. An independent implementation needed exact encodings.
- **Decision:** Adopt the refinements listed in `docs/formats/hprec1.md` §12:
  - binary `HPK1` key slots with a SHA-256 checksum instead of zero-padded JSON;
  - `prev_segment_sha256` = the previous segment's `ciphertext_sha256` (required for ordinal > 0);
  - per-frame timestamp bases;
  - records never span frames, and the maximum payload is 65 472 bytes (the recorder splits larger writes);
  - `ciphertext_sha256` covers the frame region only;
  - a fixed binary footer, in its own final frame when it does not fit;
  - canonical decoding everywhere;
  - recovery copies the original to quarantine only when bytes are actually discarded.
- **Consequences:** Every accepted file has exactly one encoding. The construction still needs external review (R-02).

### ADR-0027 — SSH grammar interpretations
- **Status:** accepted (WP10). Not security-relevant: each item is stricter than, or equal to, PLAN §7.
- **Decision:**
  1. The NUL/C0 control-character and UTF-8 checks apply to the whole input, including the remote command after
     `--`. Multi-line remote commands (LF inside quotes or heredocs) are therefore rejected with exit 81. Allowing LF
     after `--` would need a new ADR.
  2. The alias or request ID must directly follow the command word, as in the EBNF. Options may then come in any
     order, each at most once.
  3. `status` rejects `--no-wait` (`--wait=false` works). `--wait=` accepts `true/false/yes/no/1/0`.
  4. Option words are recognized quoted or unquoted, but a quoted `--` never acts as the separator. In
     `--opt value` form, an unquoted value starting with `-` counts as a missing value; use `--opt=value`.
  5. `cancel --json` emits `hallpass.status/v1` because §7.7 defines no cancel schema.
  6. Agents see the level `auto`, which the gateway maps from the policy level `auto_approve`.
  7. Wait-timeout and shorthand hints never echo reasons. Echoed words are quoted and capped at 64 bytes.
  8. The parser accepts any positive `--duration`. Presets and maximums are enforced by policy at request time.
  9. `ps` is reserved, per GOAL HP-SSH-017 (PLAN §7.4 omitted it). The alias rules live in the leaf package
     `internal/inventory/alias`, so the grammar has no storage or I/O dependency. A depguard rule enforces this.
     No server can already use the alias `ps`, because no release predates this rule.
- **Consequences:** The agent guide (`docs/agent/guide.md`) documents these behaviors.

### ADR-0028 — Recorder pipeline and recording consistency details
- **Status:** accepted (WP11/WP12). Not security-relevant: consistent with ADR-0019.
- **Decision:**
  - Each channel gets a recorder that inserts the segment row, then creates and fsyncs the file before the
    destination session starts (HP-REC-007).
  - Records go through a bounded queue. Producers block when the queue is full (SSH window backpressure). After
    `recording.block_timeout` the recording fails, and mandatory-recording channels are terminated (exit 80).
    Nothing is dropped silently.
  - Sequence assignment and hand-off to the writer are one critical section per recorder, so concurrently recorded
    streams (stdout, stderr, stdin) reach the file in sequence order. A regression test covers this. An OpenSSH test
    found the race: out-of-order appends failed the recording.
  - Segments roll over by size (pending bytes included) and by age. Each new segment chains to its predecessor's
    ciphertext hash.
  - Finalization appends the manifest to the HMAC'd integrity chain in the same transaction as the row update.
  - The exit status is delivered to the agent before the final frame is committed. A crash in that window leaves an
    `interrupted` segment holding everything up to the last group commit (≤ 250 ms), the same bound as ADR-0019.
  - Startup reconciliation:
    - verifies final files whose row is still `open` and finalizes them;
    - recovers `.partial` files to their authentic prefix, quarantining the original when bytes are discarded;
    - quarantines unrecoverable partial files and marks them `failed`;
    - marks rows with no file as `missing`;
    - moves unreferenced files to quarantine.
  - Retention schedules `delete_after = closed_at + recording.default_retention` for closed sessions, deletes segment
    files and keeps tombstone rows.
- **Consequences:** `hallpass verify` checks segment headers and ciphertext hashes against the database, final
  frames, and the integrity chain's hash links and MACs. External anchoring (HP-CRY-008) remains WP23 work.

### ADR-0029 — Frontend toolchain versions (WP19 foundation)
- **Status:** accepted (WP19, partial). Not security-relevant.
- **Context:** ADR-0013 and PLAN §14.1 name Ant Design v5. The latest stable majors were chosen at implementation time.
- **Decision:**
  - Ant Design **6** (6.6.7) instead of v5.
  - React 19.3, Vite 8, TanStack Router/Query/Store, ECharts 6, xterm.js 6.
  - TypeScript **6.0** rather than 7, because typescript-eslint 8.72 supports TypeScript below 6.1.
  - ESLint 10, with a `peerDependencyRules` override for `eslint-plugin-jsx-a11y@6.10.2`, which declares ESLint ≤ 9. Its
    rules were verified to load and fire under ESLint 10.
  - Exact versions are pinned (`save-exact`) through pnpm with a frozen lockfile.
- **R-11 remains open:** antd's CSS-in-JS still needs `style-src 'unsafe-inline'`. `script-src 'self'` stays strict, and
  the build check (`scripts/check-dist.mjs`) fails on inline scripts, dev-only modules or non-image `data:` URIs.
- **Consequences:** The xterm.js wrapper disables link handling and swallows OSC 0/1/2/8/52, with a test against a
  real terminal instance. ESLint forbids `dangerouslySetInnerHTML` and other HTML sinks, as well as static devtools
  imports.

### ADR-0030 — OIDC implementation details
- **Status:** accepted (WP14). Not security-relevant: each item is stricter than, or equal to, PLAN §12.4.
- **Decision:**
  - **Library pieces:** `coreos/go-oidc/v3` for discovery and claim verification, `x/oauth2` for the code exchange with
    PKCE, and a HallPass key set built on `go-jose/v4`. go-oidc's remote key set refetches on every unknown `kid`; HP-OIDC-004
    requires rate limiting (one refetch per 10 s, cached keys stay usable during outages). The key set accepts only RSA
    ≥ 2048 bits, ECDSA P-256 and Ed25519 keys.
  - **Clock skew:** go-oidc checks `exp` without leeway. HallPass verifies with the clock shifted back 60 s, which gives
    60 s skew on `exp`, and checks `iat` and `nbf` itself with ±60 s, tighter than go-oidc's 5-minute `nbf` leeway.
  - **IdP requests:**
    - no HTTP proxy and no redirect following;
    - private, loopback, link-local and CGNAT addresses are refused at connect time unless `allow_private_network` is set;
    - endpoint origin is checked by registrable domain (public suffix list), or by exact host for IP literals.
  - **Fresh IdP login:** test-login and self-link flows also send `prompt=login&max_age=0`.
  - **Link invitations:** single-use, consumed when the flow starts. An abandoned flow requires a new invitation.
  - **Session MFA:** SSO sessions are never "MFA-limited"; MFA is delegated to the IdP and is observable through `acr`
    and `amr`. Local TOTP is used only as the configured step-up fallback.
  - **Last-admin guard:** SSO role sync keeps the administrator role, and audits `operator.role_sync.blocked`, when
    removing it would leave no enabled administrator (HP-AUTH-015).
  - **JIT email conflicts:** a JIT login whose verified email belongs to another operator is refused with a conflict,
    never merged.
  - **Interop tests:** smoke tests against real Keycloak and Dex containers (`test/oidcinterop`, nightly CI) pass
    locally. They found and fixed one bug: logout offered the first provider's end-session URL instead of the
    session's provider (migration 0013 records `web_sessions.auth_provider`).

### ADR-0031 — REST API implementation: in-repo generator, conventions and UI embedding
- **Status:** accepted (WP15). Not security-relevant: no requirement is relaxed.
- **Context:** PLAN §8.1 names `oapi-codegen` for the strict server. Its OpenAPI 3.1 support is incomplete (it is built
  on kin-openapi, which targets 3.0), and HP-API-001 requires a 3.1 spec.
- **Decision:**
  1. **Spec and code generation:**
     - `api/openapi.yaml` (3.1) is the source.
     - `internal/tools/apigen` generates `internal/httpapi/gen/operations.gen.go`: the operation table (method, path,
       `x-permission`, `x-reauth`, `x-mfa`, `x-idempotency-key`, `x-stream`, `x-redirect`) and a `Server` interface
       with one method per operation, so a missing handler fails compilation.
     - `openapi-typescript` generates `web/src/api/schema.gen.ts`.
     - `make api-check` fails CI on drift.
  2. **Conformance:** the API tests validate response bodies against the spec's JSON Schemas
     (`santhosh-tekuri/jsonschema/v6`, draft 2020-12). A negative test proves the validator rejects drift.
  3. **Single authorization point:** every operation goes through one middleware in this order:
     1. rate limits (per IP, per session, stricter on auth endpoints);
     2. Origin/`Sec-Fetch-Site` check for mutations;
     3. session cookie;
     4. RBAC `Authorize(x-permission)`;
     5. CSRF token for authenticated mutations;
     6. recent auth / MFA gates;
     7. idempotency replay;
     8. the handler;
     9. RFC 9457 problem details.
     A parameterized test runs the whole matrix (every operation × four roles plus no role × password and SSO
     principals) and proves local and SSO decisions are identical (HP-RBAC-006).
  4. **API conventions:**
     - Durations are integer **seconds** in the API. Domain JSON uses nanoseconds; DTOs shadow those fields.
     - `PATCH` takes the version from `If-Match` (or the body); with neither, it returns 428.
     - `validation_failed` → 422; `conflict` and `precondition_failed` → 409; `unauthorized`, `reauth_required` and
       `mfa_required` → 401.
     - Mutations without a same-origin `Origin` (or `Sec-Fetch-Site: same-origin`) are refused.
  5. **Redaction:**
     - Addresses and ports are redacted without `inventory.address.read`, and host identities need that permission.
     - Request reasons are returned only with `requests.reason.read`.
     - SSE events carry only type, resource and ID.
  6. **SSE:**
     - in-process hub with a 4096-event ring per boot, 256-event per-client buffer and `reset` on overflow, unknown ID
       or another boot;
     - at most 4 streams per web session and 512 in total;
     - 15 s heartbeat;
     - the session is re-validated every 30 s (revocation closes the stream) and role changes apply to later events.
  7. **UI embedding (HP-UI-016):** release and container builds compile with `-tags embedui` and embed `web/dist`.
     Other builds serve a "UI not included" notice, so Go builds and tests do not depend on a frontend build. The
     handler serves index.html for client routes (no-cache) and immutable hashed assets, and returns 404 for missing
     assets.
  8. **Test-login preview:** the preview is kept in memory per operator and provider for 10 minutes (`GET
     /oidc-providers/{id}/test-login`), so claims never travel in redirect URLs.
- **Consequences:** routes, permissions and security flags cannot drift from the spec. Webhook endpoints
  (`/hooks/*`) and the remaining PLAN §8.2 resources (integrations, notification routes, retention, recording export,
  system keys and backup) are added with WP16–WP18 and WP23.

### ADR-0032 — Backup, restore, anchors and break-glass CLI details
- **Status:** accepted (WP23). Item 2 is a **security-relevant change** and is flagged for operator review.
- **Decision:**
  1. **CLI syntax:**
     - `hallpass backup create --out DIR`, `backup verify DIR`, `restore DIR [--data D] [--force]`;
     - `anchors export [--since N]`, `anchors verify FILE`;
     - `admin bootstrap`, `admin recover --email E [--new-admin]`.
     These replace PLAN's `backup --out` and `admin recover --operator`.
  2. **`restore --force`** (*security-relevant*). ADR-0023 says restore only into an empty directory. `--force` instead
     moves the existing data aside to `backups/pre-restore-<ts>/` and deletes nothing. It needs an explicit flag, the
     process lock and the matching KEK. Without `--force`, a non-empty target is still refused.
  3. **Path rewrite:** restore rewrites `recording_segments.path`, because paths are stored as absolute paths.
     Storing them relative to the data directory is a follow-up.
  4. **Live segments:**
     - A segment whose file is missing or does not match during an online backup is recorded in the manifest and
       makes the CLI exit 3; the backup is not aborted.
     - Segments still open at snapshot time are copied as `.partial`, and after restore they reconcile as `interrupted`.
  5. **Online snapshot:** online backups snapshot through a read-only connection (`backup.OpenReadOnly`, `VACUUM INTO`
     on `mode=ro`). They neither hold the store writer nor take the process lock.
  6. **Integrity checks:**
     - `backup verify` checks file hashes, `integrity_check`, schema version, KEK ID, chain links and segment hashes
       against the DB copy. It does not check chain MACs, which need the KEK; run `hallpass verify` after restore.
     - `manifest.sha256` detects accidental damage only. Malicious rewrites are caught by the DB cross-checks and by
       external anchors.
  7. **Not backed up:** `quarantine/` and the KEK. Both exclusions are documented.
  8. **Admin commands:** `admin bootstrap` is offline only.
- **Open follow-ups:**
  - the PLAN §18.16 "raise alert on next start after break-glass";
  - the scripted clean-container restore drill (HP-OPS-004);
  - the upgrade test from a previous-release fixture (HP-OPS-005);
  - RTO measurement (HP-DB-014);
  - Litestream compatibility (R-04, untested).

### ADR-0033 — Packaging and release pipeline details
- **Status:** accepted (WP24). Item 3 is a **security-relevant change** and is flagged for operator review.
- **Decision:**
  1. **Dockerfile location:** at the repository root, not `deploy/Dockerfile`.
  2. **Build:** scripted release (`scripts/release-build.sh`) instead of goreleaser. Archives are reproducible (byte-identical
     on rebuild of a frozen tree). The container image builds its own binary from source and has its own provenance
     attestation.
  3. **Trivy gate** (*security-relevant*): the release fails on **fixable** HIGH/CRITICAL findings. Unfixed
     HIGH/CRITICAL findings are reported by a non-blocking step. GOAL RG-2 requires "no HIGH/CRITICAL unfixed without a
     waiver", but the waiver mechanism (`.trivyignore` with justification and expiry) does not exist yet. Until it
     does, RG-2 evidence must be reviewed manually from the report.
  4. **Trivy scope:** Trivy runs in `release.yaml` only. Per-push and nightly scans in `ci.yaml` (HP-OPS-008) are a
     follow-up.
  5. **Publishing:** a pushed `v*` tag publishes the image to GHCR with SBOM and provenance, attests the binaries and
     creates a **draft** GitHub release that a human publishes. A tag push counts as an explicit human publishing
     action, consistent with ADR-0024. Agents never push tags.
  6. **Compose:**
     - interpolation uses `HP_*` variables, because the binary rejects unknown `HALLPASS_*` variables;
     - the KEK is a Compose secret at `/run/secrets/hallpass_kek`;
     - HTTP is published on loopback only.
  7. **Kubernetes:** Secret volumes cannot meet the KEK owner and mode checks. This is documented; Kubernetes is not a
     v1 target.
  8. **Release targets:** a `darwin/arm64` binary ships for development use (ADR-0022).
  9. **`docs/VERSIONING.md`** adds policy commitments that need operator sign-off:
     - an API v1/v2 overlap of at least one minor release;
     - a one-minor deprecation window for config keys;
     - upgrades supported only from the previous minor release;
     - security fixes for the latest minor release line only.
- **Not verified:** the release workflow has only been exercised locally (actionlint, docker build, smoke tests,
  Trivy, syft) and has not run on GitHub. `docker/login-action` v4.6.0 resolves to `dbcb8138…`.

### ADR-0034 — Observability implementation details
- **Status:** accepted (WP22). Not security-relevant.
- **Decision:**
  1. **Package naming:** tracing lives in `internal/obs/tracing` (PLAN named it `internal/obs/otel`). Metrics use a
     dedicated Prometheus registry in `internal/obs/metrics`, with typed, allowlisted label values: unknown values
     become `other`, and cardinality caps cover transaction names, routes, jobs and OIDC slugs. A nil `*Metrics`
     disables metrics everywhere.
  2. **Readiness semantics:** a `degraded` gateway answers `/readyz` with **200** by default, so operators can still
     reach it; `health.Options.DegradedStatusCode` can make it 503. `starting`, `failed` and `stopping` return 503.
     Public `/readyz` responses carry only short codes; error details appear only in development mode.
  3. **Storage reserve:** the reserve is the **larger** of `storage.min_free_bytes` and `storage.min_free_percent`.
     Below it, readiness degrades and new channels are refused at admission (HP-OPS-006).
  4. **Tracing:**
     - OTLP over HTTP only when `telemetry.otlp_endpoint` is set;
     - an exporter wrapper strips sensitive attributes;
     - inbound `traceparent` is ignored by default;
     - request IDs are always generated server-side.
  5. **Metrics endpoint:** with `telemetry.prometheus` and no `http.metrics_listen`, `/metrics` is served on the main
     HTTP listener. A separate `metrics_listen` (for example on loopback) is recommended in production.
  6. **Not implemented:** OTLP *metrics* export (Prometheus only), and copying the trace ID into audit-event
     correlation for SSH-originated events beyond the audit hook.

### ADR-0035 — Approval notifications: core design and chat-adapter details
- **Status:** accepted (WP16–WP18). Item 1 is a **security-relevant correction** of the threat model and is flagged
  for operator review.
- **Decision:**
  1. **Threat-model correction** (*security-relevant*). THREAT_MODEL T-05 claimed that forged callbacks still need
     "an authorized operator identity". That does not hold. With the Slack signing secret or the Telegram webhook
     secret, an attacker can claim any provider user ID, including a linked approver's. The remaining barriers are:
     - a valid, unused action token (Telegram shows button data to every chat member);
     - the decision checks for the claimed operator.
     The real mitigations are per-role `approval_channels` (web-only for sensitive roles) and the chat MFA requirement
     (R-10). T-05 has been updated to say this.
  2. **Single decision path:** web, Slack and Telegram decisions all call `access.Decide`, which checks role, approver
     scope, self-approval, request state, lockdown and duration bounds in the decision transaction (HP-NTF-008).
     Chat callbacks additionally require:
     - a linked operator (`provider_links`);
     - the chat MFA condition, which defaults on: local TOTP enrolled or a linked SSO identity;
     - a per-operator rate limit of 30 decisions/min.
  3. **Message rendering:** the request hook issues one hashed, single-use token per button (up to 5 approve
     durations + deny) and enqueues an outbox row that carries only token IDs and request IDs. The text is rendered
     at delivery time from the current request, so a request decided before delivery is not announced and reasons are
     not copied into extra storage. Updates edit delivered messages; an update waits for its original message and gives
     up if the original is dead.
  4. **Webhook paths and verification:**
     - webhooks are per integration: `/hooks/{slack|telegram}/{integration_id}` (PLAN named `/hooks/slack/interactions`);
     - no cookies; 20 requests/s per integration;
     - provider verification happens inside the adapters before parsing;
     - replay caches are durable (`webhook_replay`).
  5. **Adapter details:**
     - Button payload is `hp1:<a|d>:<token>`.
     - Telegram:
       - private chats are accepted for `/link`;
       - group chats must be route destinations or configured;
       - link codes posted in groups are burned;
       - rendering uses explicit entities and defangs `@` and `/` instead of a parse mode.
     - Chat text collapses newlines.
     - Status updates do not re-render the original message context.
  6. **Not externally verified:** the adapters are tested against fake Slack and Telegram API servers only. Verification
     against a real workspace and bot is pending and will be recorded as *externally verified* evidence when done.

### ADR-0036 — Retention, export and break-glass alert details
- **Status:** accepted. Not security-relevant: no requirement is relaxed.
- **Decision:**
  1. **Retention is configured, not managed through the API.** It is set by `recording.default_retention` plus
     `recording.retention_classes` entries (`class=duration`) that match a role's `retention_class`. Changes need host
     access and a restart, which is stricter than "administrator with recent authentication" (HP-RBAC-005). A retention
     API can be added later behind `retention.manage` with recent authentication.
  2. *(Export format superseded by ADR-0040.)* **Recording export:** `GET /access-sessions/{id}/export` (`recording.export`, recent authentication and MFA)
     returns every segment's decrypted records as JSON, limited to 64 MiB of payload (marked `truncated` beyond that),
     and is audited as `recording.exported`. Playback paging is a separate permission (`recording.play`) and is audited
     as `recording.played` (HP-REC-014, HP-RBAC-004).
  3. **Break-glass alert:** a `breakglass.used` audit event newer than the acknowledged sequence is logged as an error
     at every start and shown in the system status (`breakglass_alert`) until an administrator acknowledges it (`POST
     /system/breakglass-ack`, recent authentication and MFA; audited) (PLAN §18.16, HP-AUTH-016).
  4. **Audit sink:** `log.audit_file` appends every committed audit record as one JSON line (0600) for SIEM
     ingestion. The database hash chain stays authoritative (HP-OBS-005).

### ADR-0037 — Destination-side audit integration details (WP25)
- **Status:** accepted. **Security-relevant change** (operator review): it adds an ingest route that operator sessions
  do not protect, and narrows PLAN's correlation design.
- **Context:** PLAN WP25 proposed a `hallpass collector` subcommand that posts to `/api/v1/destaudit/ingest` and
  correlates through a `HALLPASS_SESSION` environment marker.
- **Decision:**
  1. **Ingest route.** Collectors post to `POST /hooks/destaudit/{collector_id}`, not under `/api/v1`. The route needs
     no operator session, CSRF token or idempotency key; the batch signature authenticates it.
     - Signature: Ed25519 over `"hallpass-destaudit-batch-v1\x00" || payload`, with the collector's enrolled key,
       verified before the payload is parsed.
     - Unknown collector, revoked collector and bad signature all return the same 401. Signature failures are logged
       but not audited, so unauthenticated traffic cannot grow the audit log.
     - Limits: 1 MiB bodies, strictly increasing per-collector sequence numbers (exact resends return the stored
       result; anything else gets 409), ±2 minute clock skew, records at most 24 h old, 500 records per batch.
     - Rate limit: 10 requests/s per collector ID, with a bounded key table.
  2. **Separate binary.** The collector ships as `cmd/hallpass-collector` (`keygen`, `pubkey`, `run`), not as a
     `hallpass` subcommand, so the gateway binary and its credentials never need to be installed on destinations.
  3. **No `HALLPASS_SESSION` marker.** The agent controls the environment it sends, so the marker would be forgeable.
     Correlation never uses collector-supplied session IDs:
     - *certificate logins (high confidence):* the certificate key ID `hallpass:<role>:<grant>:<conn>` is checked
       against the grant's server, role and remote user, the connection, and the session time window;
     - *managed-key logins (medium confidence):* fingerprint plus server and user, and exactly one session must have
       a channel using that credential at login time;
     - ambiguous matches are refused, and a destination login is bound to one session.
  4. **Sealed details.** Exec details (exe, argv, cwd) are sealed with the field key and kept out of timeline data.
     The timeline holds only metadata labeled `provenance: destination-audit`, `verified: false`, with correlation
     and confidence. Retention purges the sealed details through a trigger and leaves a tombstone.
  5. **Late records.** Records up to 24 h after the session ended are attached with `after_session_end` set: the
     signal for detached processes (HP-SES-004).
  6. **API.**
     - Registering a collector needs `credentials.manage` with recent authentication and MFA, because a collector
       can attach records to every session on its server. Revoking it needs recent authentication.
     - Listing collectors needs `inventory.read`, and record metadata needs `sessions.read`.
     - Decrypted record details need `recording.play` and are audited as `destaudit.record.read`, like playback
       (HP-REC-014).
- **Bug fixed alongside:** the Slack/Telegram webhook rate limiter kept one entry per path ID without bound, and
  unauthenticated requests choose that ID. Both webhook routes now use `internal/ratelimit.Window`, which prunes expired
  windows and sends unseen keys to a shared overflow window once its table is full.
- **Consequences:** HP-REC-012 is implemented and covered by unit and integration tests. The OpenSSH + auditd
  container test from PLAN WP25 does not exist yet, so the requirement stays partial.

### ADR-0038 — Browser E2E runs in Chromium only
- **Status:** accepted (operator decision, 2026-10-23). Changes HP-TST-004; not security-relevant (no security
  control, guarantee or default changes; only cross-browser test coverage is reduced).
- **Context:** HP-TST-004 required the Playwright E2E suite in Chromium and Firefox. The operator asked to use
  Chromium only and not install Playwright's Firefox build.
- **Decision:** the E2E suite (including axe accessibility checks) runs in Playwright's Chromium only, on every push.
  The `firefox` Playwright project and the nightly Firefox run are removed.
- **Consequences:** Firefox-specific rendering or behavior regressions in the operator UI are not caught by
  automated tests. The UI uses standard React, Ant Design and xterm.js, which support Firefox, but Firefox support is
  no longer verified. Reverting is adding the project back to `web/playwright.config.ts` and the nightly job.

### ADR-0039 — Wall-clock steps and enforcement
- **Status:** accepted. Not a weakening: it documents existing behavior under THREAT_MODEL assumption 6 (clocks are
  NTP-synchronized) and fixes a lost-revocation gap. Flagged for operator review because it states a limit of G-4.
- **Context:** WP26 fault test FI-21 showed that after a backward wall-clock step the enforcer's database safety
  net skipped grant, key and credential changes stamped earlier than rows it had already seen, so a revocation
  whose in-process event was lost was never enforced.
- **Decision:**
  1. Reconciliation cursors never exceed the current time. After a backward step, rows written since the step fall
     inside the 5 s overlap window. Until the clock catches up, changes from before the step are re-read on every
     pass; handling them is idempotent.
  2. Grant start, expiry and token windows stay wall-clock UTC, as specified. A backward step of N lengthens the real
     duration of active grants by N, and a forward step shortens them. HallPass does not use the monotonic clock for
     expiry, because grants must survive restarts and be comparable across components.
  3. Operators must run NTP with slewing (no large steps); `docs/operator/install.md` states the requirement.
- **Consequences:** G-4 holds with the documented clock assumption; under a backward step, the 5 s revocation
  bound holds even when the in-process event is lost (TestFI21).

### ADR-0040 — Recording export defaults to a ciphertext bundle (corrects ADR-0036 item 2)
- **Status:** accepted. **Security-relevant:** it restores a requirement. ADR-0036 item 2 made the only export a
  decrypted JSON download, which contradicted HP-REC-014 ("the default export is a ciphertext bundle") and was not
  flagged as a weakening. The WP20 frontend review found the contradiction.
- **Decision:** `GET /access-sessions/{id}/export` defaults to `format=bundle`: a tar with `manifest.json` (segment
  states, file SHA-256, header hash, frames digest, key ID) and the stored HPREC1 files, never decrypted. Reading
  them needs a HallPass keyring. `format=plaintext` keeps the decrypted JSON. Both formats need `recording.export`,
  recent authentication and MFA, and are audited as `recording.exported` with the format. The UI offers the bundle
  first and the decrypted export as a separate, warned action.
- **Consequences:** HP-REC-014 matches GOAL. ADR-0036 item 2 is superseded where it describes the export format.

### ADR-0041 — fail2ban-style SSH source bans (HP-SSH-026)
- **Status:** accepted (operator request, 2026-10-24). Adds a requirement and a protection; nothing is relaxed.
- **Context:** the agent SSH port is internet-facing in many deployments. Per-IP pre-auth limits (HP-SSH-013) bound
  concurrency, but a source can keep guessing keys indefinitely. The operator asked for fail2ban-style protection.
- **Decision:**
  1. A source is an IPv4 address or an IPv6 /64.
  2. Only connections whose authentication was attempted and failed count. Plain TCP connects and handshake errors
     don't, so load-balancer health checks can't be banned.
  3. `max_failures` within `window` bans the source for `duration`, doubled per prior ban in 7 days, capped at
     `max_duration`.
  4. Banned sources are closed right after accept, before the SSH banner (metric result `banned`).
  5. Bans are stored in `ssh_bans`, loaded at startup, audited as `ssh.source.banned` / `ssh.source.unbanned`, and
     listed and lifted through the API (`system.read` / `system.settings` + recent auth).
  6. `allow_cidrs` exempts sources. The failure table is bounded (65,536 sources), and rows are purged 30 days after
     expiry.
- **Consequences:**
  - Agents behind one NAT share a source, so a misconfigured agent can ban the others until the ban expires or an
    administrator lifts it. Operators should list such networks in `allow_cidrs`.
  - An attacker spoofing a victim's address cannot trigger a ban, because a TCP handshake is required.
  - Web login keeps its own per-account and per-IP progressive throttling (HP-AUTH-004).

### ADR-0042 — Operator authentication hardening from the internal review (SR-01, SR-03..07, SR-10, SR-11, SR-24..27, SR-30, SR-48)
- **Status:** accepted. **Security-relevant change:** it tightens defaults and changes some flows; one item (5) deviates
  from HP-API-006 replay semantics.
- **Decision:**
  1. **TOTP enrollment lifecycle (SR-01/03/04/27).**
     - The secret being enrolled lives in `mfa_totp_pending` (15 min TTL), separate from the confirmed factor. It is
       consumed exactly once and replaces the factor only on a successful confirm.
     - Enrollment never refreshes `auth_at`. A Limited session that had to enroll stays Limited and must verify a
       later code (`/auth/mfa`).
     - On a full session, adding a factor needs recent authentication; replacing one also needs MFA. The session
       rotates.
     - `VerifyMFA` is only for Limited password sessions. `ReauthTOTP` is only for SSO sessions whose provider allows
       `local_totp` step-up.
     - Second-factor checks share one throttle and are audited.
  2. **Break-glass redemption (SR-07, HP-AUTH-016).**
     - `POST /api/v1/auth/recover` plus the `/recover` page redeem the token from `hallpass admin recover`. The token
       is single use, expires after 30 min, is per-IP throttled, refused for disabled operators, and audited.
     - Redeeming revokes the account's other sessions and removes its second factor and recovery codes.
     - It issues a password-reset link when the account has a password. MFA must be re-enrolled when policy
       requires it.
  3. **SSO roles apply only to SSO sessions; deleting a provider strips its roles (SR-26).**
     - Operators with both a password and IdP-mapped roles get only their local roles on password sessions.
     - Provider deletion refuses to remove the last administrator.
  4. **SSO-only lockout guard (SR-06).** While SSO-only is on, role edits, disables and IdP group sync that would leave
     no SSO-capable administrator are refused or kept.
  5. **Secret-bearing idempotent responses (SR-11).** Operations that return one-time secrets (invitations, reset and link
     tokens, link codes, recovery, TOTP and recovery codes) store only the request hash. A replay with the same key
     gets 409 instead of the stored body, so secrets never sit in `api_idempotency`. The operation still never runs
     twice. *Deviation from HP-API-006 replay semantics, recorded for operator review.*
  6. **Role changes revoke sessions (SR-27)**, elevation included. An administrator who edits their own roles is
     signed out.
  7. **API limiter (SR-30).** IPv6 is keyed by /64 and the table is capped at 100k keys. When full, new
     unauthenticated keys fail closed; session and flood-guard keys fail open so signed-in operators keep working.
  8. **Self-service links need recent authentication (SR-10).** Chat link codes require recent auth plus MFA, and OIDC
     self-link requires recent auth. A password-only operator must enroll TOTP (or use SSO) before linking a chat
     account.
  9. **Redirects (SR-24, SR-48).** `return_to` values that path cleaning would change, including those with
     fragments, are refused. SSO test-login needs `auth.settings` and a full session.

### ADR-0043 — Recording integrity, confinement and key maintenance from the internal review (SR-02, SR-16..18, SR-36..39)
- **Status:** accepted. **Security-relevant change:** it strengthens verification; operators of databases created
  before migration 0019 must act once (item 1).
- **Decision:**
  1. **Verify binds the chain to the rows (SR-02).**
     - `hallpass verify` rebuilds every chain entry's manifest from the segment's current row and requires an entry
       for every finalized, interrupted or deleted row.
     - A separately MACed head record (`recording_chain_head`) catches removal of the newest entries. MACs are
       domain-separated HMAC-SHA-256 under the manifest key: `hallpass/rec/chain-head/v1|…`.
     - Databases from before 0019 report "head record missing" until an operator runs
       `hallpass verify --adopt-chain-head` (offline, audited). That command checks every link and MAC first;
       compare with exported anchors before adopting.
     - A key holder can still rewrite history after the last external anchor (unchanged, T-15).
  2. **Retention tombstones (SR-17).**
     - Deleting a segment writes an audited `recording.deleted` event and a MACed tombstone
       (`hallpass/rec/tombstone/v1|…`) in the same transaction.
     - Verify and anchors verify accept a deleted segment only with a matching tombstone.
     - Deletions from before 0019 show as `corrupt` once.
  3. **Confined segment paths (SR-16).**
     - Segment file locations are derived from validated IDs everywhere: reconcile, verify, replay, export,
       retention, rewrap, backup and restore.
     - The stored path is only compared, never opened. Backup refuses rows whose path is not their own location.
  4. **Tampered final files are quarantined (SR-38).** A final file that fails verification at startup is moved to
     `quarantine/`, its segment is marked `failed`, and it is never chained (refines PLAN §13.6).
  5. **Recording-key rewrap and slot repair are wired (SR-39).**
     - A 6-hourly `recording.rewrap` job moves segment keys to the active recording key.
     - Startup repairs damaged key slots after checking the header.
  6. **KEK rotation covers retired keys (SR-18).** The backup `kek_id` check ignores retired rows.
  7. **Token-key retirement is guarded (SR-36).** Lookups try every non-retired version. Retiring a version is
     refused while codes or tokens created before its successor are still usable.
  8. **Destination-audit details are re-sealed and covered by the retire guard (SR-37).**
- **Consequences:**
  - G-9 and HP-CRY-005 hold against keyless deletion, relabeling and truncation of finalized recordings.
  - The new MAC message formats are flagged for the R-02 external review.

### ADR-0044 — Access, policy, SSH and notification hardening from the internal review (SR-08..10, SR-12..15, SR-19..23, SR-28..34, SR-36, SR-40..45)
- **Status:** accepted. **Security-relevant change.** Most items tighten; items 6, 9, 10 and 13 record explicit
  acceptances.
- **Decision:**
  1. **Policy reconciliation (SR-12).** Every transaction that bumps the policy version publishes `policy.changed`, so
     group, label and limit changes reach the enforcer at once.
  2. **Revoked keys and disabled agents close SSH connections (SR-15).** The connection closes at once on the event, and
     a 2 s database re-check covers lost events. Creating a request re-checks the authenticating key.
  3. **Refusal audit limits (SR-20).** Refusal audits are limited per connection (10/min) and per agent (30/min), the
     excess is counted as `suppressed`, and a connection is closed after 64 refusals. This trades individual refusal
     rows for protection against audit flooding (T-22).
  4. **Source keying (SR-22, SR-44).**
     - Pre-auth limits and the auth-failure audit limit key by IPv4 address or IPv6 /64, with a /48 cap of 4× the
       per-IP limit.
     - Hosts sharing one /64 share one limit.
  5. **Chat links are removed on operator disable and on password set or reset (SR-10)**, by database triggers.
     Operators re-link afterwards.
  6. **Self-approval (SR-14, SR-32).**
     - Agent owners are set through `PUT /agents/{id}/owners` (`policy.write`, recent auth and MFA) and must be
       existing operators.
     - The ban (`/policy/self-approval`, default on) applies to approving only. Owners may still deny, cancel, revoke
       and terminate, which only withdraws access.
  7. **Reasons (SR-33, SR-29).** An omitted `require_reason` means true. Approvers read reasons only within their
     approver scope.
  8. **Decisions re-read the operator (SR-23).** Decide refuses missing or disabled operators and narrows roles and
     groups to those still assigned. Cancel and revoke narrow too, but internal non-operator actors keep their stated
     authority, because withdrawal cannot widen access.
  9. **Webhook and collector limits (SR-19, SR-40).**
     - Unknown IDs are excluded from per-ID budgets.
     - Limits: 40/s per source (IPv4 or /64), 5/s per provider user, and a shared 20/s for unknown collector IDs.
     - Residual, accepted: an attacker who knows an integration ID and controls several sources can exhaust its
       budget. This is denial of service only, and notification failure never changes a request (HP-NTF-010).
     - Behind a reverse proxy without `trusted_proxies`, the per-source limit becomes one global budget.
  10. **Telegram allowlist semantics (SR-42).**
      - Button presses are accepted only from route chats or configured extra chats.
      - Users are not filtered by a separate allowlist: every decision requires an explicit provider link to an
        enabled operator plus all decision checks.
      - Recorded against HP-NTF-006 as written.
  11. **Destination algorithm floor (SR-45).**
      - Newly enrolled host keys and CAs need RSA ≥ 3072. SHA-1 CA signatures are refused. RSA login keys sign with
        SHA-2 only.
      - Destinations with only RSA-2048 host keys or OpenSSH before 7.2 can no longer be enrolled.
  12. **Address confidentiality in the audit API (SR-08, SR-28).**
      - Audit details redact addresses, ports, host-CA principals and raw dial errors for callers without
        `inventory.address.read`.
      - Host-key alerts audit the address-free classification.
      - `remote_user` stays visible (operator review: THREAT_MODEL AS-9 and ADR-0031 differ).
  13. **Accepted (SR-34).** Policy rules may name groups not in use yet: write-policy-first and lazily created IdP
      groups need this, and group assignment is itself privileged and audited. The UI should warn on unknown group
      names.
  14. **Live-event streams (SR-09, SR-31).** Streams re-validate without refreshing the session's idle timer, close at
      idle or absolute expiry, and are capped at 16 per operator.

### ADR-0045 — Apache-2.0 license, backdated to the first commit
- **Status:** accepted (operator decision, 2026-10-24). Resolves R-01. Not security-relevant.
- **Decision:**
  - HallPass is licensed under Apache-2.0. `LICENSE` holds the canonical text, unmodified. `NOTICE` holds the
    copyright line.
  - At the operator's request, history was rewritten (`git filter-branch --index-filter`) so that `LICENSE` exists
    in every commit from the first one. Trees, authors, author and committer dates and messages are otherwise
    unchanged.
  - Docs that cite commit hashes were updated to the new hashes. The full old→new map was kept in
    `docs/evidence/history-rewrite-2026-10-24.txt` until ADR-0050 removed it; it remains in git history
    (`git show b298d76:docs/evidence/history-rewrite-2026-10-24.txt`).
  - The pre-rewrite history is kept locally as the branch `backup/pre-license-rewrite`.
- **Deviation:** HP-OPS-011 says no license file is added before the decision. Backdating deliberately puts `LICENSE`
  into commits that predate the decision; the operator requested exactly that.
- **Consequences:**
  - The rewritten `main` must be force-pushed (operator action).
  - Clones made before the rewrite must re-clone or reset.
  - AGENTS.md's "no license" rule is replaced by "do not change the license without an operator decision".

### ADR-0046 — Release 0.1.0 with known limitations; publish images to Docker Hub

- **Status:** accepted (operator decision, 2026-10-24). Not a requirement change; flagged for operator review because
  it removes the "pre-release, not production-ready" wording from user-facing docs.
- **Context:** the operator asked to drop the pre-release notices, prepare release docs and publish container images
  to Docker Hub as `aurimasniekis/hallpass`. RG-1, RG-5 and RG-6 do not pass (docs/evidence/v0.1.0/release-gates.md).
- **Decision:**
  - The first release is **0.1.0**, a pre-1.0 version under GOAL.md §8 ("pre-1.0 release candidates may ship with
    explicit known-gaps notes"). It is not called stable or production-ready anywhere.
  - The "pre-release" banners in README, site and install docs are replaced by a version note plus a short, factual
    known-limitations list: no external crypto review (R-02 label, unchanged), no 24 h soak or reference-hardware
    benchmarks, Slack/Telegram tested against recorded APIs only, Chromium-only E2E without visual snapshots.
  - The release workflow pushes one multi-arch manifest to `docker.io/aurimasniekis/hallpass` (primary in docs) and
    `ghcr.io/aurimasniekis/go-hallpass` (mirror), with a build provenance attestation in each registry. Docker Hub
    needs the `DOCKERHUB_TOKEN` secret; without it the publish job fails before pushing.
  - A tag without a matching CHANGELOG section fails the release; the draft release notes are that section.
  - The release procedure is docs/RELEASING.md. Release evidence lives in `docs/evidence/vX.Y.Z/`.
- **Open before tagging (operator):** R-08 (name/trademark check) and R-15 (versioning commitments) are marked as
  blocking a public release and are not resolved by this ADR. Both were resolved by operator decision on 2026-10-25,
  before the v0.1.0 tag.

### ADR-0047 — Git remotes: plain git through the gateway, repository and ref rules, metadata-only recording

- **Status:** accepted (operator decision, 2026-10-24). **Security-relevant change** (git operations are not recorded
  as byte streams); flagged for operator review.
- **Context:** the operator asked for agents to push and pull with git through HallPass, with request/approval,
  limits on which repositories (patterns such as `acme/{api,web}`) and which refs, on a page separate from servers.
- **Decision:**
  - A git remote is a server with `kind = git` (fixed at creation). Its roles are access profiles with the
    capabilities `git-read` and/or `git-write` (never shell/exec/pty) and `git` rules: repository patterns and push
    rules (allowed branches, protected branches, tag patterns, branch deletion). Policy rules, requests, approvals
    and grants work unchanged.
  - Agents use plain git with the gateway as the SSH host (`git clone center:github/acme/api.git`). The gateway
    recognizes `git-upload-pack`, `git-receive-pack` and `git-upload-archive` before its own grammar, validates the
    path (safe segments only, no `..`), chooses the profile covering the repository and operation (active grant, then
    auto-approve, then requestable), requests access and waits like `connect`, and runs the service on the git host
    with the profile's credential. A hidden remote, an unknown repository and a forbidden operation give one answer.
  - For a push, the ref-update commands are read and checked before anything is sent to the host; any refused ref
    ends the session, so the host never sees the push. Signed pushes are refused.
  - **Recording:** git channels record metadata only (service, repository, every ref update with old and new object
    IDs, refusals, bytes transferred) in the session timeline and the channel row. Pack data is not recorded: it is the
    repository content, which the host keeps. This deviates from mandatory byte-stream recording for this channel type.
  - Only `GIT_PROTOCOL` is forwarded from the agent's environment.
- **Force-push:** unless a profile sets `allow_force_push`, every update of an existing branch must be proven a
  fast-forward. HallPass reads the pushed pack as it streams to the host (commits, including commits deltified against
  pack objects), computes their object IDs and follows parent links from the new tip to the old one. The pack's final
  checksum is withheld until the proof succeeds; otherwise the session ends, the host rejects the truncated pack and
  no ref changes. An update it cannot prove from the pushed commits (for example moving a branch to a commit the host
  already has) is refused rather than guessed. Commit headers are parsed exactly as git parses them (object format
  included); a commit whose headers git would read differently, or not at all, proves nothing (clarified 2026-11-20).
- **Limits:** multi-approver requests are a separate follow-up. Host-side branch protection remains a good second
  layer.

### ADR-0048 — Requests that need several approvers

- **Status:** accepted (operator request, 2026-10-24). Not security-relevant in the weakening sense: it only adds a
  stricter option.
- **Decision:** a role (SSH role or git access profile) has `approvals_required` (1–5, default 1). Each approval is
  checked exactly like a single approval (approver rule, self-approval, channel, policy, duration) and recorded in
  `request_approvals`; one operator approves at most once. The request stays pending until the required number of
  distinct approvers is reached; the last approval writes the decision and creates the grant with the shortest
  duration any approver chose. Any one authorized denial ends the request. Policy auto-approval never applies to a
  role that needs more than one approver. The web API answers a partial approval with 202 and the pending request;
  chat buttons stay usable for the other approvers.

### ADR-0049 — File transfer (SFTP and scp) as a separately authorized capability

- **Status:** accepted (operator request, 2026-10-24). **Security-relevant change:** it relaxes HP-SSH-007 ("all
  subsystems are rejected") and the v1 non-goal "no SFTP/SCP subsystems" for roles that opt in, and file contents
  are not recorded as byte streams. Flagged for operator review. Resolves R-06.
- **Context:** agents need to copy build artifacts and configuration to and from servers. Through a shell they can
  already do so (`cat > file`), but without any record of which files moved. The operator asked for a separate
  capability that records file operations.
- **Decision:**
  - A new role capability `file-transfer`, for SSH roles only (never for git remotes), not in the default set. A
    role may have it alone, so it can transfer files without shell or exec.
  - The gateway serves the `sftp` subsystem and nothing else; every other subsystem is still refused and audited.
    The legacy scp protocol (`scp -O`, an exec of `scp -t`/`scp -f`) is refused with a hint, because its stream
    cannot be followed per file. Current OpenSSH scp uses SFTP by default.
  - SFTP carries no target, so the SSH user name selects it: `web1@gateway` or `web1+deploy@gateway`. The user name
    is used only for routing, like the command text; the agent's identity is still only its key (HP-SSH-002).
  - Role choice: the named role, else the roles with `file-transfer` the agent may use, ranked active grant,
    auto-approve, requestable, then by alias. Access is reused or requested and awaited like `connect`. A role that
    requires a reason fails with a message telling the agent to `request … --reason … --wait` first.
  - The destination channel is an exec-kind channel without PTY or forwarded environment; grant expiry, revocation,
    concurrency limits, idle timeout and lockdown apply unchanged.
- **Recording:** the gateway follows the SFTP v3 packets in both directions without changing them and records one
  timeline event per completed operation (`file.operation`: read or write with bytes and SHA-256 when the transfer
  was sequential from offset 0, list, remove, rename, mkdir, rmdir, setstat, symlink, hardlink, failures with the
  server's message) and a summary (`file.summary`). Paths have control characters replaced and are bounded to 4096
  bytes; at most 5000 operations per session are listed, the rest are counted. A packet over 1 MiB ends the channel.
  File contents are not stored.
- **Not provided:** HallPass does not restrict paths. The destination account decides what can be read or written;
  the docs recommend a dedicated account, optionally with `ForceCommand internal-sftp` and `ChrootDirectory`. No
  digest is recorded for non-sequential transfers (resumed or parallel).

### ADR-0050 — Planning documents trimmed after delivery

- **Status:** accepted (operator request, 2026-10-24). Not security-relevant: no requirement, guarantee or default
  changes.
- **Decision:** with all work packages delivered, the build-time material is removed from the working tree:
  `docs/PROMPT.md` (the verbatim original brief), PLAN.md §19.1 (per-package plans) and §19.3 (progress log), the
  stale review-item summary in PLAN.md §20.2 (DECISIONS.md §2 is the list) and the duplicated commit workflow in PLAN.md
  §22.2 (AGENTS.md is the source), and the history-rewrite hash map. The status table is now PLAN.md §19.1. GOAL.md,
  DECISIONS.md, THREAT_MODEL.md, TEST_STRATEGY.md, the acceptance checklist (PLAN.md §21) and the release evidence stay.
- **Consequences:** the removed text is in git history (`git show b298d76:<path>`). GOAL.md no longer names a source
  brief.

### ADR-0051 — Disabling and soft-deleting servers and roles

- **Status:** accepted (operator request, 2026-10-24). Not security-relevant: nothing is relaxed. Deleting ends access
  like disabling (HP-SRV-008) and additionally revokes login keys.
- **Context:** servers, git remotes, roles and access profiles could not be deleted, and disabling them was implemented
  in the service but not reachable: `enabled` in a `PATCH` was ignored and the console had no control.
- **Decision:** `POST /servers/{id}/disable|enable` and `POST /roles/{id}/disable|enable`, and `PATCH` applies
  `enabled`. `DELETE /servers/{id}` and `DELETE /roles/{id}` (recent authentication) soft-delete: the row is disabled,
  marked `deleted_at`/`deleted_by`, grants are revoked and pending requests canceled through the disable hook, login
  keys are revoked, and the alias is replaced by a tombstone (`~<id>`, never a valid alias) with the former name in
  `deleted_alias`, so the name can be reused. Deleting a server deletes its roles. Deleted rows are left out of lists
  and the policy snapshot, refuse every change, and remain readable by ID (and `GET /servers?include_deleted=true`) so
  sessions, recordings and the audit log keep naming them. Deleting a server needs typed confirmation (HP-UI-010).
- **Alternatives:** hard delete (breaks the foreign keys from grants, sessions and recordings, and loses names in
  history); a rebuilt table with a partial unique index instead of the alias tombstone (a risky rebuild of tables many
  others reference).
- **Consequences:** policy rules that select roles by name match a new role with a reused name; rules that select by ID
  keep pointing at the deleted one and match nothing. A deletion cannot be undone.
- **Agents (added 2026-10-24, migration 0026):** `DELETE /agents/{id}` (recent authentication; the console needs the
  name typed) works the same way: the agent is disabled through its disable hooks, every key is revoked, the name
  becomes a tombstone with the former name in `deleted_name`, and `GET /agents?include_deleted=true` names it in
  history. Revoked keys stay globally unique tombstones (HP-AGT-003), so a recreated agent needs a new key.

### ADR-0052 — API tokens for automation (security-relevant change)

- **Status:** accepted (operator request, 2026-10-24). **Security-relevant change, flagged for operator review.**
- **Context:** a Terraform provider and scripts need non-interactive access to the API. Until now the API accepted only
  browser sessions, with CSRF, Origin checks and step-up (HP-AUTH-013, HP-AUTH-014).
- **Decision:**
  - `hallpass_at_<43 base64url chars>` bearer tokens (32 random bytes), stored only as an HMAC under the keyring token
    key, shown once, with a mandatory expiry of 1–366 days, last-used time and address, and revocation. Issuing and
    revoking need `operators.manage`; issuing also needs recent authentication and MFA (`createAPIToken` is `x-reauth`
    and `x-mfa`, and its idempotent replay never repeats the token).
  - A token acts for its creator with one role the creator held when issuing it, and only while the creator is enabled
    and still holds that role. Tokens cannot issue tokens.
  - Tokens work only on operations marked `x-token` in the API document: reads within the role (including the
    operator list, so approver rules can name operators), and configuration changes (agents, inventory, credentials,
    policy, SSO, integrations). Decisions, cancellations, grant revocation, activity termination, recording content and
    export, changes to operators, tokens, `/me`, `auth`, the event stream and lockdown stay browser-only.
  - **Relaxations:** token requests skip the Origin and CSRF checks (no ambient credential) and **skip recent
    authentication and MFA** on the `x-token` operations that normally require them (HP-AUTH-014), because issuing the
    token required both.
  - Audit events of token requests are attributed to the creating operator with `via: api_token:<id>` in the details,
    so the existing actor types and the hash-chained audit table are unchanged.
- **Alternatives:** per-operation step-up for tokens (unusable for automation); a separate service-account principal
  (decouples tokens from an accountable person and needs its own role assignment).
- **Consequences:** a leaked token can change configuration until it expires or is revoked (THREAT_MODEL T-23), for
  example add an agent key or widen a rule, but cannot approve the resulting requests.

### ADR-0053 — API tokens without expiry (security-relevant change)

- **Status:** accepted (operator request, 2026-10-25). **Security-relevant change, flagged for operator review.**
- **Context:** ADR-0052 requires every API token to expire within 366 days. For the operator's own Terraform and
  break-glass automation that is a recurring outage: when the token lapses, automation stops, usually when nobody is
  watching the date. Porch made the same exception for its installation owners (its ADR-0046).
- **Decision:**
  - `createAPIToken` accepts `never_expires: true` instead of `expires_in_days` (sending both is invalid). The console
    offers it as a **Never expires** switch with a warning.
  - Such a token stores a far-future `expires_at` (9999-12-31), so every expiry comparison is unchanged, and
    `never_expires = 1`. The API omits `expires_at` and returns `never_expires: true`; the token list shows "Never".
  - Everything else from ADR-0052 holds: issuing needs `operators.manage` (administrators), recent authentication and
    MFA; tokens cannot issue tokens; the token acts for its creator with one role and stops when it is revoked, when the
    creator is disabled or loses the role; only `x-token` operations; last-used time and address are recorded.
  - `api_token.created` audits `never_expires: true` instead of `expires_in`.
- **Alternatives:** longer maximum expiry (still lapses unattended); automatic renewal (needs a credential that can mint
  tokens, which ADR-0052 rules out).
- **Consequences:** **security-relevant relaxation of ADR-0052's mandatory expiry.** A leaked token without expiry stays
  valid until someone revokes it or its creator is disabled or loses the role (THREAT_MODEL T-23). Operators should
  store it like a root password, watch its last-used time and address, and revoke it when it is no longer needed.

### ADR-0054 — Scheduled backups to S3-compatible object storage (security-relevant change)

- **Status:** accepted (operator request, 2026-10-25). **Security-relevant change, flagged for operator review:** a new
  outbound channel carries every backup off the host, and a new sealed format (HPBAK1) has not been externally
  reviewed (R-02).
- **Context:** backups were a CLI command the operator had to schedule and ship elsewhere. Operators asked for built-in
  backups to object storage.
- **Decision:**
  - One target (`backup_target`), configured in the console, the API (`/api/v1/system/backups/*`, `system.settings`
    with recent authentication and MFA, usable by API tokens) and Terraform. The secret access key is sealed with the
    credential key (resealed by the keyring job) and write-only.
  - A small S3 client in `internal/s3client` (Signature Version 4 with the standard library's HMAC-SHA256; verified
    against the AWS documentation examples and against a real S3 server) instead of an SDK dependency. TLS is always
    verified, there is no proxy and no redirect following, and private networks are refused at connect time unless
    `allow_private_network` is set, like OIDC. `http://` endpoints only in development mode.
  - Each run is the consistent backup of `hallpass backup create`: the database snapshot and the manifest are sealed as
    HPBAK1 objects (docs/formats/hpbak1.md) with a fresh data key wrapped by the KEK, because keyring purpose keys
    live inside the database being protected. Segments are uploaded as stored (HPREC1 ciphertext), once, and reused
    until their data key is rewrapped. The manifest is uploaded last and marks a complete backup.
  - Retention keeps the newest `keep_last` backups plus the newest of each of `keep_daily_days` days. A segment object
    is deleted only when no kept backup was taken while the segment existed (`backup_remote_segments` records the
    first backup that included it and the first that no longer did).
  - Restore on a new host: `hallpass backup remote-list` / `remote-download` with the bucket details as flags, the
    standard `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` variables and the KEK, producing an ordinary backup
    directory for `backup verify` and `restore`.
  - Runs, results and errors are kept in `backup_runs`. Failures and configuration changes are audited; successful
    scheduled runs are not, so the audit chain does not grow by one entry per hour.
- **Alternatives:** the AWS SDK or minio-go (large dependency trees for five requests); age encryption (a new crypto
  dependency, and a second key the operator must keep); encrypting the snapshot with a keyring purpose key (stored
  inside the snapshot itself); uploading full copies of every recording each run (cost grows with retention).
- **Consequences:** the bucket holds only ciphertext, but object keys and sizes reveal session and segment IDs, counts
  and timing (THREAT_MODEL T-24). Someone with the access key can delete or withhold backups (availability) or make an
  older backup look like the newest (rollback); they cannot read or forge one without the KEK. Losing the KEK still
  loses every backup. The database snapshot must stay under 5 GiB (single-request upload).

### ADR-0055 — Web terminals for administrators (security-relevant change)

- **Status:** accepted (operator request, 2026-10-25). **Security-relevant change, flagged for operator review:**
  administrators open shells without a request or approver.
- **Context:** operators asked to reach a server from the console instead of an SSH client of their own. The operator
  chose direct access for administrators (no approval), on by default with a configuration switch, and the audit log as
  the only record besides the recording (no chat notification).
- **Decision:**
  - `POST /api/v1/terminals` (permission `terminal.open`: administrators, only while `console.terminal` is true;
    recent authentication and MFA; no API tokens) creates an ordinary request → decision → grant → access session in
    one transaction: the operator's own approval in the web channel, `terminal.opened` audited. The role must be
    enabled with `shell` and `pty`; the duration is a preset up to the role maximum and the global ceiling; lockdown
    and disabled servers or roles refuse it.
  - The grant's agent is a built-in agent (`agt_00000000000000000000000000`) created disabled and already deleted with
    its only key revoked, so it never authenticates over SSH and appears in no list or policy. `operator_id` on the
    request, the grant and the connection names the administrator. Agent policy rules do not apply
    (`Snapshot.EvaluateConsole`); policy reconciliation leaves these grants alone.
  - The browser connects to `GET /api/v1/terminals/{id}/stream` (a WebSocket over the same origin and web session,
    with a single-use ticket valid for one minute). The socket is adapted to an SSH channel and run through the same
    data plane as agent sessions: mandatory recording before forwarding, destination host-key pinning, the role's
    login credential, enforcer termination on expiry or revocation, idle timeout. Closing the socket revokes the
    grant (`terminal_closed`).
  - Every channel open re-reads the operator; a sweep every 2 s revokes terminals of operators who were disabled or
    lost the administrator role (`operator_ineligible`). At most 8 live terminals per operator.
  - The terminal renders destination output with the replay hardening (no links, OSC 52/8/0–2 swallowed).
- **Alternatives:** web terminals through the normal request and approval flow (the operator preferred direct
  access); a separate session model for operators (duplicates recording, replay and enforcement); a per-operator hidden
  agent (more rows to hide everywhere).
- **Consequences:** an administrator session (or a stolen one that passes step-up) can open a shell on any enabled
  server role without a second person. It is recorded and audited, and `console.terminal: false` removes the
  capability. Approvers are not notified (THREAT_MODEL T-25).

### ADR-0056 — Default sign-in provider

- **Status:** accepted (operator request, 2026-10-25). Not a security-relevant change: it changes which page the
  browser sees first, not who can sign in or how.
- **Context:** installations that sign in through one identity provider asked for the sign-in page to go there
  directly, as Porch does, with a separate URL for email and password.
- **Decision:**
  - The setting `auth.direct_provider` holds a provider ID (so renaming the slug keeps it). The API exposes it as the
    slug `direct_provider` on `GET/PUT /api/v1/settings/auth` (same permission, recent authentication and MFA as the
    other sign-in settings; audited as `auth.direct_provider.changed`) and on the public `GET /api/v1/auth/config`. A
    `PUT` without the field leaves it unchanged, so older Terraform providers do not clear it. Only an enabled provider
    can be chosen; a disabled or deleted one stops being the default.
  - `/login` starts the normal OIDC login flow (`purpose=login`, same state, nonce, PKCE and binding cookie) for that
    provider. `/login/password` shows every sign-in method and never redirects.
  - The page does not redirect after an SSO error (`sso_error`), while a limited session is pending, before bootstrap,
    or after a sign-out in that tab (a sessionStorage marker set on sign-out and cleared once a session is back). This
    prevents a sign-out from signing straight back in through the provider session.
- **Alternatives:** a `?all=1` query parameter on `/login` (the operator asked for a separate URL); a server-side
  redirect of `/login` (the page needs the error and signed-out state that only the browser has); changing the
  post-logout redirect URI to carry a flag (registered URIs at providers would break).
- **Consequences:** password login and the other providers are unchanged and stay reachable at `/login/password`. A
  session that expires sends the browser through the provider again, which signs in silently while the provider
  session lasts.

### ADR-0057 — Publish audit and session events to Pulse (security-relevant change)

- **Status:** accepted (operator request, 2026-10-26). **Security-relevant change, flagged for operator review:** a new
  outbound channel carries audit metadata and session lifecycle events off the host in plaintext (to the operator's
  Pulse). Off by default.
- **Context:** the operator's other services (Porch) publish their events to Pulse, an event bus on NATS JetStream, and
  the operator asked HallPass to publish everything it decides to send in the same way.
- **Decision:**
  - `events.pulse` in the configuration file (`enabled`, `url`, `creds_file`, `ca_file`, `source`), mirroring Porch.
    Production requires `tls://`. Authentication is the Pulse client `.creds` file; HallPass only publishes.
  - A transactional outbox (`event_outbox`, migration 0030) written in the transaction of the change, only while
    publishing is enabled. A relay (`internal/events`) publishes with the go-pulse SDK, waits for the JetStream
    acknowledgement, uses the source event's ID as `Nats-Msg-Id` (JetStream deduplicates a re-publish after a crash),
    retries with capped exponential backoff (1 s to 5 min, ±50 % jitter) and dead-letters after 50 attempts or
    24 hours, like Porch. One failure ends the round, so an outage does not time out on every row. Rows are deleted
    7 days after they were written.
  - Every audit event is published as `evt.hallpass.<action>` with the record the audit file sink receives
    (`log.audit_file`), never the sealed sensitive details. Session lifecycle events from the timeline
    (connections, channels, exec, git, file-transfer summaries, recording failures, session closed) are published as
    `evt.hallpass.session.<event>` with the grant's agent, server and role; their data already excludes command text
    and content. Request and grant timeline events are not published again, single file operations and destination
    audit records are not published.
  - CloudEvents type `hallpass.<name>.v1`; the subject grammar of Pulse (four or more `[a-z0-9_-]` tokens) is enforced
    when the event is recorded.
- **Alternatives:** publishing from the audit chain with a cursor (session events have no global sequence, and two
  sources would need two cursors); the notification outbox (encrypted bodies, per-attempt history rows and 8 attempts
  are built for chat messages, not a high-volume feed); an HTTP webhook (no deduplication or replay, and the operator
  already runs Pulse); replaying history when publishing is first enabled (could flood Pulse with years of audit
  events; the audit log stays the complete record).
- **Consequences:** whoever can subscribe to `evt.hallpass.>` sees what the audit file contains, including operator and
  agent source IP addresses and plaintext audit details (THREAT_MODEL T-26). A Pulse outage longer than 24 hours loses
  events from the feed, not from HallPass. Each audit event and published session event costs one more row in its
  write transaction while publishing is enabled. New dependencies: go-pulse and nats.go (plus nats-server in tests).

### ADR-0058 — API tokens for any role, issued by administrator tokens (security-relevant change)

- **Status:** accepted (operator request, 2026-10-26). **Security-relevant change, flagged for operator review:** it
  relaxes ADR-0052's "a token carries one of its creator's roles" and "tokens cannot issue tokens".
- **Context:** the operator wants Terraform to manage API tokens, starting with a read-only (Auditor) token for an
  integration. Under ADR-0052 a person had to hold Auditor to mint it, and only in the console, while Terraform's own
  token is an Administrator token that could not issue tokens.
- **Decision:**
  - An administrator may issue a token with **any** role, because the administrator role holds every permission of
    every other role (`rbac.New`). A token then works while its creator is enabled and holds its role **or**
    administrator. Other operators still choose one of their own roles.
  - `createAPIToken`, `revokeAPIToken` and a new `getAPIToken` are `x-token`. Since they need `operators.manage`, only
    administrator tokens can use them, without recent authentication or MFA (as ADR-0052 for the other `x-token`
    operations).
  - A token issued by a token records `parent_token_id` (migration 0031). The parent sees and revokes only its own
    children (others answer 404); `listAPITokens` stays console-only. Revoking a token revokes its children in the same
    transaction, each audited. A child cannot issue tokens, so the chain is at most one level deep.
  - `api_token.created` from a token names the parent (`via: api_token:<id>`, `parent_token_id`).
- **Alternatives:** service-account operators without console login (a new principal with its own role assignment and
  UI; can be added later, and a token issued by Terraform already acts for an accountable administrator); limiting
  token-issued tokens to non-administrator roles (little gain once ADR-0059 lets an administrator token create
  administrator operators).
- **Consequences:** a leaked administrator token can mint further tokens; revoking it revokes them too, and they all
  stop when the creating administrator is disabled. A token for a role the creator does not hold no longer depends on
  that role assignment, only on the creator staying administrator.

### ADR-0059 — Operator management with API tokens, and a read-only egress endpoint (security-relevant change)

- **Status:** accepted (operator decision, 2026-10-26: "full operator management"). **Security-relevant change,
  flagged for operator review:** privilege changes no longer need a person with recent authentication and MFA.
- **Context:** the operator wants operators, their roles, single sign-on identities and chat accounts declared in
  Terraform. ADR-0052 kept operator changes console-only.
- **Decision:**
  - `createOperator`, `updateOperator` (manual roles, operator groups, enabled), `list/link/unlinkOperatorIdentity`
    and `list/link/unlinkOperatorProvider` (chat accounts) are `x-token`. They need `operators.manage`
    (administrator tokens) and skip recent authentication and MFA. Every change is audited under the token's operator
    with `via: api_token:<id>`. The last-administrator and SSO-administrator guards apply unchanged.
  - A token cannot change the roles, groups or enabled state of the operator it acts for, so automation cannot lock
    out or re-shape the account its token depends on. It may link SSO identities and chat accounts to that operator.
  - Invitations, password-reset and link-invite tokens, operator sessions and break-glass stay console-only.
  - `GET /api/v1/system/egress` (`inventory.address.read`, `x-token`) shows `egress.allow_cidrs`,
    `egress.allow_special_cidrs` and `egress.source_addresses` read-only. **They stay in the configuration file:**
    the egress allow list is the guard against a compromised administrator session or token aiming a server at internal
    or metadata addresses (THREAT_MODEL T-19), so it is neither managed through the API nor derived from servers.
- **Alternatives:** non-administrator role assignments only (the operator chose full management); an API-managed
  egress list within a configuration ceiling (no gain over setting the configuration range to the destination
  subnets).
- **Consequences:** **a leaked administrator token can now take over access approval**: create an administrator or
  approver operator, link an attacker's SSO identity or chat account to it (or to an existing approver), and approve
  requests as that operator. ADR-0052's "a leaked token cannot approve the resulting requests" no longer holds for
  administrator tokens. Keep Terraform's token in a secret manager, watch its last use, prefer non-administrator tokens
  for everything that only reads, and review `operator.*` audit events with `via: api_token:*`.

### ADR-0060 — API targets: HTTPS APIs through a credential-injecting proxy (security-relevant change)

- **Status:** accepted (operator request, 2026-10-27: agents need GitHub, Cloudflare and Google Cloud APIs without
  holding the operator's tokens, and only when approved). **Security-relevant change, flagged for operator review:**
  it relaxes HP-SSH-007 (one kind of `direct-tcpip` forward is accepted), HallPass terminates TLS for third-party API
  hosts with its own CAs, and API calls are recorded as metadata rather than byte streams.
- **Context:** agents run `gh`, `wrangler`, `gcloud` and `curl` against public APIs. Handing them a token gives
  unlimited, unrecorded use for the token's lifetime. A base-URL override (for example `GH_HOST`) works only for
  some tools and some APIs, so the proxy works at the HTTP layer and every tool that honors `HTTPS_PROXY` works.
- **Decision:**
  - An **API target** is a server with `kind = api` and `api.hosts` (exact names or `*.domain` wildcards, never IP
    addresses, port 443 only). Its roles are access profiles with the `api` capability and `api.rules`: allow/deny
    rules on method, host, path (segment globs, `*`, `**`, `{a,b}`) and, for GraphQL endpoints, operation type. A
    matching deny wins, no match is refused, matching is case-insensitive, an escaped `/` stays inside its segment and
    dot segments are refused. GraphQL requests are classified from the document (every operation counts, whatever
    `operationName` says); unparsable, persisted or oversized (> 1 MiB) bodies are "unknown", which allow rules with
    GraphQL types never match and deny rules always do. Policy rules, requests, approvals, auto-approval and grants
    work unchanged.
  - Each profile has one **credential** (`bearer`, `header`, `basic`, or a `google_service_account` key from which
    HallPass mints short-lived access tokens at `https://oauth2.googleapis.com/token`). It is sealed with the keyring's
    credential key, write-only in the API, destroyed when the profile is deleted, and never sent to agents, shown, or
    written to logs, audit details or timeline events.
  - **Transport:** the agent opens an SSH local forward to the name `hallpass` (`ssh -fN -L 18080:hallpass:443
    <gateway>`); the gateway accepts `direct-tcpip` channels to that name only (when `api_proxy.enabled`, the default)
    and refuses and audits every other forward as before. The agent's identity is the SSH connection's key; no new
    secret exists. Each channel carries one HTTP `CONNECT`; the host must belong to an API target visible to the
    agent, otherwise 403 before TLS.
  - **TLS:** each target has its own ECDSA P-256 CA (sealed private key), path length 0, critical name constraints
    permitting only the target's hosts and excluding all IP addresses, so an agent that trusts it lets HallPass
    intercept that API and nothing else. It is replaced when the hosts change. Agents fetch the bundle of the targets
    visible to them with `ssh <gateway> api ca` or `api env`. Leaves (7 days) are minted in memory.
  - **Per request:** the profile is the first (active grant, then auto-approve, then requestable; then alias) whose
    rules allow it. The grant is re-read for every request. An auto-approve profile gets its grant on first use; a
    requestable one answers 403 with the exact `request` command. The agent's `Authorization`, `Cookie`,
    `Proxy-Authorization`, the credential's header and forwarding headers are removed, the credential is added and the
    request goes to the host through a separate **public-only egress guard** (`api_proxy.allow_cidrs`, default all;
    private, shared, benchmarking and special ranges denied unless `api_proxy.allow_special_cidrs`), with system
    roots verifying the API's certificate, no environment proxy and no redirect following. Protocol upgrades
    (WebSocket) are refused.
  - **Recording:** each tunnel opens one channel per grant it uses (concurrency limits apply; the enforcer ends the
    tunnel on expiry, revocation, lockdown or policy change). Every request, forwarded or refused under a grant, is an
    `api.request` timeline event with method, host, path, query (values of token-, key-, secret-, signature-,
    code-like parameters redacted), status, sizes, duration, profile, deciding rule and GraphQL operation types.
    Headers and bodies are **not** recorded. Refusals without a grant are rate-limited audit events
    (`api.connect.denied`, `api.request.denied`).
  - Refusals are JSON that `gh` (`message`), Cloudflare tools (`errors`) and Google tools (`error.message`) all show,
    with `X-Hallpass-Error`.
  - **`hallpass-api` (operator request, 2026-10-27):** an agent-side wrapper shipped in the release archives runs one
    tool with the tunnel (system `ssh`), the CA bundle and the proxy variables set for that process only. A local
    pass-through proxy adds `Hallpass-Command`, `Hallpass-Reason` and `Hallpass-Invocation` headers to each CONNECT
    (outside TLS; base64url, sanitized and bounded to 1000 characters). The command is recorded on the tunnel's
    channel and every `api.request` event. When a call needs a requestable profile and the wrapper sent a reason (or
    the profile needs none), the proxy files the request itself with the reason followed by `Command (reported by the
    agent): …` and answers 403 `approval_pending` with `X-Hallpass-Request`; `api requests <invocation>` lists what it
    filed (in memory, per agent, one hour). The wrapper waits with `status --wait` and runs the command again once
    approved. The command is the agent's claim and is labeled so; it never widens access. Values of secret-looking
    options are redacted by the wrapper before reporting.
  - **Named profile (operator request, 2026-10-27):** `hallpass-api --role <profile>` sends `Hallpass-Role`, and
    tools configured by `api env --role <profile>` send it as the proxy URL's user name (Basic `Proxy-Authorization`,
    password ignored: identity is still the SSH key). The tunnel then considers only that profile: no fallback to an
    auto-approved or other profile, and requests are filed for it. It can only narrow what policy already allows.
- **Alternatives:** a short-lived token broker (GitHub App installation tokens, Cloudflare tokens with expiry, GCP
  impersonation) gives the agent a real, if scoped, token and records only issuance — possible later for APIs where
  interception is impractical; base-URL overrides (`GH_HOST`, `CLOUDFLARE_API_BASE_URL`) need no CA but cover few
  tools and need per-API path mapping; a plain HTTP proxy listener would need a new bearer secret for agents.
- **Consequences:** HallPass holds long-lived API tokens and can read every API response it forwards: it is now also a
  plaintext-capable component for those APIs (THREAT_MODEL T-27). HallPass limits **which** calls are made and
  records them, but not what an allowed call does; the token's own scopes remain the real limit, so profiles should
  use least-privilege tokens. Agents must trust the target CAs (`SSL_CERT_FILE` and friends, or the macOS keychain).
  A leaked target CA key lets its holder intercept only that target's hosts, for agents that trust it.

### ADR-0061 — Agent sessions: grants per conversation of one agent

- **Status:** accepted (operator decision, 2026-10-27: strict separation; commands without a session share a default).
  Not a weakening: it only narrows who may use a grant. The session is stated by the agent and is **not** a security
  boundary between conversations; flagged so nobody relies on it as one.
- **Context:** one agent identity (one key, e.g. `claude-alice-laptop`) runs many Claude Code conversations at once. All
  of them saw and reused each other's grants and pending requests, so access approved for one task served every other
  task on the machine.
- **Decision:**
  - A command names its **agent session** with the `HALLPASS_SESSION` environment variable, else
    `CLAUDE_CODE_SESSION_ID` (Claude Code sets it in every command; agents add `SendEnv CLAUDE_CODE_SESSION_ID
    HALLPASS_SESSION` to the gateway's `Host` entry). API tunnels get it from `hallpass-api` (`Hallpass-Session`
    header) or the proxy URL's password (`api env` writes it there). Format: 1-64 of `A-Z a-z 0-9 . _ : -`, starting
    with a letter or digit; invalid values are refused (exit 81, HTTP 400). None: the shared default session `""`.
  - Requests and grants carry the session (`agent_session`, migration 0033). The pending-request deduplication, grant
    lookup (`connect`, `exec`, git, file transfer, API calls), `list`, `sessions` and channel registration are scoped to
    agent + session; a channel under another session's grant is refused. Policy, visibility, rate and pending limits,
    concurrency limits and the audit actor stay per agent.
  - Approval messages (web, Slack, Telegram), the request list and page show the session; `whoami` reports it.
- **Alternatives:** sub-agents with their own keys (real separation, but a key per conversation to register and
  approve); a session that falls back to the agent's other grants (rejected: one conversation could act on access
  approved for another).
- **Consequences:** anything holding the agent's key can name any session, including another conversation's; the
  separation prevents accidental reuse, not a determined process. `/clear` in Claude Code starts a new session, so its
  earlier grants are no longer used. Subagents of a conversation share its session.

### ADR-0062 — Git: the SSH user can name the access profile

- **Status:** accepted (operator request, issue #1, 2026-10-28). Not a weakening: the SSH user only narrows the
  profiles policy already lets the agent use.
- **Context:** git cannot pass `--role`, so the gateway chose the profile from the session's grants (active grant,
  then auto-approve, then requestable, then alias). When a session held grants for two profiles of one remote, the
  alphabetically first one won every later push, including pushes meant for the other profile. Agents worked around
  it with one agent session per profile.
- **Decision:**
  - As for file transfer (ADR-0049), the SSH user can name the profile: `github+acme-push@gateway:github/acme/api.git`.
    The remote before `+` must be the remote of the repository path and the profile must be a valid alias; otherwise
    the command fails with a usage error (exit 81) instead of silently ignoring the user.
  - The named profile is the only candidate: reused, auto-approved or requested like before. If it is not visible,
    does not cover the repository or lacks the operation's capability, the answer is the usual `repository not found
    or not permitted` (exit 82), never a fallback to another profile.
  - A user without `+` (`agent`, `git`, `github`, …) is ignored as before.
  - The user name is routing only, like the command text; identity is still the key (HP-SSH-002), and it stays
    recorded as untrusted `client_user`.
- **Alternatives:** a `GIT_PROTOCOL`-style environment variable (needs `SendEnv` and is invisible in the remote URL);
  a profile segment in the repository path (would change every repository path and collide with owner names).
- **Consequences:** the remote URL carries the profile, so git's `includeIf "hasconfig:remote.*.url:…"` can set the
  matching commit identity without wrappers. A user name with `+` that previously worked by accident (ignored) now
  has to match the remote.

### ADR-0063 — Git: thin packs that hide the pushed commits

- **Status:** accepted (2026-11-20). Not a weakening: the fast-forward rule (ADR-0047 force-push) is unchanged; only
  the refusal message and the docs change.
- **Context:** a real fast-forward to an existing branch was refused with "cannot prove a fast-forward from the
  pushed commits". git pushes thin packs by default. After a repack with reachability bitmaps, pack-objects reuses a
  stored delta whose base the receiver has (`can_reuse_delta` with the bitmap's uninteresting set), and that base
  can be a commit already on the host. The new commit then arrives as a REF_DELTA against an object outside the pack.
  HallPass cannot rebuild it, so it cannot compute its ID or parents, and the proof is Unknown. Reproduced with real
  `git push` (git 2.55) in `internal/gitproto` and through the gateway in `internal/app`. Without bitmaps, or with
  `git push --no-thin`, the same push is proven.
- **Decision:**
  - The rule stays: an update that cannot be proven from the pack is refused, thin pack or not.
  - The pack scan records whether the pack held deltas against objects it does not carry. When such a pack leaves an
    update unproven, the refusal says so and tells the agent to push again with `git push --no-thin`, which sends
    every pushed commit whole. The agent guide and the operator git docs explain the case.
- **Alternatives:** advertising `no-thin` to the client (receive-pack has no such capability: send-pack ignores it).
  Accepting unprovable updates when the pack is thin (would let a force-push through: rejected). Reading the missing
  delta bases from the host. That would make thin pushes work unchanged, but it opens a second, upload-pack
  connection with the profile's credential during a push, so it is left as open review item R-17.
- **Consequences:** agents whose repositories write bitmaps need `--no-thin` for updates of existing branches under
  profiles without `allow_force_push`. The packs they send are somewhat larger.

### ADR-0064 — Git: fetch missing delta bases to prove thin pushes (security-relevant change)

- **Status:** **accepted** (operator decision, 2026-11-20: all open items as proposed) and **implemented** (2026-12-03: T-pre, T0 and T1–T6; the OpenSSH interop case came with T3 in PR #30, the negative end-to-end cases of T5 are in PR #33, the docs of T6 in the same change as this entry). **Security-relevant change.** During a push, HallPass reads objects from the git host with the access profile's credential, which the agent did not ask for, and bases a force-push decision on content that came from the host. The fast-forward rule itself (ADR-0047) is not relaxed. Off by default, per profile. Full design, threat analysis, implementation plan and task split: [security/thin-push-bases.md](security/thin-push-bases.md). Hosted-service verification is not recorded in `docs/evidence/` yet.
- **Context:** ADR-0063. After a repack with bitmaps, git's default thin push can send a new commit as a delta
  against a commit only the host has. HallPass cannot rebuild it, the proof is Unknown and a real fast-forward is
  refused; the agent must push again with `git push --no-thin`.
- **Decision:**
  - Only when the access profile has opted in (off by default), and an update that needs a proof is still Unknown
    and the pack is thin: while the pack checksum is still withheld, HallPass revalidates with every check of
    `RegisterChannel` except the concurrency reservation (storage reserve, lockdown, grant, policy decision, agent
    key, open session; one shared check) and, **only if `git-read` is in both the grant's snapshotted capabilities
    and the current role** and the repository rules cover the repository (re-evaluated from the current role row), opens a second session on the push's
    existing, host-key-verified SSH connection (same credential, same repository path) and runs `git-upload-pack` with protocol v2: `want` exactly the missing base IDs of commit-sized
    `REF_DELTA`s (at most `max_bases`), `deepen 1`, `filter tree:0`, no `have`, no thin pack. Hosts without
    `shallow` and `filter`, or that answer protocol v0, are not asked.
  - Every returned object's ID is recomputed and kept only if it is a requested ID and a commit. The retained deltas
    are applied to those bases (and to pack objects later in the pack and other resolved candidates); the IDs of the
    resulting commits are computed from their content and they join the commit graph. Fetched bases **never** become graph nodes, so the proof is still a parent chain of pushed commits
    from the new tip to the old tip. **Precondition:** commit header parsing is equivalent to git's (T-pre; T1 depends on it). T1 and `FuzzResolveWith` check it differentially against git.
  - The checksum is written only if every checked update is now proven and the channel was not terminated meanwhile.
    Every other outcome (disabled, no `git-read`, no candidates, a limit, timeout, host refusal, hash mismatch, a real
    non-fast-forward) is today's refusal with the `--no-thin` hint.
  - Configuration: per-profile opt-in `thin_push_bases`, **default off**; turning it off is the rollback. Global
    limits (`git.thin_push_bases`): an `enabled` switch, `max_bases` 256, `max_fetch_bytes` 8 MiB, `timeout` 20 s
    (from the decision to fetch, including revalidation and the slot wait, until the trailer decision, so the checksum is
    withheld for at most one timeout), `max_concurrent` 4 gateway-wide
    and `max_concurrent_per_agent` 1; retained candidate deltas ≤ 16 MiB and 4096 within the existing 64 MiB commit
    budget. One fetch per push, no retries. A host that refuses a second session gets one more dial to the same
    enrolled target with the same verifier; a certificate credential gets a fresh per-connection certificate bound to
    the same grant and channel (HP-KEY-004).
  - Recording: metadata only (ADR-0047): `base_fetch` (result class, the requested base IDs (≤ 256), counts, bytes,
    duration, `fallback_dial`) on `git.push` and `git.push_refused`, `bytes_fetched` on `git.transferred`, metrics
    per result. Host error text never reaches the agent.
- **Threats considered** (details in the design): an agent using the proof as an oracle on host objects it may not
  read (mitigated by requiring `git-read` in the grant and the current role, which can already fetch the same
  objects; the host decides what is fetchable by SHA, for hosted services possibly the whole fork network); SSRF (no new target: same connection,
  validated path, wants are hex IDs); proof poisoning by a wrong base (IDs recomputed; bases never graph nodes; a
  malicious host can only cause a refusal); racing the ref (the host's compare-and-swap on the old ID); load on the
  host (`filter tree:0` + `deepen 1` required, measured ~1 KB per commit versus a whole snapshot without the filter;
  caps, per-agent cap since pushes are not rate limited); gateway exhaustion (caps, per-agent cap, semaphore, leak checks); hostile upload-pack output (bounded parser, fuzzing);
  revocation during the fetch (revalidation, enforcer closes both sessions, trailer only while live).
- **Alternatives:**
  - *Keep `--no-thin` only* (ADR-0063): no new risk or host traffic; agents fail the first push after a repack and
    send larger packs. The safe default if this ADR is rejected.
  - *Ask the host for ancestry* (merge-base, or fetching history around the old tip): the new commits are not on the
    host before the update, so the host cannot answer for them; walking host history reads more than the bases.
  - *Compare API of a hosted service*: same problem (the new tip does not exist there yet); checking after the update
    would need a rollback, so the host would briefly hold a forbidden update; needs an API credential and works for
    one vendor only.
  - *Server-side pre-receive hook or host branch protection*: not available on every host (hosted services offer
    branch protection, not custom hooks), and not per HallPass profile. Remains the recommended second layer.
  - *Fetch the bases through a host API* (for example a commit endpoint): returns parsed fields, not the raw object,
    so the ID cannot be verified exactly. Rejected.
- **Effect on the contract:**
  - **Deviation (security-relevant, flagged for operator review): HP-SSH-025 and HP-GRT-006.** HP-SSH-025 requires
    every new destination channel to revalidate concurrency limits, and HP-GRT-006 requires them to be reserved
    atomically when the channel is registered. The upload-pack session (and the fallback connection, if used) is a
    new destination channel that does **not** check or reserve a concurrency slot. Justification: it exists only
    while the push channel, which holds a slot, withholds its checksum, and it is bounded instead by
    `max_concurrent_per_agent` (1), the gateway semaphore and one `timeout`. Every other HP-SSH-025 check runs
    before it opens (`RevalidateGit`, the same check as `RegisterChannel`). If the operator rejects this
    deviation, the alternative is to register the fetch as its own channel and refuse with `busy` when the role is at
    its limit.
  - Unchanged: HP-SSH-011/G-7 hold because the only destination is the push's enrolled target, through the egress
    guard with the pinned host key; HP-KEY-004 holds because a fallback dial gets its own per-connection certificate;
    HP-GRT-008 holds through the channel's terminator; HP-SSH-014/015 through the caps and leak checks. THREAT_MODEL
    T-28 describes the git push gate and this decision.
- **Operator decisions (2026-11-20):** all open items decided as proposed. (1) The design is approved. (2) The
  per-profile opt-in is default off (this revision; turning it off is the rollback). (3) The fallback second dial
  when a host refuses a second session is approved, with a fresh certificate. (4) The HP-SSH-025/HP-GRT-006
  concurrency deviation above is accepted. (5) T0, a spike against a hosted git service through the gateway, runs
  before implementation.
- **Revised 2026-11-20 after an internal security review:** git-read gate on the grant snapshot and the current role;
  `RevalidateGit` shares `RegisterChannel`'s checks; the concurrency deviation stated explicitly; git-equivalent
  commit header parsing as a precondition (T-pre) with differential checks; per-agent cap and the timeout
  including the slot wait; fresh certificate for the fallback dial; base IDs and the fallback recorded; opt-in per
  profile.
- **Implementation (T3, 2026-12-03; independently security-reviewed and re-reviewed before merge: [PR #27 review](https://github.com/aurimasniekis/go-hallpass/pull/27#pullrequestreview-6172600380), [PR #30 review](https://github.com/aurimasniekis/go-hallpass/pull/30#pullrequestreview-6174647590), [re-review](https://github.com/aurimasniekis/go-hallpass/pull/30#pullrequestreview-6175425785)):** `internal/sshproxy` (`basefetch.go`,
  `git.go`) and `access.RevalidateGit` (`internal/access/channels.go`, sharing `checkChannel` with `RegisterChannel`).
  Recorded deviations and details, none of which relaxes the decision above:
  - **Fallback certificate key ID.** The decision says the fresh certificate is bound to "the same grant and channel".
    The certificate key ID keeps its existing format `hallpass:<role>:<grant>:<connection>` (HP-KEY-004), because the
    destination audit collector parses exactly that format (`destaudit/wire.ParseCertKeyID`) to correlate host logins.
    The fallback dial therefore gets a fresh certificate (new key, new serial) for the same role, grant and connection;
    the push channel is identified by the `git.push`/`git.push_refused` event that records `fallback_dial: true`.
  - **Abort.** When the timeout (or the channel) ends a fetch, HallPass closes the upload-pack session; if the host
    does not end it within 2 s, the whole destination connection is closed too. The push is refused either way.
  - **Opt-in re-read.** Besides `git-read` and the repository patterns, the opt-in is re-read from the current role
    row: a profile that opted out after the push started gets `disabled`, nothing is fetched.
  - **Records after the destination ended.** `git.push` and `git.push_refused` are appended with a context that
    outlives the channel, so a refusal is recorded even if the destination closed during the fetch.
  - **Result `error` after termination.** If the channel is ended while bases are being resolved, the result is
    `error` and the checksum is not written.
- **Consequences:** thin pushes after a bitmap repack work unchanged for opted-in profiles with both `git-read` and
  `git-write` on hosts that support protocol v2 with `filter` and `shallow`. Such a push may cause one extra fetch
  under the profile, visible in the host's logs and in HallPass's push event. Write-only profiles and other hosts
  keep the `--no-thin` hint.

### ADR-0065 — Git LFS through the git gateway (security-relevant change)

- **Status:** **accepted** (2026-11-30, operator review) and **implemented** (2026-12-04: T0 for GitHub, T1 released in 0.8.1 (#23), T2 and T3, T4a and T4b, T5 including the external check; the Terraform provider, in a separate repository, and T7 (locks) stay future work). **Externally verified against GitHub** (a private disposable repository, git-lfs 3.8.0 through the gateway, write and read-only deploy keys: upload, download with the read-only key, refused upload, recorded events): [evidence/r18-lfs-github-2026-12-04.md](evidence/r18-lfs-github-2026-12-04.md). Other hosts, revocation mid-transfer and size limits on a hosted service were not run there (covered by the local reference-server tests). **Security-relevant
  change, flagged for operator review:** HallPass would carry Git LFS objects outside git packs (recorded as metadata only, like ADR-0047), hold
  short-lived LFS tokens the git host issues, and make HTTPS requests to URLs the host chooses. Design, threat
  analysis and task split: [security/git-lfs.md](security/git-lfs.md) (review item R-18).
- **Amends ADR-0047:** besides the three git services (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`), the
  gateway would also accept `git-lfs-transfer` from agents, refuse `git-lfs-authenticate` from them, and run
  `git-lfs-authenticate` on the git host itself with the profile's credential (upstream only, never relayed).
- **Context:** git-lfs 3.x on an SSH remote runs `git-lfs-transfer <path> <operation>`, then
  `git-lfs-authenticate <path> <operation>`. The gateway recognizes only `git-upload-pack`, `git-receive-pack` and
  `git-upload-archive`, so both reach the grammar and fail with exit 81 (`unexpected argument … after the server
  alias; use: exec git-lfs-transfer -- …`), confirmed on v0.7.4 and `main`; nothing reaches the host. LFS objects
  cannot be uploaded or downloaded; clones work with `GIT_LFS_SKIP_SMUDGE=1` and pushes that add no LFS object
  succeed. The API proxy is no workaround: the LFS endpoint host is not on API targets, the batch API is `POST` for
  both operations, and the proxy would replace the storage URLs' own authorization with the profile's long-lived
  token (the `*.blob.core.windows.net` problem).
- **Decision (accepted 2026-11-30):**
  - The gateway terminates the git-lfs **pure SSH protocol** (`git-lfs-transfer`) and acts as an LFS client towards
    the host. Profile choice, requests, approvals and grants are git's (ADR-0047, ADR-0062); `download` needs
    `git-read`, `upload` needs `git-write`, and the profile must opt in (`git.lfs.enabled`, **default off**).
  - Upstream, HallPass runs `git-lfs-authenticate` on the host with the profile's SSH credential and uses the
    host's batch API and storage URLs itself. The host-issued `href`, headers and URLs never reach the agent, logs or
    recordings; HallPass never attaches a stored credential to LFS requests. `git-lfs-authenticate` from agents is
    refused, never relayed.
  - URLs from the host: https and port 443 only, host names only, public-only egress guard, bounded redirects with the
    same checks, optional per-remote host list.
  - Objects are streamed with size and SHA-256 checks in both directions, per-object and per-channel limits, idle
    timeouts; the `locking` capability is not advertised in the first version. Limits have finite defaults
    (`max_bytes_per_channel` 10 GiB); the global `git.lfs.enabled` defaults to true, each profile's to false. Redirects
    drop host-issued headers on any host change and re-check `lfs.hosts` and the egress guard; the egress check runs on
    the resolved IP at dial time.
  - Recording: metadata (`git.lfs.batch`, `git.lfs.object` with operation, OID, size, bytes, result), not content.
  - Until it is implemented, the gateway answers both commands with a clear "Git LFS is not supported through this
    gateway yet" (exit 81, task T1).
- **Resolved (operator, 2026-11-30):** when a profile has not opted in, keep today's behaviour: exit 82, like an unknown
  repository, which reveals nothing. The specific "LFS not enabled for this profile" message (clearer for agents, but it
  tells them the repository exists and LFS is a possible capability) was not chosen.
- **T0 questions (answered, 2026-12-01; git-lfs.md "T0 findings"):** over the SSH protocol git-lfs 3.8.0 sends `transfer=ssh` and
  `hash-algo=sha256` (scripted SSH server); the batch check requires both. Against GitHub (disposable repository, write and
  read-only deploy keys): `git-lfs-transfer` is **not supported**, so the upstream path is `git-lfs-authenticate` + HTTPS, as
  decided; `git-lfs-authenticate` answers an `lfs.github.com` `href` with `RemoteAuth` and `Github-Deploy-Key` headers, valid
  599 s (download) / 21599 s (upload); storage is `github-cloud.s3.amazonaws.com` (upload, 900 s) and
  `github-cloud.githubusercontent.com` (download, 3600 s); deploy keys work and a read-only key is refused for `upload` by the host;
  the host checks OIDs (S3 rejects a mismatched body); no redirects on downloads. Design effects: token renewal and per-OID
  re-batching are on the normal path, `lfs.hosts` examples, and relaying to `git-lfs-transfer` hosts stays a later optimisation.
  HallPass's own size/SHA-256 check is kept. No requirement was relaxed.
- **Alternatives:** (a) `git-lfs-authenticate` answered with an HTTPS endpoint on HallPass and a short-lived token:
  a new agent-facing listener and a bearer secret the agent holds (rejected for the API proxy in ADR-0060);
  (c) LFS through API targets: needs a batch-body classifier for read/write, a credential-less pass-through for
  storage hosts, per-agent CA and proxy setup, and duplicates the git profile's repository rules. Not supporting LFS
  (today) leaves agents with pointer files only.
- **Consequences:** agents use plain git-lfs ≥ 3.0 with no configuration and no credential. HallPass can read LFS
  content in transit (as it can read packs) and holds host-issued LFS tokens for their lifetime. A write profile with
  LFS can consume host storage without pushing a ref; byte limits and per-object records bound and show it.
  Configuration as code gains the profile's `lfs` block; no API target changes.
- **T4a readings (2026-12-03; git-lfs.md "T4 notes"; no requirement relaxed):** a seventh result class `aborted` for
  transfers cut by the agent or by the session ending, so the record does not blame the host; a 504 from the backend is
  `timeout`; a new key `git.lfs.idle_timeout` (60 s, 5 s–1 h) for the agent-side idle timeout; the per-channel limit is
  checked before each transfer and answered with 413 (`limit`), with a hard cap at the limit plus one maximum object
  plus 2 MiB that ends the channel (exit 89); a session ending with a protocol error exits 1; with the global switch off
  the gateway keeps T1's exit-81 message. The opt-in is available through the REST API and inventory
  (T4b adds the web UI, Terraform and operator docs): a profile is off unless `git.lfs.enabled: true` is set explicitly, and agents of
  every profile without it get exit 82 instead of T1's message unless `git.lfs.enabled` is false. The enforcer ends live
  channels on grant, key, credential, lockdown and expiry, not on role edits (as for every git channel). A per-channel cap on batch
  commands (`git.lfs.max_batches_per_channel`, default 64, profile may only lower it) answers further batches with 429. The new events are not
  published to Pulse yet.
- **T5 readings (2026-12-04; git-lfs.md "T4/T5 note" and the evidence file; no requirement relaxed):** the external check found that GitHub rejects a quoted path in `git-lfs-authenticate` (`invalid repository`). The upstream command is therefore sent with a bare path built only by `authCommand` (`internal/gitproto/lfs/upstream/auth.go`), which refuses, instead of escaping, any path outside `^/?[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`, any `..`, any segment that is `.` or starts with `-`, and any operation other than `download` or `upload`; the path is also validated by `gitproto.SplitPath` at parse time and in `upstream.New` (fixed in #43). `git-upload-pack` and `git-receive-pack` upstream still quote. The check also showed that git-lfs defaults to 8 concurrent transfers, each a `git-lfs-transfer` channel next to the push's `git-receive-pack` channel, while the role default `max_concurrent_per_agent` is 2: the extra channels are refused with `concurrency limit reached for this role` (the limit working as designed). Agents set `git config lfs.concurrenttransfers 1`, or operators raise `max_concurrent_per_agent` for roles that use LFS (documented in the operator and agent docs).

### ADR-0066 — HP-DB-004 test guard discounts measured process stalls (security-relevant change)

- **Status:** accepted (operator decision 2026-12-04, option A from the PR #41 review).
- **Context:** the HP-DB-004 guard in `internal/store/storetest` failed any write transaction slower than
  `MaxTxDuration` (100 ms), measured by wall clock. On shared CI runners the whole test process is sometimes not
  scheduled for tens or hundreds of milliseconds (CPU steal, a frozen VM), so correct transactions failed the build.
  A first attempt excused a transaction when one stall gap was at least half the budget; the review found that too
  lenient, since a transaction that really ran long was excused by a single moderate gap.
- **Decision:** a heartbeat goroutine ticks every 5 ms and records every gap between ticks that is a *stall*: at
  least `heartbeatMin` = 50 ms long **and** during which the process used less than 10 % of the gap as CPU time
  (`getrusage(RUSAGE_SELF)`, user+sys, read at every tick). When a write transaction finishes, the guard computes
  `effective = duration − Σ (parts of recorded stalls that overlap the transaction)` and fails the test when
  `effective > MaxTxDuration`. Stalls are clipped to the transaction's window and summed once (they never overlap);
  a stall still in progress when the transaction ends counts up to that moment, under the same CPU test. Gaps
  shorter than 50 ms are ordinary jitter and are never subtracted. A gap never excuses a transaction by itself: only
  the overlapping time is subtracted.
- **CPU cross-check and threshold:** a frozen or descheduled process (CPU steal, a paused VM, SIGSTOP) is given about
  0 % of a CPU, while a process that is running, even one starving its own heartbeat (oversubscription: many busy
  goroutines, or `GOMAXPROCS=1` and a long non-preemptible section), uses about 100 % or more of the gap. The
  threshold of 10 % sits far from both ends and tolerates the coarse, scheduler-tick CPU accounting of some kernels.
  On platforms without `getrusage` (not Linux, macOS or the BSDs) no stall is counted, so the guard is strict
  (the pre-ADR behaviour). The reviewer's repro (about 600 ms in the transaction, 32 spinning goroutines,
  `GOMAXPROCS=2`) therefore fails the guard.
- **Security-relevant change:** this relaxes a test guard for a stated requirement (HP-DB-004), so a transaction may
  now wall-clock longer than 100 ms in a test if the heartbeat shows the process was descheduled for the excess.
  Unchanged: the budget (100 ms; GOAL.md HP-DB-004), the `txscope` static analyzer (no network I/O, approval waits,
  SSH traffic or fsyncs inside a transaction), and all production code. `storetest` is test-only.
- **Existing override, recorded here (it had no entry):** `HP_TEST_TX_MAX` overrides `MaxTxDuration`. The race CI
  job and the release workflow set `HP_TEST_TX_MAX=500ms` because the race detector slows SQLite transactions
  several-fold on shared runners; the 100 ms guard is still enforced by the non-race coverage run. The heartbeat
  discount applies on top of whichever budget is in effect.
- **Limitations (remaining):** (1) measurement granularity: a gap is seen at the tick granularity (5 ms) and only
  counted from 50 ms, so shorter stalls stay charged to the transaction and the discount can be off by about one
  tick; (2) the CPU test is process-wide, so it cannot tell
  the transaction's own CPU from anyone else's. Within a counted gap up to 10 % of the gap can be the transaction's own
  work, and the whole gap is still subtracted. A transaction can therefore hide up to about 10 % of a counted gap as
  its own work, and only when the process is starved below 10 % duty (for example an external SIGSTOP/SIGCONT cycle
  at about 6 % duty); in any normal run a regression is still caught; (3) a process starved by other *processes* shows little CPU and is excused, which is the intended case;
  (4) the guard sees only stalls of the whole process,
  not per-transaction I/O waits, which still count against the budget; (5) the observer reads the clock after the
  commit, so time between commit and that read is charged to the transaction (theoretical; microseconds).
  The earlier limitation "single-P starvation under-reports slowness" is closed by the CPU cross-check.
- **Tests:** a long busy-loop transaction with a short overlapping stall still fails; a short transaction with a
  long simulated stall passes; a real SIGSTOP stall passes; the oversubscription repro fails; unit tests for gap
  clipping, a gap before the transaction, an in-progress gap and the CPU rule; `heartbeat.tick` (the body of the
  live ticker) is unit-tested with a fake clock and fake CPU readings, including the 10 % boundary (just under and
  just over); stable with
  `GOMAXPROCS=1 -race -count=50` (oversubscription test `-count=20`). Mutation checks: excusing on any gap, dropping
  the in-progress branch, widening the window, subtracting the stall twice, and dropping the CPU test at the `isStall` level each make a test fail; at the ticker level, passing CPU 0 instead
  of the CPU delta to `record` and a `stallCPUDivisor` of 1 or 2 are killed by the deterministic `tick` unit tests.

### ADR-0067 — Enforcer: re-check live channels when a role is edited (security-related)

- **Status:** **accepted 2026-12-04 (operator)** (implemented: T2a #50, T3 #53, T4 #54, T5 #56, and T6 (docs) in the change that adds this text; review item R-19; the operator accepted it with the recommended answers to the open questions below). Revised after the
  [design review](https://github.com/aurimasniekis/go-hallpass/pull/49#pullrequestreview-6187427940) (B1–B5), and
  again after the [re-review](https://github.com/aurimasniekis/go-hallpass/pull/49#pullrequestreview-6187527878) (N1:
  the bound with several roles queued; monotonic tombstones; tunnel termination; host identity; R-19 (d)).
  **Security-related:** it closes an enforcement gap, so it only tightens behaviour and relaxes no requirement. It
  is not a "security-relevant change" in the sense of AGENTS.md. Found by the
  [PR #31 security review](https://github.com/aurimasniekis/go-hallpass/pull/31#pullrequestreview-6175315957).
- **Context:**
  - The enforcer (`internal/access/enforcer.go`, ADR-0018, HP-GRT-008) ends live channels when a grant ends, a key or a
    login credential is revoked, lockdown starts or the time-authoritative expiry passes. It learns about these
    through in-process events (`grant.updated`, `agent_key.revoked`, `credential.changed`, `lockdown`), a 1 s ticker
    and a database reconciliation of rows changed since a cursor (the safety net for dropped events). All of this runs
    in one goroutine (`Enforcer.Run`). Policy changes reach it only through grants: `ReconcilePolicy` revokes grants
    that are no longer requestable (a disabled or deleted role, a rule that no longer allows the agent) and clamps
    grants to a shorter `max_duration`.
  - **A role edit that keeps the role requestable reaches no live SSH channel.** `inventory.UpdateRole` (used by the
    REST API `PUT /roles/{id}`, the web console and the Terraform provider, which all go through the API) bumps the
    role's `version` (on every save, even an identical one) and the policy version, and publishes `inventory.changed`
    keyed by the server. Nothing re-checks live channels against the new role row. Removing `git-read` or
    `git-write`, narrowing the repository patterns, turning `git.lfs` off, removing `shell`, `exec`, `pty` or
    `file-transfer`, tightening push rules or changing the remote user therefore only affects new channels. A live
    git fetch, push or LFS transfer or a shell keeps running under the old role until it ends by itself or its grant
    ends. Grants snapshot their capabilities, so the grant stays active too. New channels are refused because
    `checkChannel` requires the capability in both the grant snapshot and the current role.
  - **API tunnels are already checked per request.** `apiproxy` (`tunnel.go` `candidates()`) re-reads every profile
    (the `api` capability and `role.API.Compile()`) for each request, cached for `candidateTTL` = 2 s, and loads the
    profile's credential for each request. Removing `api`, narrowing the API rules or rotating the credential
    therefore reaches new requests within 2 s. Only requests already in flight run under the old rules.
  - **Related open-time gap.** `sshfront` picks the git access profile and compiles its repository patterns, push
    rules and LFS limits from a role read **before** `obtainGrant`, which can wait for an approval for minutes.
    `RegisterChannel`'s `checkChannel` then re-reads the role for the capability and the LFS opt-in, but not for the
    repository patterns, and the push rules and LFS limits used by the channel are the earlier ones. `RevalidateGit`
    (ADR-0064) re-reads the patterns, but only for the thin-push base fetch. This gap is fixed separately (T2a below).
  - **Settings outside the role row.** Some settings a live channel uses are server- or credential-level: the LFS host
    allow-list (`servers.git_remote_json`, copied into the LFS operation at open), the API hosts
    (`servers.api_hosts_json`, the tunnel's host is fixed at `CONNECT`), the server address and port, host identity
    (host CA, retired host keys) and API credentials. They are not keyed by role (item 12).
  - HallPass runs as one active instance per data directory (ADR-0001, `flock`). The event bus is in-process, and
    every security consumer also reconciles from the database (`internal/eventbus`).
  - GOAL.md HP-DB-004: no transaction is held across network I/O, and tests fail if a transaction exceeds 100 ms.
    The requirement covers every transaction, not only writes.
- **Decision:**
  1. **One check, at open and live.** `checkChannel` becomes the complete per-channel check, so that `RegisterChannel`,
     `RevalidateGit` and the live re-check run the same code. It gains what is checked elsewhere today:
     the repository pattern match (`role.Git.Compile()` on the current row; an unreadable rule set fails), and for
     `git-receive-pack` and `git-lfs-transfer` channels the compiled push rules and LFS limits returned with the
     role. `ChannelReg.Role` (the row read in the registering transaction) becomes the only source of the push rules
     and LFS limits a channel runs under. This open-time part is **T2a**, split out as its own change, merged in #50. The live
     entry point (`RecheckLive`, item 7) calls the same function. `RevalidateGit` keeps only what is specific to it
     (the base-fetch capability and `thin_push_bases`). The concurrency limits and the storage reserve stay
     open-time only (HP-GRT-006; a full disk must not end live channels, HP-OPS-006 only refuses new activity).
  2. **What a live channel remembers.** `access.Live` gains `RoleID`, `RoleVersion` (the `server_roles.version`
     read at registration), the `RegisterInput` the channel was opened with (kind, PTY, git service, repository, LFS
     operation, subsystem, agent session, operator) and a `Settings` fingerprint of the role fields the running
     channel uses and **cannot adopt mid-channel**:
     | Channel | Admission re-checked (`checkChannel`) | Fingerprinted settings |
     |---|---|---|
     | shell, exec | `shell`/`exec`, `pty` if a PTY | `remote_user`, `recording_mode`, `record_input` |
     | SFTP / scp | `file-transfer` | `remote_user`, `recording_mode` |
     | git fetch, archive | `git-read`, repository patterns | `remote_user` |
     | git push | `git-write`, repository patterns | `remote_user`, push rules (`branches`, `protected_branches`, `tags`, `allow_delete`, `allow_force_push`) |
     | Git LFS | `git-read` (download) or `git-write` (upload), repository patterns, `git.lfs.enabled` | `remote_user`, `git.lfs` limits |
     | API tunnel channel | `api` | none (item 9: the rules apply per request) |
     | web terminal (ADR-0055) | as shell, with the console checks | as shell |
     Every channel also re-runs the rest of `checkChannel`: grant, lockdown, policy decision (disabled or deleted
     objects), agent key or operator, open session.
     **The fingerprint is canonical.** `inventory` computes it (SHA-256) over a fixed, versioned encoding of the
     **normalized, compiled** values for the channel kind, never over the stored JSON: pattern lists are
     de-duplicated and sorted (they are sets: `RefRules` and the repository patterns do not depend on order), an
     absent `git.lfs` encodes as `{enabled: false, max_object_bytes: 0, max_batches: 0}` and absent booleans as
     `false`, and the encoding has an explicit field order and a version prefix. Re-saving an identical role (which
     still bumps `version`) therefore yields the same fingerprint and ends nothing (tested in T3 and T5). A change of
     the encoding version would end channels across an upgrade only if HallPass kept live channels across a restart,
     which it does not.
     **`thin_push_bases` is not fingerprinted:** the base fetch calls `RevalidateGit`, which re-reads the role and
     checks `role.Git.ThinPushBases` at use (`internal/sshproxy/basefetch.go`), so turning it off already stops the
     next fetch.
  3. **Which role changes trigger a re-check.** Any committed change to a role row: `UpdateRole` (including its API
     rules, written in the same transaction), `SetRoleEnabled` and `DeleteRole`. Disable and delete already end
     grants through the disable hooks; the re-check is a second path. A channel is **ended** when the admission check
     fails or its settings fingerprint differs. A widening change to a fingerprinted setting (for example adding a
     branch pattern) also ends the channels that use it: with a canonical fingerprint only real changes count, and
     comparing pattern sets for "stricter" is error-prone (decided for R-19 (a)). Fields that are not in the
     table do not end live channels: names, description, labels and notes (labels change policy, which reaches grants
     through `ReconcilePolicy`), approval settings, durations (`max_duration` already clamps grants, and the clamp
     reaches the enforcer as a new expiry), `env_allow` (applied once when a session starts; operators who need a
     running shell gone terminate it, decided for R-19 (b)), `retention_class`, `thin_push_bases` (item 2) and
     the concurrency limits (lowering them refuses new channels; ending running ones to fit would pick victims
     arbitrarily, decided for R-19 (c)).
  4. **Notification path.** `UpdateRole`, `SetRoleEnabled` and `DeleteRole` publish a new `role.changed` event after
     commit (key: role ID, payload: the new version). The enforcer subscribes to it next to its current topics. The
     safety net is a fourth reconciliation cursor: `RolesChangedAfter(updated_at, id)`, paged with the same
     compound keyset, overlap and clock-step clamp as the grant cursor. Each role whose version is newer than the
     version the enforcer last handled is queued for a pass.
     **Lost events and a failing cursor.** The cursor covers dropped events. Like the existing grant, key and
     credential cursors, it is **not** fail-closed by itself: while the reconciliation query keeps failing (a broken
     reader), a role change whose event was also lost is not seen and its channels keep running. This is the same
     residual risk as for grants today; the enforcer logs every failure and `enforcer_reconcile_errors_total`
     (item 15) makes it alertable. A rule that ends all live channels after N failed reconciliation ticks would cover
     every trigger, not just roles, and is left to a separate decision.
  5. **Separate worker, the enforcer loop only enqueues.** `Enforcer.Run` stays the single goroutine for events and
     ticks and never does a role pass itself: grant revocations, lockdown and expiry must not wait behind database
     reads. On `role.changed`, or when the cursor finds a changed role, the loop records the role-version tombstone
     (items 6 and 8) and puts the role ID into a **coalescing queue** (a map keyed by role ID plus a wake-up channel of
     size 1). Each entry carries its **deadline**, fixed when the entry is created: the enqueue time on the enforcer's
     monotonic clock plus the pass budget (item 7). Merging a further change into an entry that is still waiting keeps
     the earlier deadline (the oldest unhandled change sets it). One worker goroutine (`rechecker`) takes role IDs from
     it, earliest deadline first, and after each wake-up **drains the queue until it is empty**, so a wake-up merged
     into the size-1 channel is never lost. At most one pass per role is in flight; further changes to a role while its
     pass runs create one new entry (with its own deadline) for a follow-up pass, which reads the newest version. The
     queue holds at most one waiting entry per role, so it cannot grow beyond the number of roles. A pass that ends a
     channel uses the same `terminateWhere`/`kill` path (idempotent) as the loop, under the enforcer mutex.
  6. **Finding the channels.** The enforcer keeps a `byRole` index next to `byID`. When the loop handles a change it
     takes the mutex, **records the role-version tombstone first**, and only then is the role queued.
     The tombstone is **monotonic**: `tombstone = max(current, new)`. `role.changed` is published after commit from
     the editing request's goroutine, so two concurrent edits can deliver v3 before v2; the late v2 neither lowers the
     tombstone nor matters, because the pass reads the current row anyway. Then the worker
     selects, under the same mutex, the live channels of the role whose `RoleVersion` is older than the tombstone's
     version, and copies them out. Because the tombstone is set before any selection, a `Register` that lands between
     the tombstone and the selection is either selected by the pass or caught by `Register`'s own check (item 8). The
     selection takes a `match` predicate, so a later trigger can select by agent and role or by server (item 12).
     Today agent-level policy changes reach channels through grant revocation, and this ADR does not change that.
  7. **How a pass runs (short read transactions, HP-DB-004).** `access.RecheckLive` runs on reader connections, never
     in the writer transaction, and in **short batched read transactions**, each well under the 100 ms limit:
     - *Step 1:* one read transaction loads `policy_state` (version, lockdown) and the role row (with its API rules),
       and computes the role's admission inputs and fingerprints. The policy snapshot is the engine's `Current` for
       that version (as `withPolicy` does).
     - *Step 2:* the selected channels are checked in batches of at most 64 per read transaction (grant, key or
       operator, session, policy decision). Each batch transaction first re-reads `policy_state` and compares it
       with the step 1 snapshot, like `withPolicy`'s `GetPolicyState` check, and also the role's `version`. If
       either moved, the pass restarts from step 1 with the new snapshot (another change is coming anyway).
     Reader transactions are named and timed like writer transactions, and T3's tests extend the HP-DB-004 guard to
     them. No transaction is held across a channel termination.
     After a pass, a channel that passed with an unchanged fingerprint gets `RoleVersion` set to **the version read
     in step 1**, not the version carried by the event, so a change committed after step 1 is never marked as
     handled. The update happens under the mutex, only for channels still in `byID`, and only **raises** the value
     (`RoleVersion = max(RoleVersion, step-1 version)`), so a slow pass can never mark a channel as older than a newer
     pass or `Register` already did.
     **Deadline (N1).** The pass budget is 2 s, but the deadline is the queue entry's (item 5), **anchored to when the
     change was enqueued**, not to when the pass starts. A pass, including its restarts, stops at that deadline and ends
     the channels it has not checked with `detail: check_failed` (fail closed). If the deadline has already passed
     when the worker takes the entry (other roles' passes ran first), the worker ends the role's selected channels at
     once without reading the database. So with k roles edited at once (a Terraform apply) against a slow reader, the
     last role's channels still end within the bound, regardless of k.
     *Why anchoring and not a pool of workers:* a pool of p workers still misses the bound once k > p, needs a size to
     tune, and puts p concurrent passes on the reader pool exactly when it is slow (which makes every pass slower).
     Anchoring keeps one worker, one reader connection for passes and a bound that does not depend on k. Its cost is
     that under a slow database a multi-role edit ends more channels (as `check_failed`) than a pool would; that fails
     closed and is already accepted under consequences. A pool can be added later without changing the deadline rule.
  8. **Race with channel open.** The enforcer keeps the latest version it knows of each changed role for 10 minutes
     (like the ended-grant and revoked-key tombstones). `Register` compares it with the channel's `RoleVersion`.
     If the role changed after `RegisterChannel` read it, `Register` runs the same check (`RecheckLive` for this one
     channel, outside the mutex, with a bound) before inserting the channel and refuses it with `ErrAccessEnded` if
     the check fails. After the check it compares the version again under the mutex, and on a further change it
     refuses rather than loop. The proxies register before the destination session starts, so no data flows under a
     role that changed before registration. An edit that commits after the channel is in `byID` is handled by the
     normal pass (item 6).
  9. **Channel kinds and transfers in progress.** All gateway-managed channels are in scope: shell, exec, SFTP/scp,
     git (`git-upload-pack`, `git-receive-pack`, `git-upload-archive`), Git LFS, API tunnel channels and web
     terminals. Other forwards, `forwarded-tcpip` and legacy scp are refused at open, and the thin-push base fetch
     rides its push channel. SSH channels end through their existing `Terminate`, exactly as for a revoked grant:
     - *git fetch/archive:* the destination session is closed, and the agent's git sees a truncated stream and fails.
       Nothing changes on the host.
     - *git push with a fast-forward check* (no `allow_force_push`, or a branch update that needs the proof): the push
       gate withholds the pack checksum until the proof (and any thin-push base fetch) is done, and writes the trailer
       only if the channel has no end reason. After termination the host gets a truncated pack and changes no ref.
     - *git push without a fast-forward check* (`allow_force_push`, or only creates and deletes): the pack is not
       withheld; it streams to the host as it arrives. A kill mid-stream truncates it and the host changes nothing,
       but a pack that already reached the host completely may still be applied. As for every revocation, HallPass
       guarantees that no further data flows, not that the host rolls back.
     - *Git LFS:* `onEnd` cancels the protocol server and the upstream requests. A partial upload is not completed
       (the storage request is cut before its declared length), and the object is recorded with the result `aborted`.
     - *API tunnels:* the tunnel is **not** fingerprinted and **not** killed for a role change.
       **Today a tunnel channel's `Live.Terminate` is `t.kill`**, which ends the whole tunnel. T4 therefore changes it
       explicitly to a **per-channel** terminate: cancel that channel's request context and close the channel, leaving
       the tunnel and its other channels running. This applies to every termination path, not only role passes, so a
       **behaviour change** follows: a grant that ends (or expires) now ends only the tunnel channel of that grant,
       and the tunnel's channels for other profiles and grants keep running. Triggers that affect the whole agent
       (a revoked key, lockdown, a disabled agent) still end every channel of the tunnel, each through its own
       terminate; a tunnel with no channel left keeps no access and opens a channel again only through a new grant
       check. The proxy's own `kill` (the tunnel's connection closes) is unchanged. The rules, the `api`
       capability and the credential already apply per request (`candidates()`, at most 2 s old). The re-check adds
       two things: on `role.changed` the enforcer drops the candidate cache of every tunnel with a channel of that
       role, so the next request uses the new role at once instead of within 2 s; and when the **admission** check of
       a tunnel channel fails (the profile lost `api`, the grant ended, lockdown), only that channel is ended
       (through the per-channel terminate above): its
       in-flight requests are cancelled (each request runs under a per-channel context) and the channel is closed
       with `role_changed`. The tunnel itself and the channels of other profiles on it keep running. A request that
       was admitted before an API rule change and is still running completes under the rules it was admitted with; a
       streamed response runs until it ends (the proxy has no overall request timeout, only the 5 min idle timeout).
       This is the per-request granularity of API rules and is documented; an operator who needs such a request gone
       terminates the tunnel. A response cut mid-body (the upstream failed or the channel ended) is aborted, which
       closes the tunnel's single HTTP/1.1 connection: the channels of the other profiles end with it, are recorded
       with the tunnel-level reason `response_aborted` (not `client_closed`), and the agent reconnects. A channel cut at the very moment the agent leaves can still be recorded either way.
       A body that ends cleanly after its request was cancelled counts as cut too: the transport acts on a
       cancellation asynchronously, and an upstream that ends its stream when it sees the cancellation can get a clean
       end through first, which would otherwise reach the agent as a complete response.
     - *shell, exec, SFTP:* SIGHUP and close (as today). A partially written remote file stays, as on revocation.
  10. **Bound.** Termination happens within **5 s** of the role change being committed (`EnforcementBound`,
      HP-GRT-008): through the event, at most the 2 s pass budget after the enqueue, which is at once; through a lost
      event, within one tick plus a reconciliation query, then at most 2 s after that enqueue. The deadline is anchored
      to the enqueue (item 7), so the bound holds however many roles are queued at once. Because passes run on their own worker, they add nothing to the
      bound of other triggers. The latency, measured from the role's `updated_at`, goes into the existing
      `enforcer_latency_seconds` histogram, and the tests assert the bound.
  11. **Reason shown and recorded.** A new end reason `role_changed` (`access.ReasonRoleChanged`, `metrics.EndRoleChanged`):
      - *agent:* the usual notice `access ended (role_changed)` and gateway exit code 87. The agent is not told which
        check failed: the reason stays generic (like exit 82 for a repository that is not covered). The description
        of exit 87 in `internal/sshfront/grammar/errors.go` ("Grant expired, revoked or disabled during or before
        activity.") gains "or its access profile changed" (T4), and the agent docs follow (T6). An ended API tunnel
        channel answers its cancelled requests with the proxy's usual "access ended" response.
      - *timeline:* `channel.exited` with `reason: role_changed` and a classified `detail` from a fixed set:
        `capability_removed`, `repository_not_covered`, `lfs_disabled`, `settings_changed`, `access_ended` (another
        part of `checkChannel` failed) and `check_failed` (fail closed). It also records the role version read by
        the pass.
      - *audit:* `activity.terminated` (the action an operator's termination already uses), actor `system`, target
        the channel, details `{reason, detail, role_id, role_version}`. The role edit itself stays audited as
        `role.updated`.
      - *Pulse:* both reach Pulse through the existing outbox (every audit event, and timeline lifecycle events,
        ADR-0057). No new subject is needed.
  12. **Server- and credential-level settings: out of scope, with residual risk.** This ADR keys re-checks by role.
      Server-level edits do not start a pass. Per setting:
      - *Server disable or delete:* already ends grants through the disable hooks (HP-SRV-008), and the enforcer ends
        their channels. Covered.
      - *API credential rotation:* the credential is loaded per request. Covered within one request.
      - *API hosts* (`servers.api_hosts_json`): a tunnel's host is fixed at `CONNECT`, and `candidates()` re-resolves
        the server but does not re-check that it still covers that host, and API rules with empty `hosts` match any
        host. **Residual today:** after a host is removed, an open tunnel keeps sending the profile's credential to it
        until the tunnel closes (low severity: it needs a tunnel that was legitimately open and grants nothing beyond
        what was allowed at `CONNECT`). **Decided fix (R-19 (d), in T4):** `candidates()` re-reads the server
        (`Inventory.GetServer`) and applies the **same predicate as `target()`** (`Kind == api`, `Enabled`,
        `API.Covers(host)`), shared as one function, and refuses the request when it fails. A server edit publishes no
        `role.changed`, so this reaches new requests within `candidateTTL` (2 s), not at once.
      - *LFS host allow-list* (`servers.git_remote_json`): copied into the LFS operation at open. **Residual:** a
        running LFS channel may keep using a removed storage host for the rest of the channel (bounded by the
        channel's batch limit and lifetime). **Optional fix (in T4):** `runLFS` re-reads the server's LFS host list
        before each batch request instead of using the copy taken at open, and refuses the batch when the server is
        gone, disabled or no longer lists the host. That closes this residual for new batches without a server-keyed
        trigger; a transfer already in progress finishes.
      - *Server address/port and host identity* (host CA, retired host keys): they matter when the destination
        session is set up. A live session is already connected and verified, and routine rotation does not make it
        unsafe. **Residual:** an operator who retires a host key **because it is compromised** may want sessions that
        were set up with it gone; HallPass does not end them on that edit. Operators terminate such sessions (or start
        lockdown); this is documented (T6).
      A server-keyed trigger (`server.changed`, the same worker and pass with a `match` predicate by server ID and a
      server-level fingerprint for LFS and API hosts) fits this design without changes to items 5–7. It is
      **deferred** (R-19 (d)): the per-request API host check and the per-batch LFS host re-read cover the two
      host residuals more cheaply. The residual risks are recorded in THREAT_MODEL (T6).
  13. **Failure modes (fail closed).** An error during a pass triggered by a known change (a reader error, a role row
      that cannot be read or whose rules do not compile, a fingerprint that cannot be computed, the pass deadline)
      ends the affected channels with `detail: check_failed`. A full queue cannot occur (item 5). The enforcer never
      extends anything. With no live channels for the role, a pass costs one indexed in-memory lookup and no query.
      A failing reconciliation query is **not** fail-closed (item 4). Under a slow database (pass deadline), even a
      cosmetic edit can end all of a role's channels; that is accepted because role edits are rare operator actions
      (consequences).
  14. **Multi-instance / HA.** Not applicable: one active instance per data directory (ADR-0001). A restore or cold
      standby starts with no live channels (`ReconcileStartup` interrupts earlier boots' channels). If HallPass ever
      runs several instances, the database cursor (item 4) is already the cross-process path, and the in-process event
      only lowers the latency.
  15. **Metrics.** `enforcer_terminations_total{reason="role_changed"}`, the existing latency histogram, and new
      `enforcer_role_rechecks_total{trigger="event|reconcile|register", result="pass|ended|error"}`,
      `enforcer_role_recheck_duration_seconds`, `enforcer_role_recheck_queue` (gauge, roles waiting) and
      `enforcer_reconcile_errors_total` (all cursors). The labels are bounded enums and carry no IDs.
- **Alternatives:**
  - *End every live channel of an edited role:* simple, but any cosmetic edit (a description) or an identical
    re-save would end running work. Rejected.
  - *Revoke the grant when its capability snapshot no longer matches the role:* reuses the grant path, but repository
    patterns, LFS and push rules are not in the grant, and it ends access the agent may still have. Rejected. Narrowing
    grant snapshots on role edits could be a separate decision.
  - *Re-check every live channel on every `policy.changed`:* simpler selection, but every policy change (a label,
    any server) would cost a full sweep. Keying by role covers everything in the role row; server-level settings are
    item 12.
  - *Run the pass inside `Enforcer.Run`:* no new goroutine, but reader I/O would delay grant revocations, lockdown and
    expiry (head-of-line blocking). Rejected for the worker (item 5).
  - *One read transaction per pass:* simplest consistency, but it can run longer than HP-DB-004's 100 ms with many
    channels and holds back WAL checkpoints. Rejected for short batched transactions with a version check (item 7).
  - *Fingerprint API rules and kill the tunnel:* the rules already apply per request, and `tunnel.kill` also ends
    the channels of other profiles on the tunnel. Rejected (item 9).
  - *Apply new settings to live channels instead of ending them* (for example swap push rules mid-push): rules are
    compiled into running state at several points (push gate, LFS server). Ending is simpler and fail-closed.
  - *Compare old and new settings for "stricter" and end only on narrowing:* fewer interruptions, but subtle and
    error-prone for pattern sets. Rejected in favour of the canonical fingerprint.
- **Effect on the contract:** HP-GRT-008 and G-4 gain "role edits that remove or change what a live channel uses" next to
  expiry, revocation, disablement and lockdown. This needs a GOAL.md wording change (the requirement ID stays) once the
  decision is accepted. HP-SSH-025 is met more fully at open (item 1, T2a). HP-DB-004 is met (item 7). No requirement
  is relaxed.
- **Consequences:** a role edit that removes or changes what a live SSH channel uses ends that channel within 5 s with
  `role_changed`; an identical re-save or a cosmetic edit ends nothing. Agents retry and get the new behaviour (often
  exit 82 or an approval prompt). API tunnels keep running and apply the new rules to the next request at once. Under a
  slow database a pass that misses its deadline ends the role's unchecked channels, even for a cosmetic edit, and with
  several roles edited at once (a Terraform apply) later roles' channels may be ended unchecked to keep the bound. Operators
  should edit git profiles while no push is running if they want to avoid interruptions. THREAT_MODEL T-27, T-28 and
  T-29 and docs/security-guarantees.md lose "role edits affect new channels only" and gain the residual risks of
  item 4 (failing reconciliation) and item 12 (server-level settings).
- **Open questions (R-19), decided 2026-12-04 by the operator with the recommended answers (a yes, b no, c no, d yes):**
  - (a) End channels on a widening change to fingerprinted settings? **Decided: yes**, given the canonical
    fingerprint and the identical-save test.
  - (b) Should `env_allow` changes end live shell and exec channels? **Decided: no**; `env_allow` applies when a
    session starts, and this is documented.
  - (c) Should lowering `max_concurrent` end channels above the new limit? **Decided: no.** Lowering `max_concurrent` ends nothing.
  - (d) Add the server-keyed trigger of item 12 (LFS and API hosts), or at least the per-request API host check?
    **Decided: yes:** the per-request API host check now (in T4, the predicate shared with `target()`), plus an optional
    per-batch LFS host re-read in `runLFS` (in T4); the `server.changed` trigger is deferred.
  The operator decided on 2026-12-04. Implemented: T2a #50, T3 #53, T4 #54, T5 #56, T6 (docs) in the change that adds this text.
- **Task split** (tiers: **hard** = security-critical core, separate security review before merge;
  **medium** = wiring with tests; **easy** = docs). **Risky** parts are marked.
  - **T1 (design, this ADR)** — docs only.
  - **T2a (hard, risky): the open-time repository and push/LFS rule check** — **merged in #50.**
    `checkChannel` matches the repository; the `sshproxy` push gate and `runLFS` use rules compiled from
    `reg.Role`; tests for a profile narrowed during an approval wait. Closes the open-time gap on its own.
  - **T3 (hard, risky core): live re-check and enforcer.** `RecheckLive` (the same check as `RegisterChannel` in
    short batched read transactions with the policy- and role-version check, and the failure classification) and the
    canonical settings fingerprint in `inventory` (folded in from the former T2). In the enforcer: `Live` fields
    (`RoleID`, `RoleVersion`, `Input`, `Settings`), the `byRole` index, role-version tombstones recorded under the
    mutex before selection, the `role.changed` subscription, the `RolesChangedAfter` cursor (sqlc query, compound
    keyset, overlap, clamp), the coalescing queue and the `rechecker` worker, the pass with its deadline,
    `RoleVersion` from the version the pass read, fail-closed handling, the re-check in `Register`, the reason
    `role_changed` and metrics. Unit tests with a fake clock: every row of the table (admission and fingerprint),
    fingerprint normalization (reordered and duplicated patterns, absent vs default LFS and booleans: same hash; each
    real change: different hash), an identical re-save ends nothing, the event path, the lost-event path, the
    edit-during-open race (an edit between `RegisterChannel` and `Register`, and between tombstone and selection),
    coalescing (many edits, one follow-up pass; the worker drains the queue until empty), **out-of-order events** (v3
    delivered before v2: the tombstone stays at v3, and a slow pass never lowers a channel's `RoleVersion`),
    **several roles queued (N1):** k roles edited at once with a slow reader, every affected channel ended within 5 s
    of its change (late passes end unchecked channels as `check_failed`), a slow pass that does not delay a grant revocation or lockdown,
    a version move between batches (restart), errors that fail closed, the deadline, a page boundary of the cursor, a
    clock step, the HP-DB-004 guard on the reader transactions, and the bound (latency ≤ 5 s).
  - **T3 implementation notes (PR #53, accepted in review; none changes a decision of this ADR).** Five deviations
    from the text above: (1) `Enforcer.Register` takes a `ctx` (its re-check wait is bounded by the pass budget and
    by `ctx`); (2) the live re-check does not apply `MinRemainingToConnect`: expiry ends live channels, the margin
    is only for new ones; (3) `ReadTxNamed` reports to the test observer only, with no `store_tx_*` metrics: HP-DB-004
    is a test-time obligation and the guard now covers reader transactions; (4) the role cursor is independent of the
    grant cursor, so a failing grant cursor does not hide role changes (both feed `enforcer_reconcile_errors_total`);
    (5) the metrics enums moved from T4 into T3. T3 also adds migration 0035 (`role_updated_index`) for the cursor's
    keyset. The ADR status line is left to T6.
  - **T4 implementation notes (none changes a decision of this ADR).** (1) The candidate-cache drop is a new
    `Live.OnRoleChanged` hook that the enforcer calls, outside its mutex and after the tombstone, for the channels of
    the changed role; the tunnel registers `dropCandidates`, so the enforcer needs no knowledge of tunnels. (2) The
    `activity.terminated` audit events are written by the enforcer's worker right after a pass has terminated the
    channels, in write transactions of at most 64 events; a failure is logged and never delays or undoes a termination.
    (3) `sshproxy.Result` gains `Data` (`role_id`, `role_version`), copied into the channel's close record next to the
    classified `detail`. (4) `tunnel.kill` and the tunnel's end reason are gone: every end of a tunnel channel goes
    through the per-channel terminate, and `tunnel.channel` no longer holds the tunnel's lock across
    `Enforcer.Register`. (5) An API profile cannot lose its `api` capability through an edit (an API target only
    allows that capability), so a role-driven end of a tunnel channel happens through a disable or delete (which
    race the grant end) or an admission failure; the tests drive it with a direct database change. (6) The per-batch LFS
    host re-read replaces the client's URL policy for the following requests (`Client.SetHosts`); a request already in
    flight keeps checking the URLs it already holds against the list it started with, but a request that redials or
    follows a redirect uses the new list. (7) No app wiring was needed beyond what T3 added: the enforcer already
    runs from the app, and the proxies reach it through `Live`.
  - **T4 (medium): call sites and wiring.** Publish `role.changed` from `UpdateRole`, `SetRoleEnabled` and
    `DeleteRole`. Fill the new `Live` fields in `sshproxy` (`proxy.go`, `lfs.go`) and web terminals. In
    `apiproxy` (**risky part**): a per-channel request context so one channel's in-flight requests can be cancelled
    without killing the tunnel, **the tunnel channel's `Live.Terminate` switched from `t.kill` to that per-channel
    terminate** (item 9; a grant end then stops killing other profiles' channels on the tunnel, a behaviour change
    with its own test), the candidate-cache drop on `role.changed`, and (R-19 (d)) the per-request API host check
    with the `Kind`/`Enabled`/`API.Covers` predicate shared with `target()`. In `sshproxy` (optional, R-19 (d)):
    the per-batch LFS host re-read in `runLFS`. Add the `activity.terminated` audit and the timeline `detail`, the exit-87
    description, the metrics enums and the app wiring. Tests: an audit, timeline and Pulse outbox record for an ended
    channel, the agent notice with exit 87, an API tunnel with two profiles where only the changed one's channel
    ends, a grant end on such a tunnel that ends only its own channel, a removed API host refused on the next request
    within 2 s, and (if done) a removed LFS host refused on the next batch.
  - **T5 (hard, tests): end-to-end.** In `internal/app`: a live git fetch and a push in progress (checksum withheld)
    ended by removing `git-read`/`git-write` through the REST API, with no ref changed on the host; a narrowed
    repository pattern; `git.lfs` turned off during an LFS upload; an API tunnel channel whose profile loses `api`
    (in-flight request cancelled, the tunnel's other profile keeps working); a shell whose role loses `shell`; a
    cosmetic edit that ends nothing; **an identical re-save of the role (same JSON through the API) that ends
    nothing**; **a server-level edit** (an LFS or API host removed) that behaves as item 12 documents, pinned so that a
    later server-keyed trigger changes it deliberately, and a server disable that ends the channel through its grant;
    and a role edit during channel open. Each asserts the 5 s bound, exit 87 and the recorded reason where a channel
    ends. Fault test in `test/fault`: dropped events (bus full) still end within the bound.
  - **T6 (easy): docs.** THREAT_MODEL (T-27, T-28, T-29 residual risks, including item 4 and item 12, and a note under
    the enforcement mitigation), docs/security-guarantees.md, GOAL.md HP-GRT-008/G-4 wording (after acceptance), the
    operator docs on roles and access profiles (what an edit does to running work; `env_allow` applies at session
    start), the agent docs for exit 87, TEST_STRATEGY.md, CHANGELOG (Security/Changed), and this ADR's status and R-19.
  - Order: T2a (in progress) → T3 → T4 → T5 → T6. T3 and T4 can be developed in parallel against an agreed
    `RecheckLive` and `Live` signature.

### ADR-0068 — HP-DB-004 test guard also discounts COMMIT wall time (security-relevant change)

- **Status:** accepted (2026-12-04, operator sign-off; same class of change as ADR-0066). **Security-relevant change.**
- **Context:** on GitHub runners two budgets failed with write transactions over their limit, with 0 s of stall
  discounted (keyring, recording, opauth, access.register_channel, inventory.create_role, access.decide). The 100 ms
  non-race coverage run failed with transactions of 111 ms and up. The race job (`HP_TEST_TX_MAX=500ms`) failed with
  transactions above its 500 ms budget, up to 704 ms (a failure has to exceed the budget, so its range is 500 ms to
  704 ms). The process was running, so ADR-0066's CPU-stall discount does not apply. The time was spent in `Commit`
  (WAL frame writing, fsync and scheduling delay on the runner's disk), which the transaction callback does not control.
- **Decision:** the store measures the wall time of the final `COMMIT` call of each write transaction, which covers WAL
  frame writing, fsync and scheduling delay, and reports it to a new
  optional `Options.TxTimedObserver` (read transactions report 0). The guard now fails a transaction when
  `duration − process stall − COMMIT time > MaxTxDuration`; the discounted COMMIT time is capped so that the two
  discounts never exceed the duration, and the failure message lists both. Everything else is still charged: the
  callback, `BEGIN IMMEDIATE` lock acquisition, busy retries and their backoff.
- **Why this option:** a separate larger CI budget would also hide a real 600 ms hold; report-only would stop
  catching anything. Discounting only COMMIT keeps the guard sensitive to what HP-DB-004 is about (a lock held across
  network I/O, an approval wait or a sleep, all of which happen before COMMIT), and removes exactly the host-dependent
  part. Unchanged: the budgets (100 ms; 500 ms in the race job), the `txscope` analyzer, GOAL.md HP-DB-004 text.
- **Security-relevant change:** a transaction may now wall-clock longer than the budget in a test when the excess was
  spent in COMMIT (WAL writes, fsync or scheduling delay). Production behaviour changes only by one added `time.Now` pair around `Commit` and an unused-by-default
  observer hook. **Limitation:** a regression that makes COMMIT itself slow (for example a huge write set) is no longer
  caught by this guard; the `store.tx` duration metric still records it, and HP-DB-004's "no fsync inside a
  transaction" rule is enforced statically by txscope.
- **Tests:** a transaction held across a sleep still fails; `effective` unit cases (slow COMMIT only passes, slow
  before COMMIT fails, stall plus commit, cap, negative); the store reports a positive COMMIT time for writes and 0 for
  named reads.

### ADR-0069 — Live reload of the egress configuration (security-related)

- **Status:** **accepted** (operator decision 2026-12-05: "Recommended for all five", the five design questions
  (a)–(e) of the proposal, recorded as decisions below). Implementation: T1 (swappable guard in `internal/egress`: atomic policy, `Replace`,
  `Snapshot`, post-connect re-check, tracked connections with `Sweep`, `Diff`; the public LFS and API guards are
  built with tracking), T2 (`config.LoadReload`), T3 (`App.Reload`, `SIGHUP`, audit, metrics, status file), T4 (`access.Live.Upstream`, the upstream check in `Enforcer.Register` under the enforcer mutex, the enforcer sweep with end reason `egress_changed`, the reload's HTTP step and the count of denied servers), T5 (`GET /system/egress` from the running guards plus the reload state, and the console's egress card) and T6 (`hallpass reload`, `ExecReload=`, container
  equivalent) are implemented and unit-tested (T4 also with deterministic interleaving and end-to-end tests; none externally verified; T6 implemented; `systemd-analyze verify` on the unit was checked
  locally only and is not in CI, so it stays open); T7 (this change: the operator docs, threat model, CHANGELOG and statuses) is implemented too. All seven tasks are implemented and tested; none is externally verified. Open: `systemd-analyze verify` in CI (T6) and verification on a host. Revised after the
  design review of PR #65. Review item R-20. **Requirement:** HP-SRV-011 (GOAL.md; checklist in PLAN.md §21; tested locally, not externally verified). **Security-related:** reload lets the egress lists change without a
  restart. The lists still come only from the configuration file (and the `HALLPASS_*` environment the process
  started with), so this relaxes no requirement and is not a "security-relevant change" in the sense of AGENTS.md.
  ADR-0059 and THREAT_MODEL T-19 hold unchanged (§5 below).
- **Context:**
  - The egress guards are built once in `app.New` (`internal/app/app.go`): `egress.New` for
    `egress.allow_cidrs`/`allow_special_cidrs` (`a.Guard`, shared by `inventory` for save-time checks and host-key
    scans, `credentials` for probes and login-key installs, and `sshproxy` for destination dials and thin-push base
    fetches, both through `destssh.Dial`), and `egress.NewPublic` for `git.lfs.*` (`a.lfsGuard`, always built, used
    by each LFS channel's upstream HTTP client, created per channel after `Enforcer.Register`) and `api_proxy.*`
    (`apiGuard`, a local variable in `app.New` that exists only when `api_proxy.enabled` is true, used by the API
    proxy's pooled `http.Transport`: HTTP/2, 90 s idle connections). `credentials.Options.SourceAddresses` holds
    `egress.source_addresses` (suggested `from=` lines and the `source-address` critical option of issued
    certificates). `httpapi` holds startup copies of the three `egress.*` lists for `GET /api/v1/system/egress`.
    Every holder keeps the `*Guard` pointer, so a policy swap inside the guard reaches all of them without rewiring.
  - **Out of scope:** dialers that do not use the egress guard are not affected by a reload. OIDC discovery and the
    remote-backup S3 client have their own `allow_private_network` settings; the Slack and Telegram notifiers and the
    event collector/shipper use plain HTTP clients. None of them reads `egress.*`.
  - Changing any of the egress lists needs a restart today, which ends every live session (graceful drain, then
    `TerminateAll("shutdown")`). The node's configuration management (Ansible with a systemd unit) asked how it would
    apply an egress change without that.
  - `hallpass serve` handles `SIGINT`/`SIGTERM` only. An unhandled `SIGHUP` makes a Go program exit, so today a
    `SIGHUP` stops the gateway. The shipped unit is `Type=simple` with `Restart=on-failure`, and systemd counts
    death by `SIGHUP`, `SIGINT`, `SIGTERM` or `SIGPIPE` as a clean exit (systemd.service(5), `Restart=`), so
    **the gateway stays down** until someone starts it again.
  - ADR-0059: the egress list stays in the configuration file and is never managed through the API, because it is
    the guard against a compromised administrator session or token aiming a server at internal or metadata addresses
    (T-19). The shipped unit installs the file `root:hallpass 0640`: the service user can read it but not write it.
  - `config.Load(path, environ)` already decodes strictly (unknown keys rejected), applies `HALLPASS_*` overrides and
    validates the whole configuration. `hallpass config check` runs it without starting the gateway. It validates;
    it does not compare the file with the running configuration, so it **cannot tell whether a change needs a restart**.
  - `net.Dialer.Control` runs after the socket is created and **before** `connect()`. A check there cannot see a
    policy change that lands while the connection is being established.
- **Operator decisions (2026-12-05, "Recommended for all five"):**
  - (a) When a reload narrows a list, **live SSH channels whose destination is now denied are ended** through the
    enforcer, with the end reason `egress_changed` (as ADR-0067 does for role edits). Pooled HTTP connections are
    closed as well (§3).
  - (b) A file that changes any restart-only key is **rejected as a whole**; nothing is applied.
  - (c) The `git.lfs.*` and `api_proxy.*` allow lists **are reloadable in v1**.
  - (d) **No API trigger endpoint in v1.** A later one needs its own ADR, under the constraints in §5.
  - (e) **`SIGHUP` reloads** the configuration instead of stopping the gateway.
- **Decision:**
  1. **Triggers.**
     - **`SIGHUP`** is the one in-process trigger (decision e). `serve` subscribes to it at its very top, before
       `config.Load` and `app.New` (`main.go` catches only `SIGINT`/`SIGTERM` today), so an early signal neither
       kills the process nor gets lost. The signal channel has a buffer of one, so signals that arrive
       during a reload collapse into one more reload after it.
       - **During startup** (`Type=simple` lets systemd send a reload while `app.New` still runs migrations), the
         signal stays buffered and is handled once the gateway is serving. A `hallpass reload` waiting on it may time
         out first and exits 4; the reload still runs afterwards. **Without `--pid`** the CLI signals the lock holder
         only when `reload-status.json` exists and names the holder's PID (restore, migrate, keys and backup hold the
         same lock, never write that file and die on SIGHUP), so a `hallpass reload` that arrives before the status
         file exists exits 4 and signals nothing. A server-side `read_error` (no file hash) counts as the answer for a
         newer attempt of this PID and exits 1.
       - **During shutdown** (after `SIGINT`/`SIGTERM`, while the gateway drains), a reload is refused: nothing is
         loaded and nothing is swapped into components that are shutting down. The attempt is recorded with the
         result `refused` (reason `shutting_down`), and the CLI exits 4.
     - **`hallpass reload`** (CLI) is the synchronous front end:
       1. It reads the file once, computes the **SHA-256 of those bytes** and validates them with the same code as the
          server. This pre-check is **advisory**: run from a root shell, the CLI has none of the unit's
          `Environment=` (`HALLPASS_*`), so it may validate differently or even find a different `data_dir`. The
          server's result is the authoritative one, and `systemctl reload hallpass` is the supported path on a host.
          A pre-check failure exits 1 without signalling.
       2. It finds the server's PID: `--pid` (what `ExecReload=` passes), else the data directory's lock file, and
          only while that lock is held, so a stale or reused PID is never signalled. flock has no query operation, so
          the CLI probes with `LOCK_NB` and releases at once. A `serve` starting in that window fails with
          `ErrLocked`; this is why the probe runs only when `--pid` is not given.
          **Process identity (lock-probe path only, Linux):** the server records in `reload-status.json`
          `pid_namespace` (the link target of `/proc/self/ns/pid`), `boot_id` (`/proc/sys/kernel/random/boot_id`) and
          `process_start_ticks` (field 22 of `/proc/self/stat`, raw kernel ticks), next to `process_started_at` (the
          derived wall-clock start, informational only). Before signalling the holder the CLI requires, in order:
          (a) a status file that carries `pid_namespace`, `boot_id` and `process_start_ticks`, else exit 4 with
          "predates the identity check; restart the server or use --pid" (an older server, or one that could not read
          `/proc`); (b) its own PID namespace equal to the recorded one, else exit 4 with "run hallpass reload inside
          the server's PID namespace/container"; (c) the current `boot_id` equal to the recorded one and the
          `/proc/<holder>/stat` start ticks equal to `process_start_ticks`, else exit 4. Any failure to read the
          CLI's own namespace, the boot ID or the holder's ticks also exits 4. Raw ticks plus boot ID are compared
          rather than a wall-clock start, because `btime` moves when the system clock is stepped. This closes a stale
          status file combined with PID reuse in a container, and a CLI on the host reading a container's data
          directory (the lock holder's PID there means nothing in the host namespace). Nothing is signalled in any of
          these cases. `--pid` is unchanged: it is the caller's explicit statement (systemd's `$MAINPID`,
          `docker exec ... --pid 1`). Without `/proc` (non-Linux builds) the CLI skips the check and the
          run-inside-the-container rule stays an operator obligation. A pidfd would remove the remaining
          check-then-signal window; it is not used (optional, not trivial across the supported kernels). This tightens
          a guard; it does not relax any requirement.
       3. It reads the reload status file (§4), notes the attempt counter `N` and the server PID in it, sends
          `SIGHUP` and waits (`--timeout`, default 30 s) for a **finished attempt newer than `N` whose
          `file_sha256` equals the hash it computed**. An attempt that loaded different bytes (the file changed
          again) does not count. A status file that names another PID, or a `running` state that never finishes
          (left behind by a crash), ends in a timeout, never a hang.
       4. It prints the result (key paths and error classes; values only with `--verbose`, §4) and exits:

          | Code | Meaning |
          |---|---|
          | 0 | applied, or unchanged |
          | 1 | rejected: the file is invalid (old configuration stays) |
          | 2 | usage error (the CLI's existing convention) |
          | 3 | rejected: **restart required** (restart-only keys changed; old configuration stays) |
          | 4 | no running server, refused during shutdown, timeout, or the status could not be read |

       - `hallpass reload --status` only reads the status file (no signal). It reports the last finished attempt only
         when that attempt's `file_sha256` equals the SHA-256 of the **current** config file and its PID is the
         running server's; otherwise (a stale `applied`, or a stale `3` left after a timeout, for an older file or an
         earlier process) it exits 4 and says that no attempt matches the current file. Configuration management uses
           it after a failed `systemctl reload`, because `systemctl` does
         not pass on the `ExecReload=` exit code. A `--check` that predicts a restart is not added: the CLI cannot see
         the running configuration without a new channel to the server, and the server's attempt answers it exactly.
     - **systemd:** the unit gains `ExecReload=/usr/local/bin/hallpass reload --pid $MAINPID`. It runs as
       `User=hallpass` in the same sandbox and with the same `Environment=` as the server, so `systemctl reload
       hallpass` waits for the result and fails when the reload is rejected or times out. systemd bounds
       `ExecReload=` by `TimeoutStartSec=` (120 s in the unit), and `Restart=on-failure` treats an operation timeout
       as a restart cause, so the CLI's `--timeout` (30 s) must stay well below it. `ExecReload=kill -HUP $MAINPID`
       was rejected: it always succeeds, so a rejected reload would look applied. `Type=notify-reload` was rejected
       for v1: it needs sd_notify support HallPass does not have, and it cannot report a failure either.
     - **No file watch.** Configuration management writes files at its own moment (sometimes in several steps), and
       editors leave partial files. A watch would apply changes nobody asked to apply yet, and it adds a trigger
       with no clear actor. Reloading is an explicit act.
     - **No API endpoint in v1** (decision d). The node's configuration management works on the host, where
       `systemctl reload` is simpler and needs no token.
     - **Primary path for configuration management:** template the file with a validation step
       (`hallpass config check --config %s`), and notify a handler that runs `systemctl reload hallpass`. When that
       fails, the handler runs `hallpass reload --status --config <path>` and, **on exit code 3 only**, runs
       `systemctl restart hallpass`; any other failure stops the play for a person to look at. The validation step
       cannot detect restart-only changes (Context), which is why the fallback keys on code 3.
  2. **Scope (v1).** Reloadable: `egress.allow_cidrs`, `egress.allow_special_cidrs`, `egress.source_addresses`,
     `git.lfs.allow_cidrs`, `git.lfs.allow_special_cidrs`, `api_proxy.allow_cidrs` and `api_proxy.allow_special_cidrs`
     (decision c). The LFS and API lists come along because they are built the same way (`egress.NewPublic`), they
     guard the same kind of outbound traffic, and leaving them restart-only would split one operator task in two.
     - `apiGuard` is stored on `App` (it is a local variable today). When `api_proxy.enabled` is false there is no
       API guard: `api_proxy.*` lists in a reload are still validated and reported in the diff, but there is nothing
       to swap.
     - `egress.source_addresses` affects certificates issued and `from=` lines suggested after the reload.
       Certificates already issued keep their old `source-address` until they expire, and `from=` lines already
       installed on destinations do not change.
     - Everything else is restart-only, including `ssh.dial_timeout` (stored in the guards), `api_proxy.enabled` and
       `git.lfs.enabled`, `ssh.ban.allow_cidrs`, listeners, mode, KEK source and data directory. **A reload whose file
       changes any restart-only key is rejected as a whole** (decision b): nothing is applied, the result names the
       changed keys (key paths only, never values), says that a restart is required, and the CLI exits 3. The keys
       are found by comparing the new effective configuration with the running one, after copying the reloadable keys
       over, on every leaf the existing `config` walker visits.
  3. **Semantics.**
     - **Validate everything first.** The reload reads the file the process started with **once**, hashes those bytes
       (`file_sha256`, §4) and decodes the same bytes with the environment the process started with. Then it checks
       for restart-only changes and builds every new policy. Any error leaves the running configuration untouched,
       and the failure is logged, audited, counted (§4), written to the status file and returned to the CLI. **Keeping
       the old configuration on an error also keeps a wider list when the rejected file would have narrowed it**,
       which is why the failure is loud: the CLI and `systemctl reload` fail,
       `hallpass_config_last_reload_successful` drops to 0 and the audit log records it.
     - **Environment overrides apply again.** `HALLPASS_EGRESS_*`, `HALLPASS_GIT_LFS_*` and `HALLPASS_API_PROXY_*`
       override the file on reload exactly as at startup. The process environment does not change after start, so a
       key set in the environment keeps that value whatever the file says. When the file changes such a key, the
       reload logs a warning that names the key and its environment variable, and reports the key as shadowed.
       Changing the environment itself needs a restart. Configuration management should keep egress in the file.
     - **Atomic swap.** `egress.Guard` keeps its identity (every component goes on holding the same `*Guard`), and
       its ranges move into an immutable `policy` value (allow, special, denied, generation) behind an
       `atomic.Pointer`. `Guard.Replace` swaps the pointer and then sweeps (below). `AllowedAddr`,
       `ValidateDestination` and `Resolve` load the pointer once per call. The source addresses get the same treatment
       (`atomic.Pointer[[]string]` read per use in `credentials`). One mutex serialises reloads. The guards are swapped
       one after another (egress, LFS, API); each guard is consistent on its own, and the generation is published only
       after all of them.
     - **In-flight dials.** `Guard.Dial` resolves and checks under the policy it loaded at the start, and the dialer's
       `Control` hook keeps checking the resolved address against that same policy (it runs before `connect()`, so it
       cannot see a later swap). **After `DialContext` returns**, `Dial` (1) registers the connection in the guard's
       tracked set when the guard tracks connections (the public guards, below), then (2) loads the **current** policy
       and checks the peer address, closing the connection and returning an error on a deny. Against
       "`Replace` swaps, then sweeps the tracked set", the order register → check versus swap → sweep means no
       connection escapes both: either it was registered before the sweep read the set (the sweep closes it), or it
       registered after, and then the swap had already happened and its own check sees the new policy. For untracked
       dials (the egress guard) step 2 alone guarantees that **no `Dial` that returns after `Replace` returned hands
       out a connection to a denied peer**. A widening affects only dials that start after it.
     - **Live connections whose destination is no longer allowed** (decision a). After the swap, the reload sweeps what
       is already connected:
       - **SSH channels go only through the enforcer.** There is no guard-level registry for `a.Guard`: it also dials
         the SSH destination connections (`destssh.Dial`), and closing those raw connections would bypass the enforcer
         and its end reason. `access.Live` gains `Upstream netip.Addr` (the peer address of the destination
         connection; sshproxy dials before `Enforcer.Register`, and each channel has its own `ssh.Client`, so it is
         known at Register). `Enforcer.Register` checks `Upstream` against the current policy while it holds the
         enforcer mutex, and the sweep runs under the same mutex after the swap, so a channel that registers
         concurrently is either in the set the sweep sees or checked against the new policy. The sweep ends every live
         channel whose `Upstream` the new egress policy denies, with the new end reason `egress_changed` (audited and
         counted like the other end reasons). LFS channels end the same way through their SSH upstream. API tunnel
         channels are not ended: their upstream changes per request, and each new request dials through the new
         policy.
       - **HTTP consumers** (the API proxy's transport and each LFS channel's upstream client) use the public guards,
         which track their connections. Every tracked connection is wrapped so that its `Close` unregisters it, and
         the tracked set is guarded by **one mutex that both `Dial`'s register step and the sweep's read of the set
         take**, so the ordering argument above holds for the set itself. The set therefore shrinks on every close, not
         only in `Sweep`, and does not grow with churn. The sweep closes every tracked connection whose peer the new
         policy denies; requests in flight on it fail, and the next request dials through the new policy and is
         refused. Because idle and HTTP/2 connections are tracked too, a kept-alive connection to a denied address is
         closed by the sweep itself, so no registry of live LFS clients is needed (dropped: it would only repeat what
         the tracked set already reaches). The reload also calls `CloseIdleConnections()` on the API proxy's transport,
         which only releases idle connections to still-allowed peers early; it is not needed for correctness.
       - **Short-lived dials** (host-key scans, probes, login-key installs, thin-push base fetches) are covered by the
         post-dial check above. One that connected and passed the check before the swap finishes its brief operation,
         bounded by its own timeout.
       - Servers whose stored address is an IP the new policy denies stay in the inventory. Their dials are refused.
         The reload logs and audits how many there are (host names are not resolved for this).
  4. **Audit and observability.** **No address value is quoted into plain audit details, log lines, the status file
     or the status endpoint's `last_error`.** Validation errors quote the offending entry today (for example
     `%s entry %q is not a CIDR prefix`), so a reload keeps the full error text only in the sealed `Sensitive`
     details and reports elsewhere the **key path and an error class** (`read_error`, `parse_error`, `unknown_key`,
     `invalid_value`, `restart_required`, `refused`).
     - Every reload attempt writes one audit event: `config.reloaded` (outcome `success`, with `changed: true|false`)
       or `config.reload_failed` (outcome `failure`, including `refused`). The actor is `system` with
       `trigger: "signal"` (a signal does not say who sent it; the host's own logs show who ran `systemctl reload`).
       The plain details hold the attempt number, the generation, `file_sha256`, the changed and shadowed key names,
       the error class and key path, counts of added and removed ranges per list, the number of channels ended and the
       number of servers now denied. The ranges themselves (before, after, added and removed per list) and the full
       error text go in the sealed `Sensitive` details, like other address data (HP-SRV-010).
     - Metrics: `hallpass_config_reloads_total{result="applied|unchanged|rejected|refused"}`,
       `hallpass_config_last_reload_successful` (gauge 0/1, so an alert can watch it),
       `hallpass_config_last_reload_timestamp_seconds` and `hallpass_config_last_successful_reload_timestamp_seconds`.
       Channels ended show in the enforcer's termination counter with reason `egress_changed`.
     - One log line per reload at `info` (applied or unchanged) or `error` (rejected, refused), with the attempt, the
       generation, the changed keys, counts, and the error class and key path.
     - `GET /api/v1/system/egress` serves the **current** values from the running guards (not a startup copy). It
       adds `git_lfs` and `api_proxy` (`enabled`, `allow_cidrs`, `allow_special_cidrs`), and `reload` with
       `generation`, `attempt`, `loaded_at` (process start), `last_attempt_at`, `last_result`, `last_error` (error
       class and key path) and `last_applied_at`. It stays read-only, with the same permission
       (`inventory.address.read`) and `x-token`. The current values are what the endpoint already shows.
     - **Status file** for the CLI: `<data_dir>/reload-status.json`, mode 0600, written by rename. It holds the server
       PID, the process identity (`process_started_at`, informational, and `pid_namespace`, `boot_id` and
       `process_start_ticks`, which the CLI's lock-probe path checks before signalling, §1.2), the **attempt counter** (incremented when each attempt starts; reset at process
       start, which the PID and start time disambiguate), `state` (`idle` or `running`), and for the last attempt
       its `file_sha256`, start and end times, result, error class, key paths and generation; no ranges and no error
       text. The server rewrites it at startup, so a `running` state left by a crash does not survive a restart.
       `backup.prepareTarget` (restore) treats unknown files in the data directory as data, so `reload-status.json`
       joins its allowlist next to `store.LockFile`.
  5. **Security.**
     - **No relaxation of ADR-0059 or T-19.** The lists' content comes only from the configuration file and the
       start-time environment. No API, console or token operation can set, add or remove a range, and nothing is
       stored in the database. A reload applies exactly what the host's configuration says, which a restart would
       also apply. Validation is the same as at startup.
     - **Who can trigger.** `SIGHUP` can come only from local root, from processes running as the service user, or
       from a process with `CAP_KILL` (in effect root). Each of them can already restart the service, and the service
       user can read the KEK and the data directory, so the trigger gives no new power. The service user cannot write
       the file (`root:hallpass 0640`), so a compromised gateway process cannot widen its own list with a reload. The
       CLI opens no socket and adds no listener: it only signals and reads a file in the data directory, which needs
       the service user or root.
     - **Fail closed, visibly:** errors keep the previous validated configuration and show up in the CLI exit code,
       `systemctl reload`, `hallpass reload --status`, the metric and the audit log (§3, §4). Narrowing takes effect
       on live traffic right away (post-dial check, enforcer sweep, HTTP connection sweep). Widening affects only new
       dials.
     - **A later trigger-only API endpoint** (not in v1, decision d; e.g. `POST /api/v1/system/egress/reload`) would
       take no body and could only re-read the file. A compromised administrator token could then apply an edit that
       sits on disk but was not meant to go live yet, or reload repeatedly (rate limit, and a reload of an unchanged
       file ends nothing). It could not choose a range. If it is wanted, it must need `system.settings`, be audited
       with the token, be rate-limited, return the reload result, and be decided in its own ADR.
     - **Behaviour change** (decision e): `SIGHUP` no longer stops the gateway. Before, it stopped the gateway and
       systemd did not restart it (Context); now it reloads. A foreground `hallpass serve` keeps running when its
       terminal closes. Noted in CHANGELOG.
  6. **Task split.** Each task is one pull request, with `go test -race ./...` and lint green. Order:
     **T1 ∥ T2 → T3 → T4 ∥ T5 ∥ T6 → T7.** **T1 and T4 are the risky concurrency tasks**: they need a reviewer who
     checks the ordering arguments in §3 against the code, and race tests that interleave deterministically (test
     hooks), not only stress loops.
     - **T1 — Swappable guard (core; ⚠ concurrency risk; no dependencies).** `internal/egress`: immutable `policy`
       behind `atomic.Pointer`; `Guard.Replace(allow, special)` (validates first, same parsing as `newGuard`; on an
       error the old policy stays; swaps, then sweeps the tracked set); `Guard.Snapshot()` for the API; `Dial`
       resolves and checks `Control` under the starting policy, then after `DialContext` returns registers the
       connection (tracked guards only) and re-checks the peer against the current policy; a tracked-dial option for
       the public guards (`NewPublic`), with `Sweep()` closing tracked connections whose peer is denied; tracked
       connections are wrapped so `Close` unregisters them, and register and the sweep's read of the set share one
       mutex; `a.Guard` is untracked; a pure `Diff(old, new)` (added and removed per list).
       *Acceptance:* unit tests for each path; a race test that swaps while 1000 goroutines call
       `AllowedAddr`/`Dial` (no torn reads, every call sees exactly one generation); **post-connect cases** driven by
       a test hook between `DialContext` returning and the re-check: (i) a narrowing that lands there makes `Dial`
       fail and close the connection, (ii) on a tracked guard, a narrowing that lands just after the re-check passed
       is caught by `Sweep`; a stress test asserting that after `Replace` returns no tracked connection to a denied
       peer is open and no `Dial` returning later yields one; **the tracked set is empty after N dial/close cycles
       with no `Sweep` in between** (no leak with churn); the untracked guard never closes connections in
       `Replace`; existing egress tests and fuzzers unchanged and green.
     - **T2 — Reload loading and diff (core; no dependencies).** `internal/config`: `LoadReload(path, environ,
       running)` reads the file once and returns the new configuration, the SHA-256 of the bytes it decoded, the
       changed reloadable keys, the changed restart-only keys and the keys shadowed by the environment; errors carry a
       key path and an error class separately from the message; key paths come from the existing walker, and no
       values are printed. *Acceptance:* table tests for no change, a reloadable-only change, a restart-only change
       (rejected with the key named and class `restart_required`), a mixed change (rejected as a whole), an
       environment-shadowed key, an invalid CIDR (class and key path without the value outside the message), an
       unknown key and a missing file; the returned hash equals the SHA-256 of the file; a test that fails when a new
       config field is added without being classified.
     - **T3 — Reload orchestration (core; depends on T1, T2).** `internal/app`: `apiGuard` stored on `App`;
       `App.Reload(ctx, trigger)` with the reload mutex: refuse when shutting down; load, validate, build, swap the
       guards present (egress, LFS, API when enabled) and the source addresses, then publish the generation; one
       audit event; metrics; log line; status file with PID, attempt counter, `file_sha256` and error class.
       `serve`: `SIGHUP` subscription at the top of `serve`, before `config.Load`, a buffer of one, reloads handled
         once serving, on the serve
       goroutine's context. `backup.prepareTarget` allowlists `reload-status.json`. *Acceptance:* tests with a running
       app: a valid change applies (new values in the guards, metric and audit event, attempt and hash in the status
       file); an invalid file, a restart-only change and an unreadable file each keep the old values and record
       `rejected` with the right class; `api_proxy.*` changes with the proxy disabled are reported and nothing breaks;
       a burst of signals ends in at most two reloads; a signal during startup is applied once serving; a signal
       during drain is recorded `refused` and swaps nothing; **no range or error text appears in the plain audit
       details, the log output or the status file** (the test searches them for the test's CIDR strings); a restore
       into a data directory holding `reload-status.json` succeeds.
     - **T4 — Live enforcement of a narrowing (core; ⚠ concurrency risk; depends on T3).** `access.Live.Upstream` set
       by `sshproxy` (shell, exec, git and LFS channels); `Enforcer.Register` admission check under the mutex; the
       enforcer sweep with reason `egress_changed` (constant, metric enum, audit); the reload's HTTP step: `Sweep()`
         on the public
       guards, then `CloseIdleConnections()` on the API proxy's transport; the count of servers whose IP is now
         denied. *Acceptance:* an
       end-to-end test in which a live shell, a live git fetch and a live LFS channel to a destination end with
       `egress_changed` within 1 s of a narrowing reload, while a channel to a still-allowed destination keeps
       running; a `git.lfs.*` narrowing during an LFS transfer closes that client's pooled connection mid-transfer
       (the transfer fails, the next request is refused); a pooled API connection to a newly denied address is closed
       and the next request through the tunnel is refused; a deterministic race test with `Register` interleaved
       with the swap and the sweep (no channel to a denied upstream stays live); a widening ends nothing; the SSH
       destination connections are closed only by the enforcer (no direct close from the guard).
     - **T5 — API and console (depends on T3).** `httpapi` reads the guards' snapshots and the reload state instead of
       the startup copies; `GET /system/egress` gains `git_lfs`, `api_proxy` and `reload`; `api/openapi.yaml`,
       generated Go and TypeScript, and the console's egress view (current values, last reload time and result).
       *Acceptance:* handler tests before and after a reload; `last_error` holds an error class and key path only;
       the OpenAPI drift check is green; there is still no write operation on egress: a test asserts that `PUT`,
       `POST`, `PATCH` and `DELETE` on the path get the status the generated router actually returns for an
       undeclared method (pinned, whatever it is), and a test asserts that `api/openapi.yaml` declares no write
       operation on the path.
     - **T6 — CLI and systemd (depends on T3).** `hallpass reload` (`--config`, `--pid`, `--timeout`, `--status`,
       `--verbose`, exit codes 0/1/2/3/4 from §1); attempt-and-hash matching; lock probe only without `--pid`;
       `deploy/systemd/hallpass.service` `ExecReload=`; the container image's documented equivalent (`docker kill -s
       HUP` or `docker exec … hallpass reload`). *Acceptance:* CLI tests for each exit code, including a restart-only
       change (3, distinct from usage 2), a stale PID in the lock file with no lock held (4, nothing signalled), a
       reload already running when it signals, a concurrent reload that loaded different file bytes (not reported as
       this CLI's result; times out with 4), a status file naming another PID, and a `running` state that never
       finishes (4 after `--timeout`, no hang); `--status` maps the last attempt to the same codes **only when its
         `file_sha256` equals the current file's hash and
       its PID is the running server's, and exits 4 for a stale `applied` (the file changed since) or a stale `3` left
       after a timeout (and for another PID)**; a test pins the
       default `--timeout` well below the unit's `TimeoutStartSec=`; `systemd-analyze verify` on the unit in CI, if
       available.
     - **T7 — Docs, threat model and status (depends on T4, T5 and T6).** `docs/operator/configuration.md` (which keys
       are reloadable, how environment overrides behave, that dialers outside the guard are not affected, that
       `source_addresses` does not change issued certificates or installed `from=` lines), `install.md` and a
       configuration-management example (template, validation step, reload handler, `--status` and restart on exit
       code 3 only), `observability.md` (metrics and an alert on `hallpass_config_last_reload_successful == 0`),
       THREAT_MODEL T-19 (reload mitigations), TEST_STRATEGY entries, CHANGELOG (the `SIGHUP` behaviour change, with
       the corrected statement that the old behaviour left the gateway down), a requirement in GOAL.md with the next
       free `HP-SRV` ID, and the implementation status of this ADR and R-20. *Acceptance:* docs match the merged
       behaviour, and the statuses distinguish implemented, tested and externally verified.
- **Alternatives:** keep restart-only (every egress change ends all sessions); API-managed lists (rejected by ADR-0059);
  a file watch; a Unix control socket for the CLI (a new local attack surface for little gain over a signal and a status
  file); applying reloadable keys and ignoring restart-only ones with a warning (rejected by decision b); keeping live
  SSH channels and applying a narrowing to new dials only (rejected by decision a); a guard-level registry that closes
  every dialed connection, SSH included (bypasses the enforcer and its end reason, §3).
- **Consequences:** egress changes no longer end unrelated sessions. A narrowing ends the sessions it affects right
  away. A rejected reload leaves the previous lists active until someone fixes the file or restarts, which the CLI,
  `systemctl reload`, the metric and the audit log all show. Values set through the environment cannot be reloaded.
  `SIGHUP` no longer stops the gateway.

### ADR-0070 — Git: refusal for a fast-forward to a commit the host already has

- **Status:** accepted (2026-12-13). Not a weakening: the fast-forward rule (ADR-0047 force-push) is unchanged; only
  the refusal message and the docs change.
- **Context:** a fast-forward of an existing branch to a commit the host already has (for example, a merge that was
  first pushed to another branch, or a branch moved to a tip of main) was refused with "cannot prove a fast-forward
  from the pushed commits ... (push new commits on top of the branch)", with or without `git push --no-thin`. git
  sends only the objects the host lacks, so the pack does not hold the new tip and the proof is Unknown. The report
  read this as the walk giving up on a merge whose other parent is not in the pack. That case already works: the
  walk follows every parent, skips the ones outside the pack, and only the old tip itself proves the update. Both
  cases are reproduced with real git through the gateway (`internal/app/git_push_merge_e2e_test.go`) and in
  `internal/gitproto` (`TestScanPackMergeAncestry`).
- **Decision:** the rule stays: an update that cannot be proven from the pack is refused. When the new tip is not in
  the pack and the pack is not thin, the refusal says that the host already has the new commit and tells the agent to
  merge it on top of the branch with `git merge --no-ff` and push that merge, which carries the branch tip as a
  parent and is proven. A thin pack keeps the `--no-thin` hint (ADR-0063): there the new tip may be hidden behind a
  delta. `CommitGraph.Has` only selects the message; it proves nothing.
- **Alternatives:** proving the update by reading the new tip's history from the host (bounded, commits only, opt-in
  per profile, failing closed). It trusts the host's answer, so it is left for a separate ADR and operator decision.
- **Consequences:** agents get an actionable message; pushes that were refused are still refused.

### ADR-0071 — Compress the remote backup database snapshot before sealing (security-relevant change)

- **Status:** **accepted by the operator 2026-12-20 (PR #81); implemented (2026-12-20), unit and integration tested,
  not externally reviewed.** Implementation notes: the manifest stays v1; the writer is `SealCompressed` and the
  reader wraps the sealed stream in `zstdReader`, which drains the sealed stream to EOF; a header version above 2 is
  reported as "unsupported HPBAK1 header version"; `comp` is a per-version member (absent in v1, exactly `"zstd"` in
  v2); the decoder limits are a 32 MiB window and 64 MiB decoder memory. The ratio and timing measurement on a copy
  of a **real** database, named below as the acceptance precondition, was not recorded when the ADR was accepted
  (the operator accepted it on the generated-database figures) and is recorded now (2026-12-20, R-21): a copy of a
  production database of about 530 MB compressed to about 112 MB with zstd level 3 (4.75×); gzip -6 gave about
  119 MB. A synthetic 900 MiB streaming probe by the reviewer took about 4 s with about 30 MiB peak heap. The gain is
  far above the 1.3× withdrawal threshold. **Security-relevant change, flagged for operator
  review:** it changes the HPBAK1 backup format (ADR-0054), amends `docs/formats/hpbak1.md` §5 and adds a
  decompression step on the restore path.
- **Acceptance precondition:** the ADR is not accepted, and nothing is implemented, until the ratio and timings below
  have been measured on a **copy of a real database** (a `Snapshot` of a production-like database, never the live
  file) and the result is recorded here. If the measured gain is below about 1.3×, the ADR is withdrawn.
- **Context:** a remote backup uploads about as many bytes as the database has (a 787 MiB database uploads about
  790 MiB). Confirmed from the code: `Seal` (`internal/backup/sealed.go`) cuts the plaintext into 64 KiB frames and
  encrypts them as read; `CreateRemote` (`internal/backup/remote.go`) passes the SQLite snapshot straight to `Seal`.
  The snapshot is already produced by `Snapshot` (`internal/backup/backup.go`) with `VACUUM INTO`, so free pages are
  already gone and the gain below comes on top of that. There is no compression step. The overhead is the 16-byte tag
  and 4-byte length per frame (about 0.03%). **Measured** (generated 48–51 MiB SQLite databases shaped like HallPass
  tables: 120k audit rows with random hashes, UUID keys and JSON details, 60k session rows; one run with plain-JSON
  details, one with the details replaced by random bytes to imitate field encryption, `PurposeField`): gzip -6 gives
  2.17× and 1.58×; zstd -3 gives 2.23× and 1.61×. So the expected gain is **about 1.6–2.2×, not 3–10×**. Hashes,
  UUIDs and sealed fields do not compress, and the real ratio depends on the share of those columns.
- **Decision (proposed):**
  - Compress the database snapshot (`kind = database`) with **zstd** before framing, then encrypt (compress-then-
    encrypt). The manifest stays uncompressed (small).
  - **Why compress-then-encrypt is acceptable here.** The key is irrelevant to a length oracle: CRIME/BREACH-style
    leaks depend only on the compressed length. The premise "an attacker cannot inject content" is **not** true: agents
    do put chosen content into the database (requests, commands, session metadata). The **combined adversary** is an
    agent (or anyone who can cause rows to be written) that can also read the backup bucket and so sees the size of
    each hourly backup. The risk is low for these reasons, not for the reason of fresh keys:
    1. Secrets and free text are sealed at field level with `PurposeField` (reason, comment, details, secret, client
       secret, body and other columns in the `FieldColumn` list in `internal/app/app.go`). In the snapshot they are
       random bytes, so a guess supplied by the adversary cannot compress against them. **Rule:** anything confidential
       must be a field-sealed column; a new confidential plaintext column is a bug against this ADR.
    2. What stays in plaintext is metadata (ids, timestamps, names, hashes). The bucket holder gets **one size sample
       per backup**, and that sample is noisy because every other change to the database also moves the size; a
       guess-and-compare attack needs many clean samples with one variable changed.
    3. The size of the object already tracks the database size today (ADR-0054, THREAT_MODEL T-24); this adds a coarse
       hint of compressibility.
    Residual risk accepted. **THREAT_MODEL T-24 is updated in the implementation change** (it is not changed by this
    draft) to name the combined adversary, the field-sealing rule and the noisy single sample.
  - **Versioned format, `HPBAK1` magic kept (amends hpbak1.md §5).** §5 says any change to layout, labels, frame size
    or primitives needs a new magic (`HPBAK2`). This ADR **records an amendment to §5** instead: a change that only
    adds a header member, bumps the header version `v` and is covered by the header hash `H` (the AAD of every frame)
    does not need a new magic. Reason: the framing, labels, frame size and primitives are unchanged, so one magic and
    one framing reader (`sealedReader`) serve both versions, and the zstd decoder only ever receives plaintext that
    was authenticated under the header the reader parsed (`OpenSealed` reads `v` and `comp` from the header before any
    frame is opened, and a changed one fails frame 0). A new magic would add a second parser for no extra safety, because the header is authenticated.
    The header gains `comp` (`"zstd"`; absent or `"none"` is invalid in v2; `comp` is invalid in v1). `v: 1` objects
    are unchanged and stay valid. Removing or changing `comp` or `v` fails authentication of frame 0 (no downgrade
    or "decompress as plaintext" confusion). Old binaries fail closed: `h.V != sealedVersion` gives `bad header`, and
    the unknown member is also refused by `DisallowUnknownFields`. New readers report a `v` above 2 as "unsupported
    HPBAK1 header version", not as a generic bad header. The DEK-wrap AAD does not bind `v`; that is
    harmless because every object has a fresh DEK and the frames bind the whole header. §5 is edited in the
    implementation change, next to §2 and §4 (it also states the boundary: anything an old reader would not reject, or
    that touches the layout, labels, frame size or primitives, still needs a new magic).
  - **Readers handle both.** `OpenSealed` accepts `v: 1` and `v: 2`; for v2 it wraps the authenticated plaintext in a
    zstd reader. `remote-download` is the only database caller of `OpenSealed`; `Verify` and `Restore` work on the
    downloaded plaintext and are unaffected. New writers always write v2 for the database; manifests stay v1.
  - **The v2 reader MUST drain the sealed stream to EOF.** HPBAK1's guarantees against truncation (a missing final
    frame) and trailing data come from `sealedReader` and hold only when it is read to `io.EOF`. A zstd decoder can
    report the end of its stream as soon as its frame ends, without reading further (for example when the compressed
    length is an exact multiple of 64 KiB and the final sealed frame is empty, or when bytes follow the final frame).
    So after the zstd decoder returns EOF the v2 reader must read the underlying `sealedReader` until `io.EOF` and
    fail with the existing truncation or trailing-data error on anything else (any further plaintext bytes, a missing
    final frame, frames after the final one). This is required of the reader whatever the decoder happens to do today.
    Manifest SHA-256 is a second check, not a replacement.
  - **Decompression bomb and decoder limits.** Frames are authenticated before they reach the decompressor, so only a
    holder of the KEK can produce data for it. The output is already bounded: `downloadFile` copies through
    `io.LimitReader(r, f.Size+1)` and checks size and SHA-256 against the manifest (`f.Size` is the plaintext snapshot
    size, the manifest limit is 512 MiB), and no caller opens a database object without a manifest, so there is no
    separate "fixed cap" path. What remains is decoder memory, set explicitly (klauspost defaults are generous):
    `zstd.WithDecoderMaxWindow(32 MiB)` (at or above the writer's window; larger windows are rejected),
    `WithDecoderLowmem(true)`, `WithDecoderConcurrency(1)`, and `WithDecoderMaxMemory` as a further bound.
  - **Encoder settings and staging.** `zstd.WithEncoderLevel(zstd.SpeedDefault)` (zstd -3),
    `WithEncoderConcurrency(1)` (the default is GOMAXPROCS and unbounded in memory terms), a fixed window
    (`WithWindowSize(8 MiB)`) so memory is a known constant of a few tens of MiB. Expected CPU for zstd -3 on about
    800 MiB: a few seconds (to be confirmed by the measurement precondition above), which is why gzip (several times
    slower on the same input) is not chosen. `putSealed` already stages a sealed copy next to the snapshot, so staging
    today needs about 2× the database; with compression the sealed copy shrinks and peak staging falls to about 1.5×.
    The pipeline stays streaming (snapshot file → zstd encoder → `Seal`).
  - **Dependency:** `github.com/klauspost/compress` (BSD-3, pure Go) is already an indirect dependency (v1.20.2 in
    go.mod and go.sum) and becomes a direct one; no new module. This is not new cryptography.
  - **Tests:** round trip v2; v1 object still opens; `comp` stripped, altered or added to v1 fails; **truncation: the
    final (empty) sealed frame dropped after a complete zstd stream fails; trailing data: bytes after the final frame
    and extra frames after the zstd end fail**; decoder window above the limit fails; bomb cap via a manifest size
    smaller than the stream; mixed old and new backups through `remote-download`. `docs/formats/hpbak1.md` gains
    §2/§4/§5 changes.
- **Alternatives:** stdlib `compress/gzip` or `flate` (no new dependency; ratio within about 3% of zstd on the
  measurement, but several times slower, which matters for a 1 GiB-class snapshot on an hourly job); a new magic
  `HPBAK2` (clearer separation, but a second parser for no extra safety since the header is authenticated; chosen
  against, with the §5 amendment recorded above); compressing per frame (worse ratio, 64 KiB windows); **storage-layer
  compression is not an option**: objects are ciphertext, which does not compress, and S3-compatible stores do not
  compress transparently, so client-side compress-then-encrypt is the only place a gain can come from. (`VACUUM INTO`
  before sealing is not an alternative: `Snapshot` already does it.) Non-format levers remain available and
  independent: a lower retention count and a lower backup frequency, since bucket cost grows with retained backups ×
  database size (segments are shared and uploaded once); do nothing (bucket cost stays about 1× the database per
  retained backup).
- **Consequences:** about 1.6–2.2× smaller database uploads on a database like the test one (to be confirmed on real
  data, see the precondition); slightly more CPU on backup and restore. `ListRemote` `Bytes` sums object sizes, so it
  reports **compressed** sizes after this change while `RemoteResult.DBBytes` stays the plaintext size; the operator
  docs and release notes say so, so a smaller `Bytes` is not read as database shrinkage. Backups made by a new version
  cannot be restored by an older binary (it refuses cleanly); the release notes must say so. Not externally reviewed
  (R-02) and this ADR extends the unreviewed format.

### ADR-0072 — `hallpass reload --status` reports despite an unverifiable process identity (security-relevant change)

- **Status:** accepted (2026-12-20, with PR #82).
- **Problem.** `--status` ran the ADR-0069 §1.2 identity check and exited 4 whenever the identity could not be checked (status file without identity fields, CLI in another PID namespace, unreadable `/proc` entry), hiding a `restart_required` result (exit 3) from configuration management.
- **Decision.** `--status` signals nothing, so an *unverifiable* identity only prints a warning on stderr and the status file's result is reported. The boot id is compared first because it is kernel-wide: a status file from before a reboot exits 4 even when the CLI is in another PID namespace or the holder's start ticks are unreadable. A *proven* mismatch (different boot id, or same namespace with different start ticks: stale status of a dead process or reused PID) still exits 4. A signalling reload (no `--status`) is unchanged: every identity failure refuses to signal.
- **Residual risk.** With an unverifiable identity, `--status` can report a stale result of the same file bytes if the lock is held by a non-serving process that reuses the recorded PID. Two cases make this likely rather than theoretical: (1) in a container the server is usually PID 1, so PID reuse after a restart within the same boot is the norm and the boot id alone cannot tell the instances apart; (2) the startup window before `Serve` rewrites the status file, in which the lock holder is the new server but the file still describes the previous one. Impact is low: nothing is signalled, the result is bound to the file hash, and at worst one extra restart follows.

### ADR-0073 — Recording retention: a changed retention applies to closed sessions already scheduled (security-relevant change)

- **Status:** accepted (2026-12-20). **Security-relevant change:** recordings of sessions
  closed before a retention change can be deleted earlier than the deletion time they had (when the retention is
  shortened), and kept longer (when it is lengthened).
- **Context:** the retention job gave each closed session `delete_after = closed_at + retention(class)` once, with the
  retention in force when it first saw the session (`SetSessionDeleteAfter ... WHERE delete_after IS NULL`). It runs
  every 10 minutes, so every session closed before a change kept its old time: lowering `recording.default_retention`
  from 90 to 7 days deleted nothing for up to 90 days, and raising it did not keep anything longer. A second defect made
  this worse: the job selected due sessions with `LIMIT 100` and no way to tell finished sessions apart, so once more
  than 100 sessions were due it re-selected the same, already deleted ones on every run and never reached the rest.
- **Decision:**
  1. **When:** the retention keys are restart-only (ADR-0069 §2), so the configured retention is applied once per
     process, at startup, by the retention job's goroutine before it deletes anything (`RescheduleRetention`). If that
     pass fails, the job deletes nothing and retries every 10 minutes. No per-session copy of the retention is stored:
     recomputing `closed_at + retention(class)` from the configuration is the only source of truth and is idempotent.
  2. **What:** every closed session that has a `delete_after`, is not purged, and is not due yet gets
     `closed_at + retention(class)` with its role's retention class. Lengthening extends it. Sessions already past
     their `delete_after` keep it and are deleted as scheduled (they may already be partly deleted).
  3. **Guard:** a shortened retention never brings a deletion closer than `now + 24h` (`RetentionChangeGrace`): a
     session the new retention makes due gets `max(closed_at + retention, min(old delete_after, now + 24h))`. A session
     already due within the grace period keeps its time, so restarts do not postpone it. The minimum retention stays
     24 h (validation).
  4. **Show it first:** before any session is updated, the pass logs the change (warning when deletions come earlier)
     and writes the audit event `recording.retention_changed` (actor `system`, target `config`/`recording.retention`)
     with the retention in force and the counts: sessions and not-yet-deleted segments shortened, due within the grace
     period, extended, the earliest new deletion time, and the number of stuck sessions. Updates follow in short
     batches; a pass interrupted halfway is planned and audited again for the remainder at the next start.
  5. **Purged sessions:** a new column `access_sessions.purged_at` (migration 0036) is set when the job has deleted a
     session's segments and cleared its timeline payloads, in the same transaction as the payload deletion and only
     while the session is still due. The job selects only sessions not purged (ordered by `delete_after`, repeating
     batches in one run), and rescheduling never touches them. The migration backfills sessions already finished.
  6. **Stuck sessions:** a session that is still not closed an hour after its grant ended (a channel row that never
     closed) never gets a `delete_after`. It is not force-closed (that would end recording guarantees of a live
     channel); it is logged as a warning on every retention run and counted in the audit event. A restart reconciles
     channels of the previous process and closes such sessions.
  7. **Unchanged:** each deletion writes the same `recording.deleted` audit event and MACed tombstone in the same
     transaction as the `deleted` mark, with the session's `delete_after` at deletion time; `verify` checks it as
     before (deletion after the recorded `delete_after`) and passes after a retroactive deletion (tests).
- **Alternatives:** (a) storing the retention applied per session and comparing it: more state, the same result;
  (b) applying a change immediately without a grace period: a mistyped value (`7h` rejected, but `7d` for `70d`
  is valid) would delete recordings within 10 minutes; (c) a separate operator command with a dry run: possible later,
  the audit event and the grace period give the same visibility without another code path; (d) a reloadable retention:
  out of scope, the keys stay restart-only.
- **Consequences:** shortening the retention deletes the recordings of older sessions 24 hours after the restart at the
  latest; reverting the configuration and restarting within those 24 hours restores the old times. Backups taken earlier
  still contain the deleted recordings until they expire (backup.md). Tests: `internal/recording/retention_test.go`
  (shorten, lengthen, class overrides, already deleted, more due sessions than one batch, stuck open, verify and audit
  chain after deletion) and `internal/store/migrate_retention_test.go` (backfill). Implemented and tested; not
  externally verified.

### ADR-0074 — Retention purge clears a session's timeline in several transactions (security-relevant change)

- **Status:** proposed (2026-12-21), for operator review. **Security-relevant change:** clearing a session's timeline
  payloads (and, through the `tr_destaudit_retention` trigger, the sealed exec details) is no longer one atomic
  transaction per session.
- **Context:** the first purge of a large backlog on 0.12.0 held SQLite's single writer for minutes at a time, so new
  sessions were blocked and the writable readiness check failed. The trigger looked up `destaudit_records` by
  `timeline_event_id` without an index, scanning the whole table once per exec event (measured: 69 s in one transaction
  for 2000 events against 100,000 records; 0.13 s with the index). The index alone leaves the transaction growing with
  the size of the session.
- **Decision:**
  1. Migration 0037 adds a partial index on `destaudit_records(timeline_event_id) WHERE purged_at IS NULL`, and one on
     `timeline_events(access_session_id) WHERE data_json != '{}'` (the events still to clear).
  2. A session with more than 500 uncleared events is cleared 500 at a time, one transaction each, only while it is
     still due. The job pauses 5 ms after each chunk and each session so that other writers get their turn.
  3. The final transaction clears everything that is left and sets `purged_at` together (ADR-0073 item 5), so
     `purged_at` still means that nothing is left. A run that stops in between leaves the session unpurged with part of
     its payloads already cleared; the next run, at most 10 minutes later, finishes it.
     Through the second index it reads only uncleared events, so it does not grow with the session: it has at most the
     last 500 listed events, plus any added while the purge ran (late destination audit reports), which it must clear to
     keep this guarantee and which no chunk limits. Measured at 400,000 events: 5 ms, against 270 ms without the index
     (over the 100 ms of HP-DB-004).
  4. Rows already cleared are skipped. Segment deletion, the `recording.deleted` audit events, tombstones and `verify`
     are unchanged.
- **Alternatives:** (a) only the index: simpler and atomic, but one huge session still blocks writers for as long as its
  clear takes (seconds at 100,000 events); (b) a background purge with its own database connection: SQLite has one
  writer regardless.

### ADR-0075 — Destination audit: reports for purged sessions are refused (security-relevant change)

- **Status:** proposed (2026-12-22), for operator review. The operator chose refusal over storing a cleared tombstone.
  **Security-relevant change:** destination audit evidence that arrives after its session was purged is dropped.
- **Context:** ingestion did not look at `access_sessions.purged_at`. The age and post-session limits check when a
  command ran, not when the report arrives, so a late report (with the default 24 h limits and a 24 h retention: a
  process that outlived its session, reported after the purge) stored a new timeline event and sealed exec details.
  A purged session is never selected again (ADR-0073), so retention never cleared them.
- **Decision:**
  1. A record correlated to a session with `purged_at` set is refused with the reason `session_purged`: no record,
     timeline event or login binding is stored.
  2. `purged_at` is read in the write transaction that inserts the batch. Writes are serialized, so a record is either
     stored before the purge's final transaction, which clears it (ADR-0074 item 3), or refused after it.
  3. The refusal is per record, in the `rejections` of a `200` response, like the other reasons. The batch sequence
     advances and the other records are ingested, so the collector does not retry. The protocol version and the message
     format do not change.
  4. A batch with such records writes one `destaudit.records.rejected` audit event with the reason and the numbers of
     records and sessions.
- **Alternatives:** storing the record already cleared (a tombstone): keeps the fact that a late command ran, at the
  cost of adding to a timeline that retention has finished with.
- **Consequences:** after a purge HallPass learns only from the audit event that late reports existed, not what they
  said. A session that is due but not yet purged still accepts records; the purge clears them. Records that a late
  report stored before this change are not cleared by it. Tests: `internal/destaudit/purged_test.go` (mixed batch
  after a real retention run, and a purge between correlation and the write). Implemented and tested; not externally
  verified.

## 2. Open review items (operator decisions required)

| ID | Item | Proposal | Blocks |
|---|---|---|---|
| R-01 | **License** for the open-source release. | **Resolved 2026-10-24 (operator decision): Apache-2.0.** LICENSE (canonical text) and NOTICE added; history rewritten so LICENSE exists from the first commit (ADR-0045). | Resolved |
| R-02 | **External cryptographic review** of HPREC1, HPBAK1 (ADR-0054), the keyring and field encryption. | **Operator decision 2026-10-24:** no external review for now; releases use the RG-9 alternative and are labeled "recording format and keyring not externally reviewed" in CHANGELOG and release notes. A review remains recommended before 1.0. | RG-9 |
| R-03 | **KMS/Vault/HSM backend** in v1 (`KeyWrapper`, `Signer`). | Ship interfaces plus local implementation in v1. Add Vault Transit/AWS KMS wrappers post-1.0 unless required. | — |
| R-04 | **Litestream** as optional continuous DB replication for backup. | Document as optional and test compatibility (WAL, checkpoints) in WP23. Not a supported HA mode. | — |
| R-05 | **Default global grant-duration ceiling.** | 24 h (matches the largest preset). Roles default to a 6 h max and a 30 m default. | — |
| R-06 | **SFTP/SCP subsystem** as a separately authorized capability. | **Resolved 2026-10-24 (operator request):** the `file-transfer` capability serves SFTP (and scp over SFTP) with per-file metadata recording (ADR-0049, security-relevant). | Resolved |
| R-07 | **Log schema**: ECS-aligned names vs a custom namespace. | ECS-aligned core fields plus a `hallpass.*` namespace. | WP02 |
| R-08 | **Trademark/name/domain check** for "HallPass". | **Resolved 2026-10-25 (operator decision):** the operator accepted the name for the public 0.1.0 release. No trademark search was done by the agents. | Resolved |
| R-09 | **Self-approval default.** | Prohibited by default for agent owners. Configurable. | WP08 |
| R-10 | **Chat approvals for privileged roles.** | Allowed by default, with a per-role `approval_channels` restriction (e.g. web-only for `administrator`-class roles), and optionally require that the approver completed web MFA within N hours. | WP16 |
| R-11 | **CSP for CSS-in-JS** (Ant Design). | Try nonce or static extraction in WP19. Otherwise accept `style-src 'unsafe-inline'` with strict `script-src`. | WP19 |
| R-12 | **Breached-password check** (offline k-anonymity list). | Not in v1. Revisit for local-auth-heavy deployments. | — |
| R-13 | **`restore --force`** moves existing data aside instead of refusing (ADR-0032 item 2, security-relevant). | Keep: explicit, non-destructive, lock + KEK required. | — |
| R-14 | **Trivy unfixed-findings waiver** (ADR-0033 item 3, security-relevant). | Add `.trivyignore` with per-finding justification and expiry before 1.0; until then manual review. | RG-2 |
| R-15 | **Versioning policy commitments** in docs/VERSIONING.md (ADR-0033 item 9). | **Resolved 2026-10-25 (operator decision):** accepted as written. | Resolved |
| R-16 | **Built-in reverse-tunnel connector** for destinations behind NAT (operator request). | Today: Tailscale, WireGuard or reverse SSH tunnels (docs/operator/remote-networks.md). Proposal: a `hallpass-connector` that dials out over mutually authenticated TLS or SSH with an enrolled Ed25519 identity, is bound to an explicit set of servers, carries only TCP to those servers' port 22 (host keys still pinned end to end), and has every stream audited. Needs operator approval of scope before implementation. | Before 1.0 or later |
| R-17 | **Thin pushes whose new commits are deltas against host commits** (ADR-0063, security-relevant). | Today the update is refused and the agent is told to push with `--no-thin`. **Designed in ADR-0064 (implemented, T-pre to T6; design, threat analysis and task split in [security/thin-push-bases.md](security/thin-push-bases.md)):** while the pack checksum is withheld, fetch the missing commit delta bases from the host over a second upload-pack session on the same connection with the same profile, only when the profile has opted in (off by default) and `git-read` is in the grant and the current role, verify their IDs, rebuild the commits and prove the fast-forward as usual; otherwise refuse with the hint. ADR-0064 accepted 2026-11-20. Implemented (tasks in security/thin-push-bases.md §6.4): T-pre, T0 and T1–T6 done. T1 the proof core is in PR #27; T3 the gateway integration and the OpenSSH interop case (`TestOpenSSHGitThinPush`) are in PR #30; T5 (negative end-to-end cases) is in PR #33; T6 (docs and status) is in the change that adds this text. Review: the design was revised after an internal security review (2026-11-20). T1 and T3 were each independently security-reviewed and re-reviewed before merge: T1 in [PR #27](https://github.com/aurimasniekis/go-hallpass/pull/27#pullrequestreview-6172600380) (re-review [https://github.com/aurimasniekis/go-hallpass/pull/27#pullrequestreview-6173311128](https://github.com/aurimasniekis/go-hallpass/pull/27#pullrequestreview-6173311128)), T3 in [PR #30](https://github.com/aurimasniekis/go-hallpass/pull/30#pullrequestreview-6174647590) (re-review [https://github.com/aurimasniekis/go-hallpass/pull/30#pullrequestreview-6175425785](https://github.com/aurimasniekis/go-hallpass/pull/30#pullrequestreview-6175425785)). Opt-in per profile, off by default. **Resolved 2026-12-04 (operator decision):** the operator closed R-17 without a separate hosted-service verification; the OpenSSH interop test `TestOpenSSHGitThinPush` and the end-to-end tests cover it. Released in 0.9.0. | Resolved |
| R-18 | **Git LFS through git remotes** (ADR-0065, security-relevant). | **Implemented (ADR-0065, T0–T6, 2026-12-04; design, threat analysis and task split in [security/git-lfs.md](security/git-lfs.md)) and externally verified against GitHub ([evidence/r18-lfs-github-2026-12-04.md](evidence/r18-lfs-github-2026-12-04.md)):** the gateway terminates git-lfs's pure SSH protocol (`git-lfs-transfer`) and acts as the LFS client towards the host with the profile's SSH credential (`git-lfs-authenticate` upstream, then the host's HTTPS batch API), `download` with `git-read`, `upload` with `git-write`, opt-in per profile (default off), finite default byte limits, no locking capability; the host's LFS tokens and storage URLs never reach agents; metadata recording. `git-lfs-authenticate` from agents is refused (exit 81); profiles that have not opted in get exit 82. Tests: security e2e tests in `internal/app/git_lfs_e2e_security_test.go` and the package tests (TEST_STRATEGY.md, R-18). Operator note: git-lfs runs 8 concurrent transfers by default and the role default `max_concurrent_per_agent` is 2, so agents set `lfs.concurrenttransfers 1` or operators raise the limit for roles that use LFS. Open: the Terraform provider's `lfs` block (separate repository), locks and relaying to hosts that serve `git-lfs-transfer` (T7), other hosts than GitHub, and whether to close R-18 as resolved. | — |
| R-19 | **Role edits end affected live channels** (ADR-0067, accepted 2026-12-04, implemented, security-related; from the PR #31 security review; revised after the design review). | Before ADR-0067 a role edit that kept the role requestable affected new SSH channels only. Implemented: one shared channel check at open (T2a, split out) and live, a `role.changed` event plus a database cursor, passes on a separate coalescing worker in short read transactions with deadlines anchored to the enqueue time (the 5 s bound holds with many roles queued), monotonic role-version tombstones, a per-channel terminate for API tunnel channels, a canonical settings fingerprint (an identical re-save ends nothing), end reason `role_changed`, fail closed; API tunnels stay per request; server-level settings out of scope with residual risk (including a host key retired after a compromise). Decided 2026-12-04 in ADR-0067 (operator, recommended answers): (a) yes, (b) no, (c) no, (d) yes: the per-request API host check (T4) and a per-batch LFS host re-read (T4); the `server.changed` trigger is deferred. Implemented (ADR-0067 T2a to T6; the residual risks are in THREAT_MODEL T-27 to T-29). Re-reviewed in [PR #49](https://github.com/aurimasniekis/go-hallpass/pull/49#pullrequestreview-6187527878). Released in 0.10.0. | — |
| R-20 | **Live reload of the egress configuration** (ADR-0069, accepted 2026-12-05, security-related; T1–T7 implemented: guard swap, `App.Reload` and `SIGHUP`, audit, metrics, status file, API and console view, `hallpass reload` and `ExecReload=`; live enforcement of a narrowing: `egress_changed`, HTTP connection sweep). | **Accepted (operator decision 2026-12-05, "Recommended for all five"):** `SIGHUP` reloads instead of stopping the gateway; `hallpass reload` and systemd `ExecReload=` re-read the configuration file (no API write, no file watch, no API trigger endpoint in v1); reloadable: `egress.*`, `git.lfs.*` and `api_proxy.*` allow lists and `egress.source_addresses`; all-or-nothing validation, a reload that changes restart-only keys is rejected as a whole (CLI exit code 3, so configuration management restarts on that code only); atomic guard swap with a post-dial re-check; live SSH channels to a now-denied destination end through the enforcer (`egress_changed`), pooled HTTP connections of the API proxy and LFS clients are closed; audit event, metrics, status in `GET /system/egress`, no address values in plain audit, log or status text. | Implemented (ADR-0069 T1–T7, merged in PRs #66–#71 and the docs change of this PR; tests in TEST_STRATEGY.md). Open: `systemd-analyze verify` in CI and verification on a host. Not externally verified. |
| R-21 | **Compressed remote backups** (ADR-0071, accepted 2026-12-20, security-relevant; implemented: HPBAK1 header v2 with `comp: zstd`, drain-to-EOF reader, decoder limits; THREAT_MODEL T-24 updated). | Accepted by the operator on the generated-database measurements. **Measured (2026-12-20):** a copy of a ~530 MB production database compressed to ~112 MB with zstd level 3 (4.75×; gzip -6 gave ~119 MB), well above the 1.3× withdrawal threshold, so the ADR's acceptance precondition is met; a synthetic 900 MiB streaming probe (reviewer) took about 4 s with about 30 MiB peak heap. Not externally reviewed (R-02). | Closed (measurement); external review open |
