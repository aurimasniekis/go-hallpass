// Package upstream is the host-facing side of Git LFS through the git gateway (R-18 T3, ADR-0065): an
// lfs.Backend that obtains the host's LFS endpoint and token with git-lfs-authenticate over the profile's SSH
// connection and then talks to the host's HTTPS batch API and storage URLs.
//
// Design: docs/security/git-lfs.md §3.1 (steps 5 to 8) and §3.2. Security properties:
//
//   - The SSH connection is behind Runner; the command sent is always
//     "git-lfs-authenticate <quoted forward path> <the client's operation>", never text from the agent.
//   - The href, headers and action URLs the host returns stay in this package: they are never returned, logged or put
//     into an error. Errors that reach the agent are lfs.StatusError values with fixed text (and at most a validated
//     host name); causes kept for the caller's logs are scrubbed of URLs.
//   - Every URL from the host (the batch href, action URLs, redirect targets) must be https on port 443 with a host
//     name (no IP literal, no userinfo) and match Options.Hosts when it is set. Connections go through the egress
//     guard, which checks the resolved address at dial time (DNS rebinding) and dials the checked address. No
//     environment proxy is used; certificates are verified.
//   - Host-issued headers are sent only to the host they were issued for. A redirect (at most 3) is checked like the
//     original URL; on a change of host the host-issued headers, Authorization, Cookie and Referer are dropped.
//   - The host's token is renewed on first use within 30 s of its expiry and once on a 401/403 from the batch or
//     verify call. A storage action that expires within 30 s is re-requested for its one OID before use, and once
//     more after a 403 from storage.
//   - Responses are read with bounds; objects are streamed (never buffered whole), with size and SHA-256 checked,
//     and transfers end after an idle period.
package upstream
