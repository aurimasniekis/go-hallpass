// Package lfs is the agent-facing side of the Git LFS pure SSH protocol (the pkt-line based "ssh" transfer
// adapter, protocol version 1, started by `git-lfs-transfer <path> <operation>`): a server with no network access
// of its own. The upstream side is the Backend interface.
//
// Specification: git-lfs docs/proposals/ssh_adapter.md (as of git-lfs v3.8.0), cross-checked against the exchange
// git-lfs 3.8.0 really sends (docs/security/git-lfs.md, "T0 findings"). Where the proposal is loose, the behaviour
// real git-lfs expects wins and is pinned by tests.
//
// Security properties (docs/security/git-lfs.md §3.1, §4):
//
//   - Only version 1 is advertised. The "locking" capability is never advertised, and lock, unlock and list-lock are
//     unknown commands.
//   - batch requires transfer=ssh and hash-algo=sha256; OIDs are 64 lowercase hex characters; sizes and the object
//     count are bounded. get-object, put-object and verify-object only work for an OID the batch of the same
//     session answered with a matching action and the declared size; the session's operation fixes what is allowed.
//   - Every pkt-line and header is read with a bound; a framing violation ends the session.
//   - Object data is streamed, never stored. put-object is size- and SHA-256-verified and the last byte is withheld
//     from the backend until the digest matches, so a mismatching upload fails before it completes. get-object is
//     size- and SHA-256-verified and the last packet is withheld until the digest matches; a mismatch after the
//     status line was sent can only end the session without the final flush-pkt.
//   - The backend's error text is relayed only through StatusError; any other error is answered as a generic 500.
package lfs
