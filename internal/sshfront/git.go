package sshfront

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/sshfront/grammar"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
)

// errRepoNotFound is the single answer for a hidden or unknown remote, a repository no access profile covers and an
// operation no profile allows (or the named profile does not), so an agent cannot tell which repositories or remotes
// exist.
func errRepoNotFound() *grammar.Error {
	return grammar.NewError(grammar.ExitNotFoundOrForbidden, "repository not found or not permitted")
}

// msgLFSUnsupported is the refusal for git-lfs-transfer and git-lfs-authenticate when the gateway's Git LFS switch
// (git.lfs.enabled) is off (ADR-0065).
const msgLFSUnsupported = "Git LFS is not supported through this gateway yet. For work that does not touch LFS content, " +
	"set GIT_LFS_SKIP_SMUDGE=1 and git config lfs.locksverify false"

// msgLFSAuthenticate is the refusal for git-lfs-authenticate: its answer would be the host's LFS credential, which
// agents never get. git-lfs 3.x uses git-lfs-transfer first and only falls back to it when that fails.
const msgLFSAuthenticate = "Git LFS uses the SSH protocol through this gateway: upgrade git-lfs to 3.0 or newer"

// isGitRemote reports whether the server is a git remote.
func (s *session) isGitRemote(ctx context.Context, serverID string) bool {
	return s.serverKind(ctx, serverID) == inventory.KindGit
}

// serverKind returns the server's kind (ssh when unknown).
func (s *session) serverKind(ctx context.Context, serverID string) string {
	if s.h.Inventory == nil {
		return inventory.KindSSH
	}
	srv, err := s.h.Inventory.GetServer(ctx, serverID)
	if err != nil {
		return inventory.KindSSH
	}
	return srv.Kind
}

type accessCandidate struct {
	vr     policy.VisibleRole
	role   *inventory.Role
	active *access.Grant
}

// gitRequest is a git service or Git LFS command on a git remote.
type gitRequest struct {
	service string
	path    string
	write   bool
	// lfsOp is the operation of git-lfs-transfer ("" for the git services); the profile must opt into Git LFS.
	lfsOp string
}

// rank orders candidate profiles: one with an active grant first, then auto-approved, then requestable.
func (c accessCandidate) rank() int {
	switch {
	case c.active != nil:
		return 0
	case c.vr.Decision.Level == policy.LevelAutoApprove:
		return 1
	}
	return 2
}

const gitProfileUsage = "to pick an access profile, connect as <remote>+<profile>@<gateway> with the remote of the " +
	"repository path, for example: git clone github+deploy@<gateway>:github/acme/api.git"

// gitOp serves a plain git client: `git clone <gateway>:<remote>/<repo>.git` runs git-upload-pack and `git push` runs
// git-receive-pack over this SSH session. The access profile is chosen from the repository and the operation (git
// cannot pass --role), or named in the SSH user ("github+deploy", like file transfer), which then is the only
// candidate. Access is reused or requested like connect, and the service runs on the git host with the profile's
// credential.
func (s *session) gitOp(ctx context.Context, gc gitproto.Command) int {
	return s.gitRemoteOp(ctx, gitRequest{service: gc.Service, path: gc.Path, write: gc.Write()})
}

// gitLFS serves git-lfs-transfer like a git service (ADR-0065): download needs git-read, upload git-write, and the
// profile must have opted into Git LFS. A profile that may not do it answers like an unknown repository (exit 82).
func (s *session) gitLFS(ctx context.Context, lc gitproto.LFSCommand) int {
	return s.gitRemoteOp(ctx, gitRequest{service: lc.Service, path: lc.Path, write: lc.Write(), lfsOp: lc.Operation})
}

func (s *session) gitRemoteOp(ctx context.Context, gc gitRequest) int {
	if s.pty != nil {
		return s.fail(grammar.Usage("git operations do not use a terminal"))
	}
	tgt, err := gitproto.SplitPath(gc.path)
	if err != nil {
		return s.fail(grammar.Usage("invalid repository path: use <remote>/<owner>/<repository>.git"))
	}
	// Without "+" the SSH user is ignored, as before. With it, the user only narrows the choice; identity is the key.
	userRemote, profile, named := strings.Cut(s.c.ClientUser, "+")
	if named && (userRemote != tgt.Remote || !inventory.ValidAlias(profile)) {
		return s.fail(grammar.Usage(gitProfileUsage))
	}
	vs, err := s.snap.ResolveServer(s.c.AgentID, tgt.Remote)
	if err != nil || !s.isGitRemote(ctx, vs.Server.ID) {
		return s.fail(errRepoNotFound())
	}
	need := inventory.CapGitRead
	if gc.write {
		need = inventory.CapGitWrite
	}
	active := s.activeGrants(ctx)
	var cands []accessCandidate
	for _, vr := range vs.Roles {
		if named && vr.Role.Name != profile {
			continue
		}
		role, err := s.h.Inventory.GetRole(ctx, vr.Role.ID)
		if err != nil || role.Git == nil || !role.Has(need) || (gc.lfsOp != "" && !role.Git.LFSEnabled()) {
			continue
		}
		// The rules are read again when the channel is registered, after any approval wait: this read only chooses
		// the profile, and the channel runs under the rules RegisterChannel checks (ADR-0067 §1).
		repos, _, err := role.Git.Compile()
		if err != nil || !repos.Match(tgt.Repo) {
			continue
		}
		g := active[vr.Role.ID]
		if g == nil && !vr.Decision.Requestable() {
			continue
		}
		cands = append(cands, accessCandidate{vr: vr, role: role, active: g})
	}
	if len(cands) == 0 {
		return s.fail(errRepoNotFound())
	}
	slices.SortStableFunc(cands, func(a, b accessCandidate) int {
		return cmp.Or(cmp.Compare(a.rank(), b.rank()), cmp.Compare(a.vr.Role.Name, b.vr.Role.Name))
	})
	c := cands[0]
	if c.active == nil && c.vr.Decision.RequireReason {
		// git cannot send a reason: the agent requests access first, then retries the git command.
		return s.fail(grammar.NewError(grammar.ExitInputRequired, fmt.Sprintf(
			"access to %s needs a reason: run ssh <gateway> request %s --role %s --reason '<why>' --wait, then retry",
			tgt.Repo, vs.Server.Alias, c.vr.Role.Name)))
	}
	g, code := s.obtainGrant(ctx, vs, c.vr, grammar.Opts{}, true)
	if g == nil {
		return code
	}
	op := &sshproxy.GitOp{Service: gc.service, Repo: tgt.Repo, Forward: tgt.Forward}
	if gc.lfsOp != "" {
		srv, err := s.h.Inventory.GetServer(ctx, vs.Server.ID)
		if err != nil {
			return s.fail(errRepoNotFound())
		}
		op.LFS = &sshproxy.LFSOp{Operation: gc.lfsOp, Hosts: srv.Git.LFSHosts()}
	}
	// A repository the role no longer covers when the channel is registered gets the open-time answer.
	return s.proxyNotFound(ctx, errRepoNotFound(), &sshproxy.Session{
		ConnectionID: s.c.ID, AgentID: s.c.AgentID, KeyID: s.c.KeyID, SourceIP: s.c.SourceIP.String(), Grant: g,
		Kind: access.KindExec, Env: s.env, Agent: s.ch, AgentReqs: s.reqs, Notify: s.notice, Git: op, AgentSession: s.agentSession,
	})
}
