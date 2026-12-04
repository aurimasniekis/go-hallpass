package access

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
)

// gitFx switches the fixture to a git remote with a profile holding caps, and returns a registered push channel
// on acme/api under a new grant.
func (f *fx) gitPush(caps []string) (*ChannelReg, RegisterInput) {
	f.t.Helper()
	srv, err := f.inv.CreateServer(f.ctx, admin, inventory.ServerInput{Kind: ptr(inventory.KindGit), Alias: ptr("github"), Address: ptr("10.0.0.2")})
	must(f.t, err)
	f.srv = srv
	f.role, err = f.inv.CreateRole(f.ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr("push"), RemoteUser: ptr("git"),
		Capabilities: ptr(caps), MaxConcurrent: ptr(1), MaxConcurrentPerAgent: ptr(1),
		Git: &inventory.GitRules{Repos: []string{"acme/*"}, Push: gitproto.RefRules{Branches: []string{"**"}}}})
	must(f.t, err)
	g := f.grant(time.Hour)
	in := RegisterInput{ConnectionID: f.conn(), AgentID: f.agent.ID, KeyID: f.keyID, GrantID: g.ID, Kind: KindExec,
		GitService: gitproto.ReceivePack, GitRepo: "acme/api"}
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(f.t, err)
	return reg, in
}

func (f *fx) updateRole(in inventory.RoleInput) {
	f.t.Helper()
	r, err := f.inv.GetRole(f.ctx, f.role.ID)
	must(f.t, err)
	in.Version = r.Version
	_, err = f.inv.UpdateRole(f.ctx, admin, f.role.ID, in)
	must(f.t, err)
}

var readWrite = []string{inventory.CapGitRead, inventory.CapGitWrite}

// RevalidateGit (R-17, ADR-0064 §4.1): the checks of RegisterChannel except concurrency, git-read in both the grant's
// snapshot and the current role, and the current role's repository patterns.
func TestRevalidateGit(t *testing.T) {
	t.Run("passes without a concurrency slot", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		// The push channel holds the role's only slot: a new channel is refused, the revalidation is not.
		if _, err := f.svc.RegisterChannel(f.ctx, in); !errors.Is(err, ErrConcurrencyLimit) {
			t.Fatalf("second channel: %v", err)
		}
		role, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead)
		if err != nil || role.ID != f.role.ID {
			t.Fatalf("RevalidateGit = %v, %v", role, err)
		}
	})
	t.Run("git-read removed from the role", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		f.updateRole(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapGitWrite})})
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrCapability) {
			t.Fatalf("RevalidateGit = %v, want ErrCapability", err)
		}
	})
	t.Run("git-read not in the grant", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush([]string{inventory.CapGitWrite})
		f.updateRole(inventory.RoleInput{Capabilities: ptr(readWrite)}) // added after the grant was issued
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrCapability) {
			t.Fatalf("RevalidateGit = %v, want ErrCapability", err)
		}
	})
	t.Run("channel capability removed", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		f.updateRole(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapGitRead}),
			Git: &inventory.GitRules{Repos: []string{"acme/*"}}})
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrAccessEnded) {
			t.Fatalf("RevalidateGit = %v, want ErrAccessEnded", err)
		}
	})
	t.Run("repository no longer covered", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		f.updateRole(inventory.RoleInput{Git: &inventory.GitRules{Repos: []string{"acme/web"}, Push: gitproto.RefRules{Branches: []string{"**"}}}})
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrNotFoundOrForbidden) {
			t.Fatalf("RevalidateGit = %v, want ErrNotFoundOrForbidden", err)
		}
	})
	t.Run("registration of another session", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		other := *reg
		other.SessionID = "ses_other"
		if _, err := f.svc.RevalidateGit(f.ctx, &other, in, inventory.CapGitRead); !errors.Is(err, ErrAccessEnded) {
			t.Fatalf("RevalidateGit = %v, want ErrAccessEnded", err)
		}
	})
	t.Run("lockdown", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		must(t, f.svc.SetLockdown(f.ctx, admin, true))
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrLockdown) {
			t.Fatalf("RevalidateGit = %v, want ErrLockdown", err)
		}
	})
	t.Run("agent key revoked", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		_, err := f.agents.RevokeKey(f.ctx, admin, f.agent.ID, f.keyID, "")
		must(t, err)
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); err == nil {
			t.Fatal("RevalidateGit passed with a revoked agent key")
		}
	})
	t.Run("grant revoked", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		_, err := f.svc.RevokeGrant(f.ctx, f.approver, reg.Grant.ID, "")
		must(t, err)
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); err == nil {
			t.Fatal("RevalidateGit passed with a revoked grant")
		}
	})
	t.Run("grant expiring", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		f.clk.Advance(time.Hour - time.Second)
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrAccessEnded) {
			t.Fatalf("RevalidateGit = %v, want ErrAccessEnded", err)
		}
	})
	t.Run("storage below reserve", func(t *testing.T) {
		var low atomic.Bool
		f := newFxWith(t, func(o *Options) {
			o.StorageReserve = func() error {
				if low.Load() {
					return errors.New("low")
				}
				return nil
			}
		})
		reg, in := f.gitPush(readWrite)
		low.Store(true)
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); !errors.Is(err, ErrStorageUnavailable) {
			t.Fatalf("RevalidateGit = %v, want ErrStorageUnavailable", err)
		}
	})
	// An LFS channel is never revalidated (the LFS path does not fetch bases); the entry guard refuses it even when
	// every other check would pass, so the input is made valid first (LFS opted in, capabilities held).
	t.Run("LFS service or operation", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		f.updateRole(inventory.RoleInput{Git: &inventory.GitRules{Repos: []string{"acme/*"}, Push: gitproto.RefRules{Branches: []string{"**"}},
			LFS: &inventory.GitLFSRules{Enabled: true}}})
		if _, err := f.svc.RevalidateGit(f.ctx, reg, in, inventory.CapGitRead); err != nil {
			t.Fatalf("control: RevalidateGit = %v", err)
		}
		for _, c := range []struct{ name, svc, op string }{
			{"lfs service", gitproto.LFSTransfer, gitproto.LFSDownload},
			{"lfs service upload", gitproto.LFSTransfer, gitproto.LFSUpload},
			{"lfs service without operation", gitproto.LFSTransfer, ""},
			{"lfs operation on upload-pack", gitproto.UploadPack, gitproto.LFSDownload},
			{"lfs operation on receive-pack", gitproto.ReceivePack, gitproto.LFSUpload},
		} {
			lin := in
			lin.GitService, lin.GitLFSOperation = c.svc, c.op
			if _, err := f.svc.RevalidateGit(f.ctx, reg, lin, inventory.CapGitRead); !errors.Is(err, ErrNotFoundOrForbidden) {
				t.Fatalf("%s: RevalidateGit = %v, want ErrNotFoundOrForbidden", c.name, err)
			}
		}
	})
	t.Run("another channel's input", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		other := in
		other.AgentID = "agt_other"
		if _, err := f.svc.RevalidateGit(f.ctx, reg, other, inventory.CapGitRead); !IsNotFoundOrForbidden(err) {
			t.Fatalf("RevalidateGit = %v, want not found", err)
		}
		other = in
		other.GrantID = "grt_other"
		if _, err := f.svc.RevalidateGit(f.ctx, reg, other, inventory.CapGitRead); !IsNotFoundOrForbidden(err) {
			t.Fatalf("RevalidateGit = %v, want not found", err)
		}
	})
}

// RegisterChannel (R-19 T2a, ADR-0067 §1): a git channel is admitted against the role row read in the registering
// transaction, so a role edited after sshfront chose it (during an approval wait) applies: the repository patterns are
// re-matched and the push rules are compiled from that row.
func TestRegisterChannelGitRulesFromCurrentRole(t *testing.T) {
	update := func(f *fx, reg *ChannelReg, rules *inventory.GitRules) {
		f.t.Helper()
		must(f.t, f.svc.CloseChannel(f.ctx, reg, CloseInfo{Reason: "exit"})) // free the role's only slot
		f.updateRole(inventory.RoleInput{Git: rules})
	}
	t.Run("repository no longer covered", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		update(f, reg, &inventory.GitRules{Repos: []string{"acme/web"}, Push: gitproto.RefRules{Branches: []string{"**"}},
			LFS: &inventory.GitLFSRules{Enabled: true}})
		for _, c := range []struct{ svc, op string }{
			{gitproto.ReceivePack, ""}, {gitproto.UploadPack, ""},
			{gitproto.LFSTransfer, gitproto.LFSDownload}, {gitproto.LFSTransfer, gitproto.LFSUpload},
		} {
			in.GitService, in.GitLFSOperation = c.svc, c.op
			reg, err := f.svc.RegisterChannel(f.ctx, in)
			if err == nil { // admitted by mistake: free the role's only slot so the next case is not masked
				must(t, f.svc.CloseChannel(f.ctx, reg, CloseInfo{Reason: "exit"}))
			}
			if !errors.Is(err, ErrNotFoundOrForbidden) {
				t.Fatalf("%s %s: RegisterChannel = %v, want ErrNotFoundOrForbidden", c.svc, c.op, err)
			}
		}
		in.GitService, in.GitLFSOperation, in.GitRepo = gitproto.UploadPack, "", "acme/web"
		reg, err := f.svc.RegisterChannel(f.ctx, in)
		must(t, err)
		if reg.GitPush != nil {
			t.Fatal("push rules on a fetch channel")
		}
	})
	t.Run("push rules from the current row", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		update(f, reg, &inventory.GitRules{Repos: []string{"acme/*"}, Push: gitproto.RefRules{Branches: []string{"**"}, ProtectedBranches: []string{"main"}}})
		reg, err := f.svc.RegisterChannel(f.ctx, in)
		must(t, err)
		u := gitproto.RefUpdate{Old: strings.Repeat("1", 40), New: strings.Repeat("2", 40), Ref: "refs/heads/main"}
		if reg.GitPush == nil || reg.GitPush.Check(u) == nil {
			t.Fatalf("push rules %+v allow a protected branch", reg.GitPush)
		}
		if u.Ref = "refs/heads/feature"; reg.GitPush.Check(u) != nil {
			t.Fatal("push rules refuse an allowed branch")
		}
	})
	t.Run("role without git rules", func(t *testing.T) {
		f := newFx(t)
		reg, in := f.gitPush(readWrite)
		must(t, f.svc.CloseChannel(f.ctx, reg, CloseInfo{Reason: "exit"}))
		must(t, f.svc.s.W().Exec(f.ctx, `UPDATE server_roles SET git_rules_json = NULL WHERE id = ?`, f.role.ID))
		if _, err := f.svc.RegisterChannel(f.ctx, in); !errors.Is(err, ErrNotFoundOrForbidden) {
			t.Fatalf("RegisterChannel = %v, want ErrNotFoundOrForbidden", err)
		}
	})
}
