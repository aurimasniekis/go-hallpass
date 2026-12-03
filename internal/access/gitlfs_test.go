package access

import (
	"errors"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
)

// Git LFS channels (ADR-0065) are revalidated like git: download needs git-read, upload git-write, and the current
// profile must have opted into Git LFS; the channel row records the service and the operation.
func TestRegisterChannelGitLFS(t *testing.T) {
	f := newFx(t)
	var err error
	f.srv, err = f.inv.CreateServer(f.ctx, admin, inventory.ServerInput{Kind: ptr(inventory.KindGit), Alias: ptr("github"), Address: ptr("10.0.0.2")})
	must(t, err)
	rules := func(lfs bool) *inventory.GitRules {
		return &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}},
			LFS: &inventory.GitLFSRules{Enabled: lfs}}
	}
	f.role, err = f.inv.CreateRole(f.ctx, admin, f.srv.ID, inventory.RoleInput{Alias: ptr("deploy"),
		Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}), Git: rules(false)})
	must(t, err)
	g := f.grant(time.Hour)
	conn := f.conn()
	reg := func(svc, op string) (*ChannelReg, error) {
		return f.svc.RegisterChannel(f.ctx, RegisterInput{ConnectionID: conn, AgentID: f.agent.ID, KeyID: f.keyID, GrantID: g.ID,
			Kind: KindExec, GitService: svc, GitRepo: "acme/api", GitLFSOperation: op})
	}
	closeCh := func(r *ChannelReg) {
		exit := 0
		must(t, f.svc.CloseChannel(f.ctx, r, CloseInfo{Reason: "exit", ExitStatus: &exit}))
	}
	update := func(caps []string, lfs bool) {
		cur, err := f.inv.GetRole(f.ctx, f.role.ID)
		must(t, err)
		in := inventory.RoleInput{Version: cur.Version, Capabilities: ptr(caps), Git: rules(lfs)}
		if len(caps) == 1 && caps[0] == inventory.CapGitRead {
			in.Git.Push = gitproto.RefRules{}
		}
		_, err = f.inv.UpdateRole(f.ctx, admin, f.role.ID, in)
		must(t, err)
	}

	for _, op := range []string{gitproto.LFSDownload, gitproto.LFSUpload} {
		if _, err := reg(gitproto.LFSTransfer, op); !errors.Is(err, ErrCapability) {
			t.Fatalf("%s without the profile's opt-in: %v", op, err)
		}
	}
	update([]string{inventory.CapGitRead, inventory.CapGitWrite}, true)
	for _, op := range []string{gitproto.LFSDownload, gitproto.LFSUpload} {
		r, err := reg(gitproto.LFSTransfer, op)
		if err != nil {
			t.Fatalf("%s: %v", op, err)
		}
		row, err := f.s.R().GetChannel(f.ctx, r.ChannelID)
		must(t, err)
		if row.GitService.String != gitproto.LFSTransfer || row.GitLfsOperation.String != op || row.GitRepo.String != "acme/api" {
			t.Fatalf("channel row %+v", row)
		}
		closeCh(r)
	}
	for _, c := range [][2]string{{gitproto.LFSTransfer, ""}, {gitproto.LFSTransfer, "push"}, {gitproto.UploadPack, gitproto.LFSDownload}} {
		if _, err := reg(c[0], c[1]); !errors.Is(err, ErrCapability) {
			t.Fatalf("%q %q accepted: %v", c[0], c[1], err)
		}
	}
	// git-write removed from the profile: uploads stop, downloads go on.
	update([]string{inventory.CapGitRead}, true)
	if _, err := reg(gitproto.LFSTransfer, gitproto.LFSUpload); !errors.Is(err, ErrCapability) {
		t.Fatalf("upload without git-write: %v", err)
	}
	r, err := reg(gitproto.LFSTransfer, gitproto.LFSDownload)
	must(t, err)
	closeCh(r)
	// The opt-in withdrawn: nothing.
	update([]string{inventory.CapGitRead}, false)
	if _, err := reg(gitproto.LFSTransfer, gitproto.LFSDownload); !errors.Is(err, ErrCapability) {
		t.Fatalf("download after the opt-in was withdrawn: %v", err)
	}
}
