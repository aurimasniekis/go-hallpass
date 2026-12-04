package access

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/apirules"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

func liveCheck(reg *ChannelReg, in RegisterInput) LiveCheck {
	return LiveCheck{ChannelID: reg.ChannelID, Input: in, Settings: reg.Settings}
}

// recheckDetail runs RecheckLive for one channel and returns "" when it passed, its end detail otherwise.
func (f *fx) recheckDetail(reg *ChannelReg, in RegisterInput) string {
	f.t.Helper()
	res, err := f.svc.RecheckLive(f.ctx, reg.Role.ID, []LiveCheck{liveCheck(reg, in)})
	must(f.t, err)
	if slices.Contains(res.Passed, reg.ChannelID) {
		if _, ok := res.Ended[reg.ChannelID]; ok {
			f.t.Fatalf("channel both passed and ended: %+v", res)
		}
		return ""
	}
	d, ok := res.Ended[reg.ChannelID]
	if !ok {
		f.t.Fatalf("channel neither passed nor ended: %+v", res)
	}
	return d
}

var sshCaps = []string{inventory.CapExec, inventory.CapFileTransfer, inventory.CapPTY, inventory.CapShell}

// sshSetup gives the fixture's role every SSH capability and returns a grant and a connection.
func (f *fx) sshSetup() (*Grant, string) {
	f.t.Helper()
	f.updateRole(inventory.RoleInput{Capabilities: ptr(sshCaps), MaxConcurrent: ptr(50), MaxConcurrentPerAgent: ptr(50)})
	return f.grant(time.Hour), f.conn()
}

// gitSetup switches the fixture to a git remote whose profile has git-read, git-write and Git LFS, and returns a grant
// and a connection.
func (f *fx) gitSetup() (*Grant, string) {
	f.t.Helper()
	srv, err := f.inv.CreateServer(f.ctx, admin, inventory.ServerInput{Kind: ptr(inventory.KindGit), Alias: ptr("github"), Address: ptr("10.0.0.2")})
	must(f.t, err)
	f.srv = srv
	f.role, err = f.inv.CreateRole(f.ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr("deploy"), RemoteUser: ptr("git"),
		Capabilities: ptr(readWrite), MaxConcurrent: ptr(50), MaxConcurrentPerAgent: ptr(50), Git: gitRules()})
	must(f.t, err)
	return f.grant(time.Hour), f.conn()
}

func gitRules() *inventory.GitRules {
	return &inventory.GitRules{Repos: []string{"acme/*"}, Push: gitproto.RefRules{Branches: []string{"main", "feature/*"}},
		LFS: &inventory.GitLFSRules{Enabled: true, MaxBatches: 5}}
}

func withGit(mut func(*inventory.GitRules)) *inventory.GitRules {
	g := gitRules()
	mut(g)
	return g
}

// readOnly is the git profile after git-write was removed (push rules need git-write).
func readOnly() inventory.RoleInput {
	return inventory.RoleInput{Capabilities: ptr([]string{inventory.CapGitRead}), Git: withGit(func(g *inventory.GitRules) { g.Push = gitproto.RefRules{} })}
}

// apiSetup switches the fixture to an API target and returns a grant and a connection.
func (f *fx) apiSetup() (*Grant, string) {
	f.t.Helper()
	srv, err := f.inv.CreateServer(f.ctx, admin, inventory.ServerInput{Alias: ptr("gh"), Kind: ptr(inventory.KindAPI),
		API: &inventory.APITarget{Hosts: []string{"api.example.com"}}})
	must(f.t, err)
	f.srv = srv
	f.role, err = f.inv.CreateRole(f.ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr("read"),
		API: &inventory.APIRules{Rules: []apirules.Rule{{Effect: apirules.Allow, Methods: []string{"GET"}}}}})
	must(f.t, err)
	return f.grant(time.Hour), f.conn()
}

type recheckCase struct {
	name  string
	setup func(f *fx) (*Grant, string)
	in    func(f *fx, g *Grant, conn string) RegisterInput
	// change edits the role (or anything else) after the channel registered; nil re-saves the role unchanged.
	change func(f *fx)
	want   string // "" passes
}

func (f *fx) input(g *Grant, conn, kind string, pty bool) RegisterInput {
	return RegisterInput{ConnectionID: conn, AgentID: f.agent.ID, KeyID: f.keyID, GrantID: g.ID, Kind: kind, PTY: pty}
}

func shellIn(f *fx, g *Grant, c string) RegisterInput { return f.input(g, c, KindShell, true) }
func execIn(f *fx, g *Grant, c string) RegisterInput  { return f.input(g, c, KindExec, false) }
func sftpIn(f *fx, g *Grant, c string) RegisterInput {
	in := f.input(g, c, KindExec, false)
	in.Subsystem = "sftp"
	return in
}

func gitIn(service, op string) func(f *fx, g *Grant, c string) RegisterInput {
	return func(f *fx, g *Grant, c string) RegisterInput {
		in := f.input(g, c, KindExec, false)
		in.GitService, in.GitRepo, in.GitLFSOperation = service, "acme/api", op
		return in
	}
}

func apiIn(f *fx, g *Grant, c string) RegisterInput {
	in := f.input(g, c, KindExec, false)
	in.APIHost = "api.example.com"
	return in
}

func edit(in inventory.RoleInput) func(f *fx) { return func(f *fx) { f.updateRole(in) } }

// ADR-0067 item 2, every row of the table: the admission check (checkChannel) and the settings fingerprint of each
// channel kind, with the classified end detail (item 11). Fields outside the table end nothing (item 3).
func TestRecheckLiveTable(t *testing.T) {
	fetch, push := gitIn(gitproto.UploadPack, ""), gitIn(gitproto.ReceivePack, "")
	archive := gitIn(gitproto.UploadArchive, "")
	lfsDown, lfsUp := gitIn(gitproto.LFSTransfer, gitproto.LFSDownload), gitIn(gitproto.LFSTransfer, gitproto.LFSUpload)
	ssh, git := (*fx).sshSetup, (*fx).gitSetup
	cases := []recheckCase{
		// shell, exec
		{"shell: identical re-save", ssh, shellIn, nil, ""},
		{"shell: cosmetic edit", ssh, shellIn, edit(inventory.RoleInput{Description: ptr("x"), DisplayName: ptr("Inspect"), RestrictionNotes: ptr("n")}), ""},
		{"shell: env_allow, durations, limits, approvals, retention", ssh, shellIn, edit(inventory.RoleInput{EnvAllow: ptr([]string{"LANG"}),
			MaxConcurrent: ptr(1), MaxConcurrentPerAgent: ptr(1), MaxDuration: ptr(2 * time.Hour), ApprovalsRequired: ptr(2),
			ApprovalChannels: ptr([]string{"web"}), RetentionClass: ptr("short"), Labels: ptr(map[string]string{"team": "sre"})}), ""},
		{"shell: shell removed", ssh, shellIn, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec, inventory.CapPTY})}), DetailCapabilityRemoved},
		{"shell: pty removed", ssh, shellIn, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec, inventory.CapShell})}), DetailCapabilityRemoved},
		{"shell: remote_user", ssh, shellIn, edit(inventory.RoleInput{RemoteUser: ptr("deploy")}), DetailSettingsChanged},
		{"shell: recording_mode", ssh, shellIn, edit(inventory.RoleInput{RecordingMode: ptr("best_effort")}), DetailSettingsChanged},
		{"shell: record_input", ssh, shellIn, edit(inventory.RoleInput{RecordInput: ptr(true)}), DetailSettingsChanged},
		{"exec: exec removed", ssh, execIn, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapShell, inventory.CapPTY})}), DetailCapabilityRemoved},
		{"exec: shell removed", ssh, execIn, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec})}), ""},
		{"exec: record_input", ssh, execIn, edit(inventory.RoleInput{RecordInput: ptr(true)}), DetailSettingsChanged},
		// SFTP
		{"sftp: identical re-save", ssh, sftpIn, nil, ""},
		{"sftp: file-transfer removed", ssh, sftpIn, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec})}), DetailCapabilityRemoved},
		{"sftp: recording_mode", ssh, sftpIn, edit(inventory.RoleInput{RecordingMode: ptr("best_effort")}), DetailSettingsChanged},
		{"sftp: remote_user", ssh, sftpIn, edit(inventory.RoleInput{RemoteUser: ptr("deploy")}), DetailSettingsChanged},
		{"sftp: record_input is not used", ssh, sftpIn, edit(inventory.RoleInput{RecordInput: ptr(true)}), ""},
		// git fetch, archive
		{"fetch: identical re-save", git, fetch, nil, ""},
		{"fetch: git-read removed", git, fetch, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapGitWrite})}), DetailCapabilityRemoved},
		{"fetch: repository narrowed", git, fetch, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Repos = []string{"acme/web"} })}), DetailRepositoryNotCovered},
		{"fetch: repository patterns reordered", git, fetch, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Repos = []string{"other/x", "acme/*"} })}), ""},
		{"fetch: remote_user", git, fetch, edit(inventory.RoleInput{RemoteUser: ptr("deploy")}), DetailSettingsChanged},
		{"fetch: push rules are not used", git, fetch, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.AllowForcePush = true })}), ""},
		{"fetch: git-write removed", git, fetch, edit(readOnly()), ""},
		{"archive: git-read removed", git, archive, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapGitWrite})}), DetailCapabilityRemoved},
		// git push
		{"push: identical re-save", git, push, nil, ""},
		{"push: git-write removed", git, push, edit(readOnly()), DetailCapabilityRemoved},
		{"push: git-read removed", git, push, edit(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapGitWrite})}), ""},
		{"push: repository narrowed", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Repos = []string{"acme/web"} })}), DetailRepositoryNotCovered},
		{"push: branch added (widening)", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.Branches = append(g.Push.Branches, "dev") })}), DetailSettingsChanged},
		{"push: branches reordered and duplicated", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.Branches = []string{"feature/*", "main", "main"} })}), ""},
		{"push: protected_branches", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.ProtectedBranches = []string{"main"} })}), DetailSettingsChanged},
		{"push: tags", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.Tags = []string{"v*"} })}), DetailSettingsChanged},
		{"push: allow_delete", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.AllowDelete = true })}), DetailSettingsChanged},
		{"push: allow_force_push", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.AllowForcePush = true })}), DetailSettingsChanged},
		{"push: remote_user", git, push, edit(inventory.RoleInput{RemoteUser: ptr("deploy")}), DetailSettingsChanged},
		{"push: thin_push_bases is not fingerprinted", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.ThinPushBases = true })}), ""},
		{"push: LFS limits are not used", git, push, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.LFS.MaxBatches = 1 })}), ""},
		// Git LFS
		{"lfs: identical re-save", git, lfsDown, nil, ""},
		{"lfs: disabled", git, lfsDown, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.LFS.Enabled = false })}), DetailLFSDisabled},
		{"lfs: block removed", git, lfsUp, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.LFS = nil })}), DetailLFSDisabled},
		{"lfs: max_batches", git, lfsDown, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.LFS.MaxBatches = 6 })}), DetailSettingsChanged},
		{"lfs: max_object_bytes", git, lfsUp, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.LFS.MaxObjectBytes = 4 << 20 })}), DetailSettingsChanged},
		{"lfs: upload without git-write", git, lfsUp, edit(readOnly()), DetailCapabilityRemoved},
		{"lfs: download without git-write", git, lfsDown, edit(readOnly()), ""},
		{"lfs: repository narrowed", git, lfsDown, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Repos = []string{"acme/web"} })}), DetailRepositoryNotCovered},
		{"lfs: push rules are not used", git, lfsUp, edit(inventory.RoleInput{Git: withGit(func(g *inventory.GitRules) { g.Push.AllowDelete = true })}), ""},
		// API tunnel channels: admission only (the rules apply per request)
		{"api: identical re-save", (*fx).apiSetup, apiIn, nil, ""},
		{"api: rules changed", (*fx).apiSetup, apiIn, edit(inventory.RoleInput{API: &inventory.APIRules{Rules: []apirules.Rule{{Effect: apirules.Allow, Methods: []string{"POST"}}}}}), ""},
		{"api: role disabled", (*fx).apiSetup, apiIn, func(f *fx) {
			_, err := f.inv.SetRoleEnabled(f.ctx, admin, f.role.ID, false)
			must(f.t, err)
		}, DetailAccessEnded},
		// The rest of checkChannel
		{"grant revoked", ssh, execIn, func(f *fx) {
			var id string
			must(f.t, f.s.ReadDB().QueryRowContext(f.ctx, `SELECT id FROM grants WHERE role_id = ? AND state = 'active'`, f.role.ID).Scan(&id))
			_, err := f.svc.RevokeGrant(f.ctx, f.approver, id, "")
			must(f.t, err)
		}, DetailAccessEnded},
		{"lockdown", ssh, execIn, func(f *fx) { must(f.t, f.svc.SetLockdown(f.ctx, admin, true)) }, DetailAccessEnded},
		{"key revoked", ssh, execIn, func(f *fx) {
			_, err := f.agents.RevokeKey(f.ctx, admin, f.agent.ID, f.keyID, "")
			must(f.t, err)
		}, DetailAccessEnded},
		{"role deleted", ssh, execIn, func(f *fx) { must(f.t, f.inv.DeleteRole(f.ctx, admin, f.role.ID)) }, DetailAccessEnded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			g, conn := c.setup(f)
			in := c.in(f, g, conn)
			reg, err := f.svc.RegisterChannel(f.ctx, in)
			must(t, err)
			if d := f.recheckDetail(reg, in); d != "" {
				t.Fatalf("unchanged role: %s", d)
			}
			if c.change == nil {
				f.updateRole(inventory.RoleInput{})
			} else {
				c.change(f)
			}
			if got := f.recheckDetail(reg, in); got != c.want {
				t.Fatalf("detail = %q, want %q", got, c.want)
			}
		})
	}
}

// Web terminals (ADR-0055) are re-checked as shells, with the console checks.
func TestRecheckLiveConsole(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(f *fx, opID string)
		want   string
	}{
		{"identical re-save", func(f *fx, _ string) { f.updateRole(inventory.RoleInput{}) }, ""},
		{"shell removed", func(f *fx, _ string) {
			f.updateRole(inventory.RoleInput{Capabilities: ptr([]string{inventory.CapExec, inventory.CapPTY})})
		}, DetailCapabilityRemoved},
		{"remote_user", func(f *fx, _ string) { f.updateRole(inventory.RoleInput{RemoteUser: ptr("root")}) }, DetailSettingsChanged},
		{"operator no longer an administrator", func(f *fx, opID string) { setRoles(f.t, f.s, opID, "viewer") }, DetailAccessEnded},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			opID := insertOperator(t, f.s, "administrator")
			g, err := f.svc.OpenConsole(f.ctx, OpenConsoleInput{Operator: policy.OperatorInfo{ID: opID}, ServerID: f.srv.ID, RoleID: f.role.ID, Duration: time.Hour})
			must(t, err)
			conn := f.consoleConn(opID)
			in := RegisterInput{ConnectionID: conn, AgentID: ConsoleAgentID, KeyID: ConsoleKeyID, GrantID: g.ID, Kind: KindShell, PTY: true, OperatorID: opID}
			reg, err := f.svc.RegisterChannel(f.ctx, in)
			must(t, err)
			c.change(f, opID)
			if got := f.recheckDetail(reg, in); got != c.want {
				t.Fatalf("detail = %q, want %q", got, c.want)
			}
		})
	}
}

// A channel opened in the last MinRemainingToConnect of its grant is not ended by a re-check: that margin is for new
// channels, expiry ends live ones.
func TestRecheckLiveIgnoresConnectMargin(t *testing.T) {
	f := newFx(t)
	g := f.grant(5 * time.Minute)
	in := f.input(g, f.conn(), KindExec, false)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	f.clk.Set(g.ExpiresAt.Add(-time.Second))
	if d := f.recheckDetail(reg, in); d != "" {
		t.Fatalf("live channel inside the connect margin: %s", d)
	}
}

// Failures fail closed (item 13): a role that cannot be read is an error; rules that do not compile, an unknown
// fingerprint kind or a missing fingerprint end the channel with check_failed.
func TestRecheckLiveFailsClosed(t *testing.T) {
	t.Run("unknown role", func(t *testing.T) {
		f := newFx(t)
		if _, err := f.svc.RecheckLive(f.ctx, "rol_missing", []LiveCheck{{ChannelID: "chn_x"}}); err == nil {
			t.Fatal("re-check of an unknown role succeeded")
		}
	})
	t.Run("rules that do not compile", func(t *testing.T) {
		f := newFx(t)
		g, conn := f.gitSetup()
		in := gitIn(gitproto.ReceivePack, "")(f, g, conn)
		reg, err := f.svc.RegisterChannel(f.ctx, in)
		must(t, err)
		must(t, f.s.W().Tx(f.ctx, func(tx *store.Tx) error {
			_, err := tx.SQL.ExecContext(f.ctx, `UPDATE server_roles SET git_rules_json = '{"repos":["acme/*"],"push":{"branches":["[x"]}}', version = version + 1 WHERE id = ?`, f.role.ID)
			return err
		}))
		if d := f.recheckDetail(reg, in); d != DetailCheckFailed {
			t.Fatalf("detail = %q, want check_failed", d)
		}
	})
	t.Run("fingerprint missing", func(t *testing.T) {
		f := newFx(t)
		g, conn := f.sshSetup()
		in := execIn(f, g, conn)
		reg, err := f.svc.RegisterChannel(f.ctx, in)
		must(t, err)
		reg.Settings = ""
		if d := f.recheckDetail(reg, in); d != DetailSettingsChanged {
			t.Fatalf("detail = %q, want settings_changed", d)
		}
	})
	t.Run("canceled", func(t *testing.T) {
		f := newFx(t)
		g, conn := f.sshSetup()
		in := execIn(f, g, conn)
		reg, err := f.svc.RegisterChannel(f.ctx, in)
		must(t, err)
		ctx, cancel := context.WithCancel(f.ctx)
		cancel()
		res, err := f.svc.RecheckLive(ctx, f.role.ID, []LiveCheck{liveCheck(reg, in)})
		if err == nil || len(res.Passed) != 0 {
			t.Fatalf("canceled re-check = %+v, %v", res, err)
		}
	})
}

// Item 7: the channels are checked in batches of at most RecheckBatch per read transaction, each verifying the policy
// and role version of step 1; a move between batches restarts the pass from step 1, and the result carries the
// version step 1 read. Every read transaction stays within the HP-DB-004 budget (storetest guards named read
// transactions, which RecheckLive uses).
func TestRecheckLiveBatchesAndRestarts(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	in := execIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	const n = 5*RecheckBatch + 3
	checks := make([]LiveCheck, n)
	for i := range checks {
		checks[i] = liveCheck(reg, in)
		checks[i].ChannelID = fmt.Sprintf("chn_%04d", i)
	}
	var steps []int
	f.svc.recheckStep = func(s int) { steps = append(steps, s) }
	res, err := f.svc.RecheckLive(f.ctx, f.role.ID, checks)
	must(t, err)
	if len(res.Passed) != n || len(res.Ended) != 0 {
		t.Fatalf("passed %d, ended %d", len(res.Passed), len(res.Ended))
	}
	if want := []int{0, 1, 2, 3, 4, 5, 6}; !slices.Equal(steps, want) {
		t.Fatalf("steps %v, want %v (step 1, then %d batches)", steps, want, 6)
	}

	for _, move := range []struct {
		name string
		do   func()
	}{
		{"role version", func() { f.updateRole(inventory.RoleInput{}) }},
		{"policy version", func() {
			_, err := f.pol.CreateRule(f.ctx, admin, policy.Rule{Name: "extra", Effect: policy.EffectAllow, Level: policy.LevelRequestable, Enabled: true,
				Subjects: policy.SubjectSelector{AgentGroups: []string{"other"}}, Targets: policy.TargetSelector{All: true}, Roles: policy.RoleSelector{All: true}})
			must(t, err)
		}},
	} {
		t.Run(move.name, func(t *testing.T) {
			steps = nil
			moved := false
			f.svc.recheckStep = func(s int) {
				steps = append(steps, s)
				if s == 1 && !moved { // between the first and the second batch
					moved = true
					move.do()
				}
			}
			before, err := f.inv.GetRole(f.ctx, f.role.ID)
			must(t, err)
			res, err := f.svc.RecheckLive(f.ctx, f.role.ID, checks)
			must(t, err)
			after, err := f.inv.GetRole(f.ctx, f.role.ID)
			must(t, err)
			if len(res.Passed) != n || res.RoleVersion != after.Version {
				t.Fatalf("passed %d, version %d (before %d, after %d)", len(res.Passed), res.RoleVersion, before.Version, after.Version)
			}
			if want := []int{0, 1, 0, 1, 2, 3, 4, 5, 6}; !slices.Equal(steps, want) {
				t.Fatalf("steps %v, want a restart from step 1 after the first batch %v", steps, want)
			}
		})
	}
	f.svc.recheckStep = nil
}

// A role that keeps moving makes RecheckLive give up with an error (the caller fails closed) instead of looping.
func TestRecheckLiveGivesUpWhenRoleKeepsMoving(t *testing.T) {
	f := newFx(t)
	g, conn := f.sshSetup()
	in := execIn(f, g, conn)
	reg, err := f.svc.RegisterChannel(f.ctx, in)
	must(t, err)
	f.svc.recheckStep = func(s int) {
		if s == 0 {
			f.updateRole(inventory.RoleInput{})
		}
	}
	if _, err := f.svc.RecheckLive(f.ctx, f.role.ID, []LiveCheck{liveCheck(reg, in)}); err == nil {
		t.Fatal("RecheckLive succeeded while the role moved on every attempt")
	}
	f.svc.recheckStep = nil
}
