package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/lfstest"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
)

// T2a of R-19 (ADR-0067 §1): a git command whose access request waits for approval runs under the access profile as
// it is when the channel is registered, after the wait, not as it was when the profile was chosen. Each test edits
// the profile while the request is pending, then approves it.

// manualApproval switches the test rule to manual approval, ends the agent's active grants (so the next command must
// request access and wait) and returns an operator who may approve.
func (g *gw) manualApproval() policy.OperatorInfo {
	g.t.Helper()
	ctx := context.Background()
	g.requestable()
	opID := "opr_01aaaaaaaaaaaaaaaaaaaaaaaa"
	// Decisions re-read the operator in the decision transaction (SR-23): the approver must be a real operator.
	must(g.t, g.a.Store.W().Exec(ctx, `INSERT INTO operators (id, email, display_name, enabled, provisioned_via, created_at, created_by, updated_at)
		VALUES (?, 'approver@example.com', 'Approver', 1, 'admin', 1, 'test', 1)`, opID))
	must(g.t, g.a.Store.W().Exec(ctx, `INSERT INTO operator_roles (operator_id, role, source) VALUES (?, 'approver', 'manual')`, opID))
	_, err := g.a.Policy.CreateApproverRule(ctx, admin, policy.ApproverRule{Name: "oncall", Enabled: true,
		Operators: policy.OperatorSelector{Operators: []string{opID}}, Targets: policy.TargetSelector{All: true}, Roles: policy.RoleSelector{All: true}})
	must(g.t, err)
	ags, err := g.a.Agents.List(ctx)
	must(g.t, err)
	grants, err := g.a.Access.ActiveGrantsForAgent(ctx, ags[0].ID, "")
	must(g.t, err)
	for _, gr := range grants {
		_, err = g.a.Access.RevokeGrant(ctx, policy.OperatorInfo{ID: "opr_admin", Roles: []string{"administrator"}, Enabled: true}, gr.ID, "test: request again")
		must(g.t, err)
	}
	return policy.OperatorInfo{ID: opID, Roles: []string{"approver"}, Enabled: true}
}

// approveAfter waits for the next pending request, runs edit (the profile change made during the approval wait),
// then approves the request. The returned channel reports the outcome once.
func (g *gw) approveAfter(approver policy.OperatorInfo, edit func() error) <-chan error {
	done := make(chan error, 1)
	go func() {
		ctx := context.Background()
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			var pending string
			if err := g.a.Store.ReadDB().QueryRowContext(ctx, `SELECT id FROM access_requests WHERE state = 'pending'`).Scan(&pending); err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if err := edit(); err != nil {
				done <- fmt.Errorf("edit: %w", err)
				return
			}
			_, err := g.a.Access.Decide(ctx, access.DecideInput{RequestID: pending, Approve: true, Operator: approver, Channel: access.ChannelWeb})
			done <- err
			return
		}
		done <- errors.New("no pending request")
	}()
	return done
}

// editGit replaces the git rules of the profile with the given alias.
func (g *gw) editGit(alias string, rules *inventory.GitRules) func() error {
	return func() error {
		ctx := context.Background()
		var id string
		if err := g.a.Store.ReadDB().QueryRowContext(ctx, `SELECT id FROM server_roles WHERE alias = ?`, alias).Scan(&id); err != nil {
			return err
		}
		r, err := g.a.Inventory.GetRole(ctx, id)
		if err != nil {
			return err
		}
		_, err = g.a.Inventory.UpdateRole(ctx, admin, id, inventory.RoleInput{Version: r.Version, Git: rules})
		return err
	}
}

func approved(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the request was never approved")
	}
}

// Pushes with real git through the gateway (the fixture of the thin-push tests, pushed with --no-thin).
func TestGatewayGitRoleEditedDuringApprovalWait(t *testing.T) {
	branches := gitproto.RefRules{Branches: []string{"**"}}
	for _, tc := range []struct {
		name    string
		before  *inventory.GitRules // the profile when the push starts (nil: the fixture's)
		during  *inventory.GitRules // the profile after the edit made during the wait (nil: no edit)
		force   bool                // the push rewinds main by one commit instead of moving it forward
		refused string              // the agent's output when the push is refused ("" when it must land)
	}{
		{name: "unchanged profile"},
		{name: "unrelated edit", during: &inventory.GitRules{Repos: []string{"acme/**", "other/*"}, Push: branches}},
		{name: "repository no longer covered", during: &inventory.GitRules{Repos: []string{"acme/web"}, Push: branches},
			refused: "repository not found or not permitted"},
		{name: "branch protected", during: &inventory.GitRules{Repos: []string{"acme/**"},
			Push: gitproto.RefRules{Branches: []string{"**"}, ProtectedBranches: []string{"main"}}},
			refused: "hallpass: push refused: refs/heads/main"},
		{name: "force-push allowed", force: true,
			before: &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}, AllowForcePush: true}}},
		{name: "force-push forbidden", force: true,
			before:  &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}, AllowForcePush: true}},
			during:  &inventory.GitRules{Repos: []string{"acme/**"}, Push: branches},
			refused: "hallpass: push refused: refs/heads/main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := setupThinPush(t, thinPushOpts{})
			if tc.before != nil {
				must(t, e.g.editGit("alice", tc.before)())
			}
			approver := e.g.manualApproval()
			edit := func() error { return nil }
			if tc.during != nil {
				edit = e.g.editGit("alice", tc.during)
			}
			done := e.g.approveAfter(approver, edit)
			want, spec := e.merge, "HEAD:main"
			if tc.force {
				want = e.run("rev-parse", e.old+"~1")
				spec = "+" + want + ":refs/heads/main"
			}
			out, code := e.push("--no-thin", "origin", spec)
			approved(t, done)
			if !strings.Contains(out, "req_") {
				t.Fatalf("the push did not wait for approval: %s", out)
			}
			if tc.refused == "" {
				if code != 0 || e.hostRef("main") != want {
					t.Fatalf("push: %d %s; host main %q, want %q", code, out, e.hostRef("main"), want)
				}
				return
			}
			if code == 0 || !strings.Contains(out, tc.refused) {
				t.Fatalf("push: %d %s, want refused with %q", code, out, tc.refused)
			}
			if got := e.hostRef("main"); got != e.old {
				t.Fatalf("host main = %q, want unchanged %q", got, e.old)
			}
		})
	}
}

// A fetch of a repository the profile stopped covering during the wait is refused like an unknown repository (exit
// 82), and nothing reaches the host.
func TestGatewayGitFetchRepositoryDroppedDuringApprovalWait(t *testing.T) {
	g := startGateway(t)
	host := g.gitRemote(map[string]inventory.RoleInput{
		"bot": {Capabilities: ptr([]string{inventory.CapGitRead}), Git: &inventory.GitRules{Repos: []string{"acme/{api,docs}"}}},
	})
	logins := len(host.Logins()) // the credential probe logged in
	done := g.approveAfter(g.manualApproval(), g.editGit("bot", &inventory.GitRules{Repos: []string{"acme/docs"}}))
	_, errOut, code := g.runAs("agent", "git-upload-pack 'github/acme/api.git'")
	approved(t, done)
	if code != 82 || !strings.Contains(errOut, "repository not found or not permitted") {
		t.Fatalf("fetch: %d %q", code, errOut)
	}
	if l := host.Logins(); len(l) != logins {
		t.Fatalf("the refused fetch reached the host: %+v", l)
	}
}

// Git LFS: the profile's limits and opt-in as they are after the wait apply to the channel.
func TestGatewayGitLFSRoleEditedDuringApprovalWait(t *testing.T) {
	lfsRules := func(l *inventory.GitLFSRules) *inventory.GitRules {
		return &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}, LFS: l}
	}
	t.Run("object limit lowered", func(t *testing.T) {
		f := newLFSFx(t, writerProfile(), nil)
		done := f.approveAfter(f.manualApproval(), f.editGit("alice", lfsRules(&inventory.GitLFSRules{Enabled: true, MaxObjectBytes: 1 << 20})))
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
		approved(t, done)
		if msg := c.batch(413, blob(1<<20+1)); len(msg) < 2 || !strings.Contains(msg[1], "larger than the limit of 1048576 bytes") {
			t.Fatalf("413 message %q", msg)
		}
		c.batch(200, blob(1<<20))
		c.quit()
	})
	t.Run("batch cap lowered", func(t *testing.T) {
		f := newLFSFx(t, writerProfile(), nil)
		done := f.approveAfter(f.manualApproval(), f.editGit("alice", lfsRules(&inventory.GitLFSRules{Enabled: true, MaxBatches: 1})))
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
		approved(t, done)
		data := blob(1 << 10)
		c.batch(200, data)
		if msg := c.batch(429, data); len(msg) < 2 || !strings.Contains(msg[1], "too many batch commands") {
			t.Fatalf("429 message %q", msg)
		}
	})
	t.Run("LFS turned off", func(t *testing.T) {
		f := newLFSFx(t, writerProfile(), nil)
		done := f.approveAfter(f.manualApproval(), f.editGit("alice", lfsRules(nil)))
		_, errOut, code := f.runAs("agent", "git-lfs-transfer 'github/acme/api.git' upload")
		approved(t, done)
		if code != sshproxy.CodeAccessEnded {
			t.Fatalf("exit %d %q, want %d", code, errOut, sshproxy.CodeAccessEnded)
		}
		if ref := f.ref.Requests(); len(ref) != 0 {
			t.Fatalf("the refused channel reached the LFS hosts: %d requests", len(ref))
		}
	})
	t.Run("unchanged profile", func(t *testing.T) {
		f := newLFSFx(t, writerProfile(), nil)
		done := f.approveAfter(f.manualApproval(), func() error { return nil })
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
		approved(t, done)
		ok := blob(1 << 20)
		c.batch(200, ok)
		if code, msg := c.putStatus(lfstest.OID(ok), len(ok), ok); code != 200 {
			t.Fatalf("put-object: %d %q", code, msg)
		}
		c.quit()
	})
}
