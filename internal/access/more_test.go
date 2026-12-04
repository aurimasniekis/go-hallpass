package access

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
)

func TestBackgroundLoopAppliesPolicyAndExpiry(t *testing.T) {
	f := newFx(t)
	g := f.grant(time.Hour)
	p := f.request("pending", 15*time.Minute)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	done := make(chan struct{})
	go func() { f.svc.RunBackground(ctx, 20*time.Millisecond); close(done) }()
	rules, _ := f.pol.ListRules(f.ctx)
	must(t, f.pol.DeleteRule(f.ctx, admin, rules[0].ID))
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		gg, _ := f.svc.GetGrant(f.ctx, g.ID)
		pr, _ := f.svc.GetRequest(f.ctx, p.Request.ID)
		if gg.State == GrantRevoked && pr.State == ReqCanceled {
			cancel()
			<-done
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("background loop did not apply the policy change")
}

func TestServerDisableCascadeAndAgentViews(t *testing.T) {
	f := newFx(t)
	g := f.grant(time.Hour)
	p := f.request("p", 15*time.Minute)
	grants, err := f.svc.ActiveGrantsForAgent(f.ctx, f.agent.ID, "")
	if err != nil || len(grants) != 1 || grants[0].SessionID == "" {
		t.Fatalf("%+v %v", grants, err)
	}
	if req, gr, err := f.svc.GetRequestForAgent(f.ctx, f.agent.ID, p.Request.ID); err != nil || req.ID != p.Request.ID || gr != nil {
		t.Fatal(err)
	}
	if _, _, err := f.svc.GetRequestForAgent(f.ctx, f.agent.ID, "not-an-id"); !IsNotFoundOrForbidden(err) {
		t.Fatal(err)
	}
	_, err = f.inv.SetServerEnabled(f.ctx, admin, f.srv.ID, false)
	must(t, err)
	gg, _ := f.svc.GetGrant(f.ctx, g.ID)
	pr, _ := f.svc.GetRequest(f.ctx, p.Request.ID)
	if gg.State != GrantRevoked || pr.State != ReqCanceled || pr.StateReason != ReasonTargetDisabled {
		t.Fatalf("%+v %+v", gg, pr)
	}
	if _, err := f.svc.GetGrant(f.ctx, "grt_missing"); err == nil {
		t.Fatal("missing grant found")
	}
	if _, err := f.svc.GetRequest(f.ctx, "req_missing"); err == nil {
		t.Fatal("missing request found")
	}
	if r, err := f.svc.Reason(f.ctx, p.Request.ID); err != nil || r != "p" {
		t.Fatal(r, err)
	}
}

// Deleting a role or a server ends access like disabling does: grants are revoked and pending requests canceled.
func TestDeleteRoleAndServerEndAccess(t *testing.T) {
	f := newFx(t)
	g := f.grant(time.Hour)
	p := f.request("p", 15*time.Minute)
	must(t, f.inv.DeleteRole(f.ctx, admin, f.role.ID))
	gg, _ := f.svc.GetGrant(f.ctx, g.ID)
	pr, _ := f.svc.GetRequest(f.ctx, p.Request.ID)
	if gg.State != GrantRevoked || pr.State != ReqCanceled || pr.StateReason != ReasonTargetDisabled {
		t.Fatalf("role delete: %+v %+v", gg, pr)
	}

	f = newFx(t)
	g = f.grant(time.Hour)
	must(t, f.inv.DeleteServer(f.ctx, admin, f.srv.ID))
	if gg, _ := f.svc.GetGrant(f.ctx, g.ID); gg.State != GrantRevoked {
		t.Fatalf("server delete: %+v", gg)
	}
	if r, err := f.inv.GetRole(f.ctx, f.role.ID); err != nil || !r.Deleted() {
		t.Fatalf("roles of a deleted server are deleted: %+v %v", r, err)
	}
}

func TestEnforcerLockdownCredentialAndShutdown(t *testing.T) {
	f := newFx(t)
	g := f.grant(time.Hour)
	conn := f.conn()
	e := NewEnforcer(f.svc, f.bus, time.Hour) // events only
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	go e.Run(ctx)
	rec := newRecorder()
	r1, _ := f.register(conn, g.ID, KindExec, false)
	l1 := rec.live(f, r1, conn, g.ExpiresAt)
	l1.CredentialRef = "cred_A"
	must(t, e.Register(context.Background(), l1))
	// Credential revocation event for an unknown credential is ignored; a lockdown event ends everything.
	f.bus.Publish(eventbus.Event{Topic: eventbus.TopicCredentialChange, Key: "cred_unknown"})
	f.bus.Publish(eventbus.Event{Topic: eventbus.TopicLockdown, Payload: true})
	if reason := rec.wait(t, r1.ChannelID, time.Second); reason != ReasonLockdown {
		t.Fatalf("reason %q", reason)
	}
	must(t, f.svc.CloseChannel(f.ctx, r1, CloseInfo{Reason: ReasonLockdown}))
	r2, err := f.register(conn, g.ID, KindExec, false)
	must(t, err)
	l2 := rec.live(f, r2, conn, g.ExpiresAt)
	must(t, e.Register(context.Background(), l2))
	if e.Count() != 1 {
		t.Fatalf("count %d", e.Count())
	}
	e.credentialRevoked("cred_1", time.Time{})
	if reason := rec.wait(t, r2.ChannelID, time.Second); reason != ReasonCredentialRevoked {
		t.Fatalf("reason %q", reason)
	}
	must(t, f.svc.CloseChannel(f.ctx, r2, CloseInfo{Reason: ReasonCredentialRevoked}))
	r3, err := f.register(conn, g.ID, KindExec, false)
	must(t, err)
	l3 := rec.live(f, r3, conn, g.ExpiresAt)
	l3.CredentialRef = "cred_other"
	must(t, e.Register(context.Background(), l3))
	e.Unregister(r3.ChannelID)
	r4, err := f.register(conn, g.ID, KindExec, false)
	must(t, err)
	{
		l4 := rec.live(f, r4, conn, g.ExpiresAt)
		l4.CredentialRef = "cred_other"
		must(t, e.Register(context.Background(), l4))
		e.TerminateAll(ReasonShutdown)
		if reason := rec.wait(t, r4.ChannelID, time.Second); reason != ReasonShutdown {
			t.Fatalf("reason %q", reason)
		}
	}
	if err := e.Register(context.Background(), rec.live(f, &ChannelReg{ChannelID: "chn_x", Grant: g}, conn, f.clk.Now().Add(-time.Second))); !errors.Is(err, ErrAccessEnded) {
		t.Fatal("expired live registered")
	}
	live, err := f.svc.LiveChannels(f.ctx)
	if err != nil || len(live) == 0 {
		t.Fatal(live, err)
	}
}

func TestCancelAndDecideEdgeCases(t *testing.T) {
	f := newFx(t)
	r := f.request("x", 0)
	if c, err := f.svc.CancelByAgent(f.ctx, f.agent.ID, r.Request.ID); err != nil || c.State != ReqCanceled {
		t.Fatal(err)
	}
	if c, err := f.svc.CancelByAgent(f.ctx, f.agent.ID, r.Request.ID); err != nil || c.State != ReqCanceled {
		t.Fatal("cancel must be idempotent", err)
	}
	if _, err := f.svc.CancelByAgent(f.ctx, "agt_other", r.Request.ID); !IsNotFoundOrForbidden(err) {
		t.Fatal(err)
	}
	if _, err := f.svc.Decide(f.ctx, DecideInput{RequestID: "req_missing", Approve: true, Operator: f.approver, Channel: ChannelWeb}); err == nil {
		t.Fatal("decided a missing request")
	}
	if _, err := f.svc.Decide(f.ctx, DecideInput{RequestID: r.Request.ID, Approve: true, Operator: f.approver, Channel: "email"}); err == nil {
		t.Fatal("unknown channel accepted")
	}
	r2 := f.request("y", 0)
	_, err := f.inv.UpdateRole(f.ctx, admin, f.role.ID, roleChannels(f, []string{"web"}))
	must(t, err)
	if _, err := f.svc.Decide(f.ctx, DecideInput{RequestID: r2.Request.ID, Approve: true, Operator: f.approver, Channel: ChannelTelegram}); err == nil {
		t.Fatal("decision via a channel the role does not allow")
	}
	if _, err := f.svc.RevokeGrant(f.ctx, policy.OperatorInfo{ID: "opr_a", Roles: []string{"administrator"}, Enabled: true}, "grt_missing", ""); err == nil {
		t.Fatal("revoked a missing grant")
	}
}

func TestRecentGrantsAndChannelCounts(t *testing.T) {
	f := newFx(t)
	g := f.grant(time.Hour)
	conn := f.conn()
	reg, err := f.register(conn, g.ID, KindExec, false)
	must(t, err)
	total, live, err := f.svc.SessionChannelCounts(f.ctx, g.SessionID)
	if err != nil || total != 1 || live != 1 {
		t.Fatalf("%d %d %v", total, live, err)
	}
	must(t, f.svc.CloseChannel(f.ctx, reg, CloseInfo{Reason: "exit_status"}))
	if total, live, _ = f.svc.SessionChannelCounts(f.ctx, g.SessionID); total != 1 || live != 0 {
		t.Fatalf("%d %d", total, live)
	}
	f.clk.Advance(2 * time.Hour)
	_, _, err = f.svc.ExpireDue(f.ctx)
	must(t, err)
	gs, err := f.svc.RecentGrantsForAgent(f.ctx, f.agent.ID, "", f.svc.Clock().Now().Add(-24*time.Hour))
	if err != nil || len(gs) != 1 || gs[0].SessionID != g.SessionID {
		t.Fatalf("%+v %v", gs, err)
	}
	if gs, _ = f.svc.RecentGrantsForAgent(f.ctx, f.agent.ID, "", f.svc.Clock().Now()); len(gs) != 0 {
		t.Fatalf("ended grant listed as recent: %+v", gs)
	}
}
