package app

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
)

// ADR-0067 T4: a role edit that removes what a running exec channel uses ends it with the agent notice and exit 87,
// and leaves an audit event, a timeline event and Pulse outbox records for both.
func TestGatewayRoleChangedEndsExecWithRecords(t *testing.T) {
	g := startGateway(t, func(c *config.Config) { c.Events.Pulse.Enabled = true })
	started := make(chan struct{})
	g.dest.Exec = func(_ string, stdin io.Reader, _, _ io.Writer) uint32 {
		close(started)
		_, _ = io.Copy(io.Discard, stdin) // runs until the gateway closes the channel
		return 0
	}
	c, err := g.client(g.key)
	must(t, err)
	defer c.Close()
	s, err := c.NewSession()
	must(t, err)
	pr, pw := io.Pipe()
	defer pw.Close()
	s.Stdin = pr
	var stderr syncBuf
	s.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- s.Run("exec web1 --role inspect -- sleep 1000") }()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("exec never started")
	}

	ctx := context.Background()
	role, err := g.a.Inventory.GetRole(ctx, g.role.ID)
	must(t, err)
	t0 := time.Now()
	edited, err := g.a.Inventory.UpdateRole(ctx, admin, role.ID, inventory.RoleInput{Version: role.Version,
		Capabilities: ptr([]string{inventory.CapShell, inventory.CapPTY})})
	must(t, err)
	select {
	case err := <-done:
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || ee.ExitStatus() != 87 {
			t.Fatalf("exit = %v, want 87", err)
		}
	case <-time.After(access.EnforcementBound):
		t.Fatalf("channel not ended within %s of the role edit", access.EnforcementBound)
	}
	t.Logf("ended %v after the edit", time.Since(t0))
	if !strings.Contains(stderr.String(), "access ended (role_changed)") {
		t.Fatalf("agent notice %q", stderr.String())
	}

	var chID, reason, detail string
	waitDB(t, "channel close", func() bool {
		return g.a.Store.ReadDB().QueryRowContext(ctx, `SELECT id, close_reason, coalesce(close_detail, '') FROM ssh_channels
			WHERE role_id = ? AND state = 'closed'`, role.ID).Scan(&chID, &reason, &detail) == nil
	})
	if reason != access.ReasonRoleChanged || detail != access.DetailCapabilityRemoved {
		t.Fatalf("channel closed with %q / %q", reason, detail)
	}
	// Timeline: channel.exited with the reason, the classified detail and the version the pass read.
	var exited string
	must(t, g.a.Store.ReadDB().QueryRowContext(ctx, `SELECT data_json FROM timeline_events WHERE channel_id = ? AND type = 'channel.exited'`, chID).Scan(&exited))
	for _, want := range []string{`"reason":"role_changed"`, `"detail":"capability_removed"`, `"role_id":"` + role.ID + `"`} {
		if !strings.Contains(exited, want) {
			t.Errorf("timeline event %s lacks %s", exited, want)
		}
	}
	if !strings.Contains(exited, `"role_version":`+itoa(edited.Version)) {
		t.Errorf("timeline event %s lacks role version %d", exited, edited.Version)
	}
	// Audit: activity.terminated by the system, naming the channel, the reason, the detail and the role.
	var actor, details string
	waitDB(t, "audit event", func() bool {
		return g.a.Store.ReadDB().QueryRowContext(ctx, `SELECT actor_type, details_json FROM audit_events
			WHERE action = 'activity.terminated' AND target_id = ?`, chID).Scan(&actor, &details) == nil
	})
	if actor != "system" {
		t.Errorf("actor %q", actor)
	}
	for _, want := range []string{`"reason":"role_changed"`, `"detail":"capability_removed"`, `"role_id":"` + role.ID + `"`, `"role_version":` + itoa(edited.Version)} {
		if !strings.Contains(details, want) {
			t.Errorf("audit details %s lack %s", details, want)
		}
	}
	// Pulse: both reach the outbox (every audit event, and the timeline's lifecycle events).
	subjects := map[string]bool{}
	waitDB(t, "outbox", func() bool {
		rows, err := g.a.Store.ReadDB().QueryContext(ctx, `SELECT subject FROM event_outbox WHERE payload_json LIKE ?`, "%"+chID+"%")
		if err != nil {
			return false
		}
		defer rows.Close()
		for rows.Next() {
			var sub string
			_ = rows.Scan(&sub)
			subjects[sub] = true
		}
		if rows.Err() != nil {
			return false
		}
		return subjects["evt.hallpass.session.channel.exited"] && subjects["evt.hallpass.activity.terminated"]
	})
}

func waitDB(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
