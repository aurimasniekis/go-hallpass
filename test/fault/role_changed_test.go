//go:build fault

package fault

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
)

// rechecks reads hallpass_enforcer_role_rechecks_total{trigger, result}.
func (g *gw) rechecks(trigger, result string) int {
	rec := httptest.NewRecorder()
	g.a.Metrics.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil))
	prefix := fmt.Sprintf("hallpass_enforcer_role_rechecks_total{result=%q,trigger=%q} ", result, trigger)
	for _, l := range strings.Split(rec.Body.String(), "\n") {
		if v, ok := strings.CutPrefix(l, prefix); ok {
			n, _ := strconv.ParseFloat(v, 64)
			return int(n)
		}
	}
	return 0
}

// FI-21 for role edits (ADR-0067 T5): the enforcer's event queue is full when a role change is committed, so its
// role.changed event is dropped. The role cursor still ends the live channel within the enforcement bound (ADR-0067
// items 4 and 10). The enforcer's loop is stalled by holding every reader connection while credential.changed events
// (each one read from the database) fill its queue; the change is committed as UpdateRole commits it and its event is
// published into the full queue, then the readers are released.
func TestFI21RoleChangedEventDroppedBusFull(t *testing.T) {
	w := newWorld(t)
	g := w.start(t)
	started := blockingExec(w.dest)
	le := startExec(t, g.addr, w, "exec web1 -- sleep")
	waitStarted(t, started)
	ctx := context.Background()
	role, err := g.a.Inventory.GetRole(ctx, w.roleID)
	must(t, err)

	rdb := g.a.Store.ReadDB()
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var held []*sql.Conn
	release := func() {
		for _, c := range held {
			_ = c.Close()
		}
		held = nil
	}
	defer release()
	for range rdb.Stats().MaxOpenConnections {
		c, err := rdb.Conn(hctx)
		must(t, err)
		held = append(held, c)
	}
	// The loop takes at most one of these before it blocks on the reader pool; the rest fill its queue (1024) and the
	// remainder is dropped.
	for i := range 4 * 1024 {
		g.a.Bus.Publish(eventbus.Event{Topic: eventbus.TopicCredentialChange, Key: fmt.Sprintf("lcr_flood%05d", i)})
	}
	t0 := time.Now()
	must(t, g.a.Store.W().Exec(ctx, `UPDATE server_roles SET capabilities_json = '["shell","pty"]', version = ?, updated_at = ?
		WHERE id = ? AND version = ?`, role.Version+1, t0.UnixMicro(), role.ID, role.Version))
	g.a.Bus.Publish(eventbus.Event{Topic: eventbus.TopicRoleChanged, Key: role.ID, Payload: role.Version + 1})
	release()

	err = le.wait(t, access.EnforcementBound+2*time.Second)
	lat := time.Since(t0)
	if code := exitCode(err); code != sshproxy.CodeAccessEnded {
		t.Fatalf("exit %d (stderr %q), want %d", code, le.stderr.String(), sshproxy.CodeAccessEnded)
	}
	if lat > access.EnforcementBound {
		t.Fatalf("channel ended %s after the role change (bound %s)", lat, access.EnforcementBound)
	}
	if !strings.Contains(le.stderr.String(), "access ended ("+access.ReasonRoleChanged+")") {
		t.Fatalf("agent notice %q", le.stderr.String())
	}
	t.Logf("role change with a full event queue: channel ended after %s", lat.Round(time.Millisecond))
	// The pass came from the cursor: the event was dropped.
	var ev int
	for _, res := range []string{"pass", "ended", "error"} {
		ev += g.rechecks("event", res)
	}
	if n := g.rechecks("reconcile", "ended"); n != 1 || ev != 0 {
		t.Fatalf("role passes: %d from the cursor that ended channels, %d from events; want 1 and 0", n, ev)
	}
	var got string
	if !eventually(5*time.Second, func() bool {
		got = queryStr(t, rdb, `SELECT coalesce(max(close_reason || '/' || close_detail || '/' || gateway_exit_code), '') FROM ssh_channels
			WHERE role_id = ? AND state = 'closed'`, role.ID)
		return got != ""
	}) {
		t.Fatal("channel not closed")
	}
	if want := access.ReasonRoleChanged + "/" + access.DetailCapabilityRemoved + "/" + strconv.Itoa(sshproxy.CodeAccessEnded); got != want {
		t.Fatalf("channel closed as %q, want %q", got, want)
	}
}
