package inventory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/apperr"
	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
)

// ADR-0067 item 4: role.changed is published once per committed UpdateRole, SetRoleEnabled and DeleteRole, keyed by the
// role with the role's version in the database as payload, and not when the transaction rolls back.
func TestRoleChangedPublishedOncePerCommittedChange(t *testing.T) {
	svc, s := newSvc(t)
	ctx := context.Background()
	srv := mkServer(t, svc, "web1", "10.0.0.5", 22)
	role, err := svc.CreateRole(ctx, admin, srv.ID, RoleInput{Alias: ptr("deploy"), RemoteUser: ptr("deploy")})
	if err != nil {
		t.Fatal(err)
	}
	sub := svc.bus.Subscribe(16, eventbus.TopicRoleChanged)
	defer sub.Close()

	dbVersion := func() int64 {
		t.Helper()
		var v int64
		if err := s.ReadDB().QueryRowContext(ctx, `SELECT version FROM server_roles WHERE id = ?`, role.ID).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	expect := func(step string, want int) {
		t.Helper()
		var got []eventbus.Event
		for deadline := time.After(200 * time.Millisecond); ; {
			select {
			case ev := <-sub.C:
				got = append(got, ev)
				continue
			case <-deadline:
			}
			break
		}
		if len(got) != want {
			t.Fatalf("%s: %d role.changed events, want %d", step, len(got), want)
		}
		for _, ev := range got {
			if ev.Key != role.ID || ev.Payload != dbVersion() {
				t.Fatalf("%s: event %+v, want key %s and payload %v", step, ev, role.ID, dbVersion())
			}
		}
	}

	_, err = svc.UpdateRole(ctx, admin, role.ID, RoleInput{Version: role.Version, Description: ptr("one")})
	if err != nil {
		t.Fatal(err)
	}
	expect("update", 1)

	// A conflict rolls back: nothing is published.
	if _, err := svc.UpdateRole(ctx, admin, role.ID, RoleInput{Version: role.Version, Description: ptr("stale")}); !errors.Is(err, apperr.ErrConflict) {
		t.Fatalf("stale update: %v", err)
	}
	expect("conflict", 0)

	if _, err := svc.SetRoleEnabled(ctx, admin, role.ID, false); err != nil {
		t.Fatal(err)
	}
	expect("disable", 1)
	if _, err := svc.SetRoleEnabled(ctx, admin, role.ID, true); err != nil {
		t.Fatal(err)
	}
	expect("enable", 1)

	if err := svc.DeleteRole(ctx, admin, role.ID); err != nil {
		t.Fatal(err)
	}
	expect("delete", 1)
	if err := svc.DeleteRole(ctx, admin, role.ID); !errors.Is(err, apperr.ErrNotFound) {
		t.Fatal(err)
	}
	expect("repeated delete", 0)
}
