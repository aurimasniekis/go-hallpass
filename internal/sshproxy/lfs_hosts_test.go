package sshproxy

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
	lfsupstream "github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/upstream"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/keyring/keyringtest"
	"github.com/aurimasniekis/go-hallpass/internal/store/storetest"
)

type noRunner struct{}

func (noRunner) Run(context.Context, string, io.Writer, io.Writer) (int, error) {
	return 0, errors.New("not used")
}

func statusOf(t *testing.T, err error) int {
	t.Helper()
	var se *lfs.StatusError
	if !errors.As(err, &se) {
		t.Fatalf("not a status error: %v", err)
	}
	return se.Code
}

// ADR-0067 item 12: the per-batch host re-read refuses the batch when the server cannot be read (fail closed), is
// disabled or is gone, and accepts an enabled git remote.
func TestRefreshLFSHostsFailsClosed(t *testing.T) {
	s := storetest.Open(t)
	kr := keyringtest.Load(t, s)
	g, err := egress.New([]string{"10.0.0.0/8"}, nil, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.New(s, audit.NewWriter(kr), eventbus.New(), inventory.Options{Guard: g, MaxGrantDuration: time.Hour})
	p := New(Options{Inventory: inv})
	ctx := context.Background()
	admin := audit.Actor{Type: audit.ActorOperator, ID: "opr_admin"}
	alias, kind, addr := "github", inventory.KindGit, "10.0.0.40"
	srv, err := inv.CreateServer(ctx, admin, inventory.ServerInput{Kind: &kind, Alias: &alias, Address: &addr,
		Git: &inventory.GitRemote{LFS: inventory.GitRemoteLFS{Hosts: []string{"lfs.example.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	pubGuard, err := egress.NewPublic(nil, nil, nil, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	up, err := lfsupstream.New(lfsupstream.Options{Runner: noRunner{}, Path: "acme/api.git", Operation: lfs.Download, Guard: pubGuard})
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()

	if err := p.refreshLFSHosts(ctx, srv.ID, up); err != nil {
		t.Fatalf("enabled git remote: %v", err)
	}
	if code := statusOf(t, p.refreshLFSHosts(ctx, "srv_missing", up)); code != 503 {
		t.Fatalf("a server that cannot be read: status %d, want 503 (fail closed)", code)
	}
	if _, err := inv.SetServerEnabled(ctx, admin, srv.ID, false); err != nil {
		t.Fatal(err)
	}
	if code := statusOf(t, p.refreshLFSHosts(ctx, srv.ID, up)); code != 403 {
		t.Fatalf("disabled server: status %d, want 403", code)
	}
}
