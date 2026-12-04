package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/lfstest"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
)

// R-19 (d), ADR-0067 item 12: the LFS host list is re-read before each batch, so a host removed from the git remote
// while a channel is open is refused on the channel's next batch (the copy taken at open is not used).
func TestGatewayGitLFSRemovedHostRefusedOnNextBatch(t *testing.T) {
	f := newLFSFx(t, map[string]inventory.RoleInput{
		"reader": {Capabilities: ptr([]string{inventory.CapGitRead}), Git: &inventory.GitRules{Repos: []string{"acme/**"}, LFS: lfsOn}},
	}, nil)
	ctx := context.Background()
	srv, err := f.a.Inventory.GetServerByAlias(ctx, "github")
	must(t, err)
	srv, err = f.a.Inventory.UpdateServer(ctx, admin, srv.ID, inventory.ServerInput{Version: srv.Version,
		Git: &inventory.GitRemote{LFS: inventory.GitRemoteLFS{Hosts: []string{lfstest.BatchHost, lfstest.StorageHost}}}})
	must(t, err)
	obj := blob(10 << 10)
	f.ref.Put(obj)

	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
	c.batch(200, obj) // the listed host works

	// The batch host leaves the remote's list while the channel is open.
	_, err = f.a.Inventory.UpdateServer(ctx, admin, srv.ID, inventory.ServerInput{Version: srv.Version,
		Git: &inventory.GitRemote{LFS: inventory.GitRemoteLFS{Hosts: []string{lfstest.OtherHost}}}})
	must(t, err)
	before := len(f.ref.Requests())
	c.send("batch", "transfer=ssh", "hash-algo=sha256", "refname=refs/heads/main")
	c.delim()
	c.send(lfstest.OID(obj) + " " + "10240")
	c.flush()
	if l := c.section(); len(l) == 0 || strings.HasPrefix(l[0], "status 200") {
		t.Fatalf("a batch for a host removed from the remote was served: %q", l)
	}
	for _, r := range f.ref.Requests()[before:] {
		if r.Host == lfstest.BatchHost {
			t.Fatalf("the removed host was contacted: %+v", r)
		}
	}
	c.send("quit")
	c.flush()
	_ = c.exit(5 * time.Second)
}
