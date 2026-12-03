package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/apperr"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
)

func TestGitRulesLFSJSON(t *testing.T) {
	var legacy GitRules
	if err := json.Unmarshal([]byte(`{"repos":["acme/api"],"push":{"branches":["agent/**"]}}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.LFSEnabled() || legacy.LFS != nil {
		t.Fatal("a row stored before Git LFS must read as LFS off")
	}
	if b, _ := json.Marshal(&GitRules{Repos: []string{"x/y"}}); strings.Contains(string(b), "lfs") {
		t.Fatalf("an unset LFS block must be omitted: %s", b)
	}
	b, _ := json.Marshal(&GitRules{Repos: []string{"x/y"}, LFS: &GitLFSRules{Enabled: true, MaxObjectBytes: 1 << 20}})
	var back GitRules
	if err := json.Unmarshal(b, &back); err != nil || !back.LFSEnabled() || back.LFS.MaxObjectBytes != 1<<20 {
		t.Fatalf("round trip %s: %v %+v", b, err, back.LFS)
	}
	var nilRules *GitRules
	if nilRules.LFSEnabled() || (&GitRules{LFS: &GitLFSRules{}}).LFSEnabled() {
		t.Fatal("LFSEnabled without opt-in")
	}
}

// Git LFS settings: the profile opt-in and its object limit, and the remote's lfs.hosts.
func TestGitLFSSettings(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	git, err := svc.CreateServer(ctx, admin, ServerInput{Kind: ptr(KindGit), Alias: ptr("github"), Address: ptr("10.0.0.40"),
		Git: &GitRemote{LFS: GitRemoteLFS{Hosts: []string{"LFS.github.com", " github-cloud.s3.amazonaws.com", "lfs.github.com", "*.githubusercontent.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"*.githubusercontent.com", "github-cloud.s3.amazonaws.com", "lfs.github.com"}
	if got, _ := svc.GetServer(ctx, git.ID); !slices.Equal(got.Git.LFSHosts(), want) {
		t.Fatalf("lfs.hosts stored as %v", got.Git.LFSHosts())
	}
	for name, hosts := range map[string][]string{"tld wildcard": {"*.com"}, "ip": {"10.0.0.1"}, "url": {"https://lfs.github.com"},
		"localhost": {"localhost"}, "too many": manyHosts(MaxLFSHosts + 1)} {
		cur, _ := svc.GetServer(ctx, git.ID)
		_, err := svc.UpdateServer(ctx, admin, git.ID, ServerInput{Version: cur.Version, Git: &GitRemote{LFS: GitRemoteLFS{Hosts: hosts}}})
		if !errors.Is(err, apperr.ErrInvalid) || !namesField(err, "git.lfs.hosts") {
			t.Fatalf("%s: %v", name, err)
		}
	}
	cur, _ := svc.GetServer(ctx, git.ID)
	if _, err := svc.UpdateServer(ctx, admin, git.ID, ServerInput{Version: cur.Version, Description: ptr("x")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.GetServer(ctx, git.ID); !slices.Equal(got.Git.LFSHosts(), want) {
		t.Fatalf("an update without git settings changed lfs.hosts: %v", got.Git.LFSHosts())
	}
	cur, _ = svc.GetServer(ctx, git.ID)
	if _, err := svc.UpdateServer(ctx, admin, git.ID, ServerInput{Version: cur.Version, Git: &GitRemote{}}); err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.GetServer(ctx, git.ID); len(got.Git.LFSHosts()) != 0 {
		t.Fatalf("lfs.hosts not cleared: %v", got.Git.LFSHosts())
	}
	if _, err := svc.CreateServer(ctx, admin, ServerInput{Alias: ptr("web9"), Address: ptr("10.0.0.49"), Git: &GitRemote{}}); !errors.Is(err, apperr.ErrInvalid) {
		t.Fatalf("git settings on an SSH server accepted: %v", err)
	}

	r, err := svc.CreateRole(ctx, admin, git.ID, RoleInput{Alias: ptr("lfs-read"), Git: &GitRules{Repos: []string{"acme/*"}}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Git.LFSEnabled() {
		t.Fatal("a new profile must not have Git LFS")
	}
	r, err = svc.UpdateRole(ctx, admin, r.ID, RoleInput{Version: r.Version, Git: &GitRules{Repos: []string{"acme/*"},
		LFS: &GitLFSRules{Enabled: true, MaxObjectBytes: 512 << 20}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := svc.GetRole(ctx, r.ID); !got.Git.LFSEnabled() || got.Git.LFS.MaxObjectBytes != 512<<20 {
		t.Fatalf("lfs not stored: %+v", got.Git.LFS)
	}
	for _, n := range []int64{-1, MinLFSObjectBytes - 1, MaxLFSObjectBytes + 1} {
		_, err := svc.CreateRole(ctx, admin, git.ID, RoleInput{Alias: ptr("lfs-bad"), Capabilities: ptr([]string{CapGitRead, CapGitWrite}),
			Git: &GitRules{Repos: []string{"x/y"}, Push: gitproto.RefRules{Branches: []string{"agent/**"}}, LFS: &GitLFSRules{Enabled: true, MaxObjectBytes: n}}})
		if !errors.Is(err, apperr.ErrInvalid) || !namesField(err, "git.lfs.max_object_bytes") {
			t.Fatalf("max_object_bytes %d: %v", n, err)
		}
	}
}

func manyHosts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = "h" + strconv.Itoa(i) + ".example.com"
	}
	return out
}
