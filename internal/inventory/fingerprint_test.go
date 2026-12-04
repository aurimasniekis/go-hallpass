package inventory

import (
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
)

func fpRole() *Role {
	return &Role{RemoteUser: "git", RecordingMode: "mandatory", Git: &GitRules{
		Repos: []string{"acme/*"},
		Push:  gitproto.RefRules{Branches: []string{"main", "feature/*"}, ProtectedBranches: []string{"release"}, Tags: []string{"v*"}},
		LFS:   &GitLFSRules{Enabled: true, MaxObjectBytes: 2 << 20, MaxBatches: 5},
	}}
}

func mustFP(t *testing.T, r *Role, k SettingsKind) string {
	t.Helper()
	fp, err := r.SettingsFingerprint(k)
	if err != nil {
		t.Fatalf("%s: %v", k, err)
	}
	return fp
}

var allSettingsKinds = []SettingsKind{SettingsShell, SettingsFileTransfer, SettingsGitRead, SettingsGitPush, SettingsGitLFS, SettingsAPI}

// ADR-0067 item 2: the fingerprint is canonical. Reordered or duplicated patterns, an absent git.lfs and absent
// booleans encode like their normalized form, so an identical re-save never ends a channel.
func TestSettingsFingerprintNormalization(t *testing.T) {
	base := fpRole()
	same := []struct {
		name string
		mut  func(*Role)
		kind SettingsKind
	}{
		{"reordered branches", func(r *Role) { r.Git.Push.Branches = []string{"feature/*", "main"} }, SettingsGitPush},
		{"duplicated branches", func(r *Role) { r.Git.Push.Branches = []string{"main", "feature/*", "main"} }, SettingsGitPush},
		{"reordered and duplicated tags", func(r *Role) { r.Git.Push.Tags = []string{"v*", "v*"} }, SettingsGitPush},
		{"duplicated protected", func(r *Role) { r.Git.Push.ProtectedBranches = []string{"release", "release"} }, SettingsGitPush},
		{"repository patterns are not settings", func(r *Role) { r.Git.Repos = []string{"other/*"} }, SettingsGitPush},
		{"thin_push_bases is not fingerprinted", func(r *Role) { r.Git.ThinPushBases = true }, SettingsGitPush},
		{"cosmetic fields", func(r *Role) { r.Description, r.DisplayName, r.Labels = "x", "y", map[string]string{"a": "b"} }, SettingsShell},
		{"env_allow and limits", func(r *Role) { r.EnvAllow, r.MaxConcurrent, r.MaxDuration = []string{"LANG"}, 1, 1 }, SettingsShell},
		{"version", func(r *Role) { r.Version++ }, SettingsShell},
		{"lfs limits do not affect push", func(r *Role) { r.Git.LFS.MaxBatches = 1 }, SettingsGitPush},
		{"api rules are per request", func(r *Role) { r.API = &APIRules{} }, SettingsAPI},
	}
	for _, c := range same {
		r := fpRole()
		c.mut(r)
		if mustFP(t, r, c.kind) != mustFP(t, base, c.kind) {
			t.Errorf("%s: fingerprint changed", c.name)
		}
	}
	// Absent values encode as their defaults.
	absent, zero := fpRole(), fpRole()
	absent.Git.LFS = nil
	zero.Git.LFS = &GitLFSRules{}
	if mustFP(t, absent, SettingsGitLFS) != mustFP(t, zero, SettingsGitLFS) {
		t.Error("absent git.lfs differs from {enabled: false, 0, 0}")
	}
	nilTags, emptyTags := fpRole(), fpRole()
	nilTags.Git.Push.Tags, emptyTags.Git.Push.Tags = nil, []string{}
	if mustFP(t, nilTags, SettingsGitPush) != mustFP(t, emptyTags, SettingsGitPush) {
		t.Error("absent tags differ from an empty list")
	}
	noGit, emptyGit := &Role{RemoteUser: "git"}, &Role{RemoteUser: "git", Git: &GitRules{}}
	for _, k := range []SettingsKind{SettingsGitPush, SettingsGitLFS, SettingsGitRead} {
		if mustFP(t, noGit, k) != mustFP(t, emptyGit, k) {
			t.Errorf("%s: absent git rules differ from empty ones", k)
		}
	}
	// The kinds never collide, even when the fields they read are equal.
	seen := map[string]SettingsKind{}
	for _, k := range allSettingsKinds {
		fp := mustFP(t, base, k)
		if o, ok := seen[fp]; ok {
			t.Errorf("%s and %s share a fingerprint", k, o)
		}
		seen[fp] = k
	}
}

// Every real change to a fingerprinted setting changes the fingerprint of the kinds that use it (and only those).
func TestSettingsFingerprintChanges(t *testing.T) {
	changes := []struct {
		name  string
		mut   func(*Role)
		kinds []SettingsKind // kinds whose fingerprint must change; the others must not
	}{
		{"remote_user", func(r *Role) { r.RemoteUser = "deploy" }, []SettingsKind{SettingsShell, SettingsFileTransfer, SettingsGitRead, SettingsGitPush, SettingsGitLFS}},
		{"recording_mode", func(r *Role) { r.RecordingMode = "best_effort" }, []SettingsKind{SettingsShell, SettingsFileTransfer}},
		{"record_input", func(r *Role) { r.RecordInput = true }, []SettingsKind{SettingsShell}},
		{"branch added (widening)", func(r *Role) { r.Git.Push.Branches = append(r.Git.Push.Branches, "dev") }, []SettingsKind{SettingsGitPush}},
		{"branch removed", func(r *Role) { r.Git.Push.Branches = []string{"main"} }, []SettingsKind{SettingsGitPush}},
		{"branch moved to protected", func(r *Role) {
			r.Git.Push.Branches, r.Git.Push.ProtectedBranches = []string{"feature/*"}, []string{"main", "release"}
		}, []SettingsKind{SettingsGitPush}},
		{"protected", func(r *Role) { r.Git.Push.ProtectedBranches = nil }, []SettingsKind{SettingsGitPush}},
		{"tags", func(r *Role) { r.Git.Push.Tags = []string{"release-*"} }, []SettingsKind{SettingsGitPush}},
		{"allow_delete", func(r *Role) { r.Git.Push.AllowDelete = true }, []SettingsKind{SettingsGitPush}},
		{"allow_force_push", func(r *Role) { r.Git.Push.AllowForcePush = true }, []SettingsKind{SettingsGitPush}},
		{"lfs disabled", func(r *Role) { r.Git.LFS.Enabled = false }, []SettingsKind{SettingsGitLFS}},
		{"lfs max_object_bytes", func(r *Role) { r.Git.LFS.MaxObjectBytes = 0 }, []SettingsKind{SettingsGitLFS}},
		{"lfs max_batches", func(r *Role) { r.Git.LFS.MaxBatches = 6 }, []SettingsKind{SettingsGitLFS}},
	}
	base := fpRole()
	for _, c := range changes {
		r := fpRole()
		c.mut(r)
		for _, k := range allSettingsKinds {
			want := false
			for _, ck := range c.kinds {
				want = want || ck == k
			}
			if got := mustFP(t, r, k) != mustFP(t, base, k); got != want {
				t.Errorf("%s: %s fingerprint changed = %v, want %v", c.name, k, got, want)
			}
		}
	}
	// Moving a value between two set fields is a change (the fields are separated in the encoding).
	a, b := fpRole(), fpRole()
	a.Git.Push.Branches, a.Git.Push.Tags = []string{"x", "y"}, nil
	b.Git.Push.Branches, b.Git.Push.Tags = []string{"x"}, []string{"y"}
	if mustFP(t, a, SettingsGitPush) == mustFP(t, b, SettingsGitPush) {
		t.Error("a pattern moved from branches to tags kept the fingerprint")
	}
}

// Rules that do not compile and unknown kinds cannot be fingerprinted (the caller fails closed).
func TestSettingsFingerprintErrors(t *testing.T) {
	r := fpRole()
	r.Git.Push.Branches = []string{"[unclosed"}
	if _, err := r.SettingsFingerprint(SettingsGitPush); err == nil {
		t.Error("push rules that do not compile were fingerprinted")
	}
	if _, err := fpRole().SettingsFingerprint("tunnel"); err == nil {
		t.Error("unknown kind fingerprinted")
	}
}
