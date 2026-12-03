package lfs

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Real git-lfs against this server, over a fake ssh that runs the server in a re-executed test binary. Skipped
// when git or git-lfs is not installed.

func TestHelperServe(t *testing.T) {
	if os.Getenv("HP_LFS_HELPER") != "1" {
		t.Skip("helper process")
	}
	f := newFake()
	f.dir = os.Getenv("HP_LFS_DIR")
	var in io.Reader = os.Stdin
	if c := os.Getenv("HP_LFS_CAPTURE"); c != "" {
		cf, err := os.Create(c)
		if err == nil {
			defer cf.Close()
			in = io.TeeReader(os.Stdin, cf)
		}
	}
	if os.Getenv("HP_LFS_REFUSE_UPLOAD") == "1" {
		f.refuseUpload = NewStatusError(403, "read-only")
	}
	err := Serve(context.Background(), in, os.Stdout, Config{Operation: Operation(os.Getenv("HP_LFS_OP")), Backend: f})
	if err != nil {
		os.Stderr.WriteString("serve: " + err.Error() + "\n")
		os.Exit(3)
	}
	os.Exit(0)
}

func runIn(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out.String())
	}
	return out.String()
}

// runFail runs a command that is expected to fail and returns its output.
func runFail(t *testing.T, dir string, env []string, name string, args ...string) string {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err == nil {
		t.Fatalf("%s %v unexpectedly succeeded\n%s", name, args, out.String())
	}
	return out.String()
}

func truncate(b []byte) []byte {
	if len(b) > 600 {
		return append(append([]byte{}, b[:300]...), b[len(b)-300:]...)
	}
	return b
}

func TestRealGitLFS(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	for _, tool := range []string{"git", "git-lfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			// CI must really run this test: a missing tool is a failure there, not a silent skip.
			if os.Getenv("CI") != "" {
				t.Fatalf("%s is not installed in CI (the workflow installs git-lfs): %v", tool, err)
			}
			t.Skipf("%s is not installed", tool)
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	store := filepath.Join(root, "store")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "fakessh")
	sh := "#!/bin/sh\nfor a; do cmd=\"$a\"; done\nop=\"${cmd##* }\"\n" +
		"export HP_LFS_HELPER=1 HP_LFS_OP=\"$op\" HP_LFS_DIR='" + store + "'\nexport HP_LFS_CAPTURE='" + root + "/client-'$op\nexec '" + self + "' -test.run='^TestHelperServe$'\n"
	if err := os.WriteFile(script, []byte(sh), 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"),
		"GIT_SSH_COMMAND=" + script, "GIT_TERMINAL_PROMPT=0", "LANG=C",
	}
	repo := filepath.Join(root, "repo")
	if err := os.Mkdir(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string { return runIn(t, repo, env, "git", args...) }
	git("init", "-q", "-b", "main")
	git("config", "user.email", "a@example.com")
	git("config", "user.name", "a")
	git("lfs", "install", "--local")
	git("lfs", "track", "*.bin")
	payload := bytes.Repeat([]byte("hallpass-lfs-"), 100000)
	if err := os.WriteFile(filepath.Join(repo, "a.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "x")
	git("remote", "add", "origin", "ssh://git@example.invalid/owner/repo.git")
	env = append(env, "GIT_TRACE=1")
	out := git("lfs", "push", "origin", "main")
	t.Log(out)
	oid := oidOf(payload)
	if _, err := os.Stat(filepath.Join(store, oid)); err != nil {
		t.Fatalf("object was not uploaded: %v\n%s", err, out)
	}
	if !strings.Contains(out, "pure SSH protocol") {
		t.Logf("trace did not mention the pure SSH protocol")
	}
	capUp, _ := os.ReadFile(filepath.Join(root, "client-upload"))
	t.Logf("client upload stream: %q", truncate(capUp))
	// Download it again.
	if err := os.RemoveAll(filepath.Join(repo, ".git", "lfs", "objects")); err != nil {
		t.Fatal(err)
	}
	out = git("lfs", "fetch", "origin", "main")
	t.Log(out)
	capDown, _ := os.ReadFile(filepath.Join(root, "client-download"))
	t.Logf("client download stream: %q", truncate(capDown))
	got, err := os.ReadFile(filepath.Join(repo, ".git", "lfs", "objects", oid[:2], oid[2:4], oid))
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("object was not downloaded intact: %v\n%s", err, out)
	}

	// A download the backend refuses (the object is missing from the store) must make fetch and pull fail: it is
	// not answered as noop, which git-lfs would take for success.
	if err := os.RemoveAll(filepath.Join(repo, ".git", "lfs", "objects")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(store, oid)); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"lfs", "fetch", "origin", "main"}, {"lfs", "pull", "origin"}} {
		out = runFail(t, repo, env, "git", args...)
		t.Logf("%v: %s", args, out)
	}
	if _, err := os.Stat(filepath.Join(repo, ".git", "lfs", "objects", oid[:2], oid[2:4], oid)); err == nil {
		t.Fatal("a refused object was downloaded")
	}

	// An upload the backend refuses must make git lfs push fail and store nothing.
	payload2 := bytes.Repeat([]byte("refused-upload-"), 1000)
	if err := os.WriteFile(filepath.Join(repo, "b.bin"), payload2, 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "y")
	refuseEnv := append(append([]string{}, env...), "HP_LFS_REFUSE_UPLOAD=1")
	out = runFail(t, repo, refuseEnv, "git", "lfs", "push", "origin", "main")
	t.Logf("refused push: %s", out)
	if _, err := os.Stat(filepath.Join(store, oidOf(payload2))); err == nil {
		t.Fatal("a refused object was stored")
	}
}
