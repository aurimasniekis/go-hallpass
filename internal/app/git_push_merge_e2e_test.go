package app

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
)

// A merge of main into a branch, pushed to the existing branch, is a fast-forward: its first parent is the branch's tip
// on the host and its other parent is already on the host, so the pack does not hold it. A fast-forward to a commit
// the host already has (here main's tip) cannot be proven from the pack, which does not carry it: it is refused with a
// hint, and a merge made on top of the branch tip goes through. The host runs real git-receive-pack.
func TestGatewayGitPushMergeFromMain(t *testing.T) {
	for _, tool := range []string{"git", "ssh"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	g := startGateway(t)
	host := g.gitRemote(map[string]inventory.RoleInput{
		"alice": {Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}),
			Git: &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}}},
	})
	hostRoot := t.TempDir()
	gitCmd := func(dir string, env []string, stdin io.Reader, args ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@example.test", "GIT_COMMITTER_NAME=agent",
			"GIT_COMMITTER_EMAIL=agent@example.test")
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = stdin
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		var ee *exec.ExitError
		switch {
		case errors.As(err, &ee):
			return out.String(), ee.ExitCode()
		case err != nil:
			t.Fatalf("git %v: %v", args, err)
		}
		return out.String(), 0
	}
	if out, code := gitCmd(hostRoot, nil, nil, "init", "-q", "--bare", "-b", "main", "acme/api.git"); code != 0 {
		t.Fatalf("init host repository: %s", out)
	}
	host.Exec = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		c := exec.Command("sh", "-c", cmd) //nolint:gosec,noctx // the test host runs what the gateway sends, like sshd
		c.Dir, c.Stdin, c.Stdout, c.Stderr = hostRoot, stdin, stdout, stderr
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		if err := c.Run(); err != nil {
			return 1
		}
		return 0
	}
	hostRef := func(ref string) string {
		out, _ := gitCmd(filepath.Join(hostRoot, "acme/api.git"), nil, nil, "rev-parse", "--verify", "-q", ref)
		return strings.TrimSpace(out)
	}

	// The agent's ssh: its key and the pinned gateway host key.
	dir := t.TempDir()
	blk, err := ssh.MarshalPrivateKey(g.key.Private, "")
	must(t, err)
	keyFile, knownHosts := filepath.Join(dir, "key"), filepath.Join(dir, "known_hosts")
	must(t, os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600))
	gwHost, gwPort, _ := net.SplitHostPort(g.addr)
	must(t, os.WriteFile(knownHosts, fmt.Appendf(nil, "[%s]:%s %s\n", gwHost, gwPort, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(g.hostPK)))), 0o600))
	sshEnv := []string{"GIT_SSH_COMMAND=ssh -F /dev/null -i " + keyFile + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" +
		knownHosts + " -o StrictHostKeyChecking=yes -o BatchMode=yes -p " + gwPort}

	repo := filepath.Join(dir, "api")
	run := func(stdin io.Reader, args ...string) string {
		t.Helper()
		out, code := gitCmd(repo, sshEnv, stdin, args...)
		if code != 0 {
			t.Fatalf("git %v: %d %s", args, code, out)
		}
		return strings.TrimSpace(out)
	}
	commit := func(name string) {
		t.Helper()
		must(t, os.WriteFile(filepath.Join(repo, name), []byte(name+"\n"), 0o600))
		run(nil, "add", name)
		run(nil, "commit", "-q", "-m", name)
	}
	must(t, os.Mkdir(repo, 0o700))
	run(nil, "init", "-q", "-b", "main")
	run(nil, "remote", "add", "origin", "agent@"+gwHost+":github/acme/api.git")
	commit("base")
	run(nil, "push", "-q", "origin", "main")
	run(nil, "switch", "-q", "-c", "feature")
	commit("feature")
	run(nil, "push", "-q", "origin", "feature")
	run(nil, "switch", "-q", "main")
	commit("main2")
	commit("main3")
	run(nil, "push", "-q", "origin", "main")
	run(nil, "switch", "-q", "feature")
	run(nil, "merge", "-q", "--no-edit", "main")
	merge := run(nil, "rev-parse", "HEAD")
	if out, code := gitCmd(repo, sshEnv, nil, "push", "origin", "feature"); code != 0 {
		t.Fatalf("a merge of main on top of the branch was refused: %d %s", code, out)
	}
	if got := hostRef("feature"); got != merge {
		t.Fatalf("host feature = %q after the merge push, want %q", got, merge)
	}

	// A second branch, behind main: fast-forwarding it to main's tip pushes no commits, so nothing proves it.
	run(nil, "switch", "-q", "-c", "behind", "main~2")
	commit("behind")
	run(nil, "push", "-q", "origin", "behind")
	behind := run(nil, "rev-parse", "HEAD")
	mainTip := run(nil, "rev-parse", "main")
	run(nil, "switch", "-q", "-c", "contains-main", behind)
	run(nil, "merge", "-q", "--no-edit", "main")
	run(nil, "push", "-q", "origin", "HEAD:refs/heads/elsewhere") // now the host has this merge in another ref
	for _, args := range [][]string{
		{"push", "--force", "origin", mainTip + ":refs/heads/behind"},      // not a fast-forward at all (behind has its own commit)
		{"push", "--no-thin", "origin", "contains-main:refs/heads/behind"}, // a fast-forward to a commit the host already has
	} {
		out, code := gitCmd(repo, sshEnv, nil, args...)
		if code == 0 || !strings.Contains(out, "hallpass: push refused: refs/heads/behind: ") {
			t.Fatalf("git %v: %d %s", args, code, out)
		}
		if got := hostRef("behind"); got != behind {
			t.Fatalf("refused push %v moved behind on the host to %q", args, got)
		}
		if args[len(args)-1] == "contains-main:refs/heads/behind" &&
			!strings.Contains(out, "cannot prove a fast-forward: the host already has the new commit") {
			t.Fatalf("git %v: no already-on-host hint: %s", args, out)
		}
	}
	// The hint's way out: a merge made on top of the branch tip carries it, so it is provable.
	run(nil, "switch", "-q", "behind")
	run(nil, "merge", "-q", "--no-ff", "--no-edit", "contains-main")
	remerge := run(nil, "rev-parse", "HEAD")
	if out, code := gitCmd(repo, sshEnv, nil, "push", "origin", "behind"); code != 0 {
		t.Fatalf("a merge on top of the branch tip was refused: %d %s", code, out)
	}
	if got := hostRef("behind"); got != remerge {
		t.Fatalf("host behind = %q, want %q", got, remerge)
	}
}
