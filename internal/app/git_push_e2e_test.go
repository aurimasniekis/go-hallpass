package app

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/credentials"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
	"github.com/aurimasniekis/go-hallpass/internal/testutil/sshtest"
)

// thinPushOpts shape a thin-push scenario.
type thinPushOpts struct {
	optIn    bool // the access profile opts into thin_push_bases
	noFilter bool // the host repository does not allow filtered fetches (uploadpack.allowFilter unset)
	cert     bool // the profile logs in with per-connection certificates instead of a static key
	tweaks   []func(*config.Config)
	opts     []Option
}

// thinPushEnv is a git host behind the gateway, running real git-receive-pack and git-upload-pack, and an agent
// repository holding a merge on top of the host's main after a repack with reachability bitmaps: git's default push
// of it is a thin pack whose new commits are deltas against commits only the host has.
type thinPushEnv struct {
	t        *testing.T
	g        *gw
	host     *sshtest.Server
	role     *inventory.Role
	hostRoot string
	repo     string
	sshEnv   []string
	old      string // main on the host
	merge    string // the agent's new main
	hooks    atomic.Pointer[thinPushHooks]
}

// thinPushHooks change what the host does.
type thinPushHooks struct {
	// beforeReceive, when set, runs on the host before git-receive-pack starts: after the gateway registered the push
	// channel and before the agent sends its pack.
	beforeReceive func()
	// uploadPack, when set, answers git-upload-pack instead of git.
	uploadPack func(stdin io.Reader, stdout io.Writer) uint32
}

func (e *thinPushEnv) git(dir string, env []string, args ...string) (string, int) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@example.test", "GIT_COMMITTER_NAME=agent",
		"GIT_COMMITTER_EMAIL=agent@example.test")
	cmd.Env = append(cmd.Env, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		return out.String(), ee.ExitCode()
	case err != nil:
		e.t.Fatalf("git %v: %v", args, err)
	}
	return out.String(), 0
}

// run runs git in the agent repository and fails the test on a non-zero exit.
func (e *thinPushEnv) run(args ...string) string {
	e.t.Helper()
	out, code := e.git(e.repo, e.sshEnv, args...)
	if code != 0 {
		e.t.Fatalf("git %v: %d %s", args, code, out)
	}
	return strings.TrimSpace(out)
}

// push runs git push in the agent repository through the gateway.
func (e *thinPushEnv) push(args ...string) (string, int) {
	e.t.Helper()
	return e.git(e.repo, e.sshEnv, append([]string{"push"}, args...)...)
}

func (e *thinPushEnv) hostRef(ref string) string {
	e.t.Helper()
	out, _ := e.git(filepath.Join(e.hostRoot, "acme/api.git"), nil, "rev-parse", "--verify", "-q", ref)
	return strings.TrimSpace(out)
}

// uploadPacks counts the git-upload-pack commands the host ran.
func (e *thinPushEnv) uploadPacks() int {
	n := 0
	for _, c := range e.host.Commands() {
		if strings.HasPrefix(c, gitproto.UploadPack+" ") {
			n++
		}
	}
	return n
}

// lastEvent returns the data of the newest timeline event of type typ.
func (e *thinPushEnv) lastEvent(typ string) map[string]any {
	e.t.Helper()
	var raw string
	err := e.g.a.Store.ReadDB().QueryRowContext(context.Background(),
		"SELECT data_json FROM timeline_events WHERE type = ? ORDER BY at DESC, seq DESC LIMIT 1", typ).Scan(&raw)
	must(e.t, err)
	var data map[string]any
	must(e.t, json.Unmarshal([]byte(raw), &data))
	return data
}

// baseFetchOf returns the base_fetch record of the newest event of type typ.
func (e *thinPushEnv) baseFetchOf(typ string) map[string]any {
	e.t.Helper()
	data := e.lastEvent(typ)
	bf, ok := data["base_fetch"].(map[string]any)
	if !ok {
		e.t.Fatalf("%s has no base_fetch: %v", typ, data)
	}
	return bf
}

func setupThinPush(t *testing.T, o thinPushOpts) *thinPushEnv {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not available")
	}
	e := &thinPushEnv{t: t, g: startGatewayWith(t, o.opts, o.tweaks...), hostRoot: t.TempDir()}
	g, ctx := e.g, context.Background()

	// The git remote and its access profile.
	e.host = sshtest.Start(t)
	addr, port := e.host.Addr()
	srv, err := g.a.Inventory.CreateServer(ctx, admin, inventory.ServerInput{Kind: ptr(inventory.KindGit), Alias: ptr("github"),
		Address: ptr(addr), Port: ptr(port)})
	must(t, err)
	_, err = g.a.Inventory.AddHostIdentity(ctx, admin, srv.ID, e.host.KnownHostsLine(0))
	must(t, err)
	e.role, err = g.a.Inventory.CreateRole(ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr("alice"), RemoteUser: ptr("alice"),
		Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}),
		Git:          &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}, ThinPushBases: o.optIn}})
	must(t, err)
	if o.cert {
		ca, err := g.a.Credentials.CreateUserCA(ctx, admin, "git-ca")
		must(t, err)
		must(t, g.a.Credentials.BindRoleCert(ctx, admin, credentials.CertBinding{RoleID: e.role.ID, UserCAID: ca.ID, Principals: []string{"hp-alice"}}))
		caPK, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ca.PublicKey))
		must(t, err)
		e.host.TrustUserCA(caPK, map[string][]string{"alice": {"hp-alice"}})
	} else {
		cred, err := g.a.Credentials.Generate(ctx, admin, e.role.ID)
		must(t, err)
		pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cred.PublicKey))
		must(t, err)
		e.host.Authorize(pk)
		_, err = g.a.Credentials.Probe(ctx, admin, cred.ID)
		must(t, err)
		_, err = g.a.Credentials.Activate(ctx, admin, cred.ID, false)
		must(t, err)
	}

	// The host: real git services in a bare repository; GIT_PROTOCOL from the session reaches them, as with an sshd
	// that accepts it.
	if out, code := e.git(e.hostRoot, nil, "init", "-q", "--bare", "-b", "main", "acme/api.git"); code != 0 {
		t.Fatalf("init host repository: %s", out)
	}
	if !o.noFilter {
		if out, code := e.git(filepath.Join(e.hostRoot, "acme/api.git"), nil, "config", "uploadpack.allowFilter", "true"); code != 0 {
			t.Fatalf("configure host repository: %s", out)
		}
	}
	e.host.ExecEnv = func(cmd string, env [][2]string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		h := e.hooks.Load()
		if h == nil {
			h = &thinPushHooks{}
		}
		if strings.HasPrefix(cmd, gitproto.ReceivePack+" ") && h.beforeReceive != nil {
			h.beforeReceive()
		}
		if strings.HasPrefix(cmd, gitproto.UploadPack+" ") && h.uploadPack != nil {
			return h.uploadPack(stdin, stdout)
		}
		c := exec.Command("sh", "-c", cmd) //nolint:gosec,noctx // the test host runs what the gateway sends, like sshd
		c.Dir, c.Stdin, c.Stdout, c.Stderr = e.hostRoot, stdin, stdout, stderr
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		for _, kv := range env {
			if kv[0] == "GIT_PROTOCOL" {
				c.Env = append(c.Env, kv[0]+"="+kv[1])
			}
		}
		if err := c.Run(); err != nil {
			return 1
		}
		return 0
	}

	// The agent's ssh: its key and the pinned gateway host key.
	dir := t.TempDir()
	blk, err := ssh.MarshalPrivateKey(g.key.Private, "")
	must(t, err)
	keyFile, knownHosts := filepath.Join(dir, "key"), filepath.Join(dir, "known_hosts")
	must(t, os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600))
	gwHost, gwPort, _ := net.SplitHostPort(g.addr)
	must(t, os.WriteFile(knownHosts, fmt.Appendf(nil, "[%s]:%s %s\n", gwHost, gwPort, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(g.hostPK)))), 0o600))
	e.sshEnv = []string{"GIT_SSH_COMMAND=ssh -F /dev/null -i " + keyFile + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" +
		knownHosts + " -o StrictHostKeyChecking=yes -o BatchMode=yes -p " + gwPort}

	e.repo = filepath.Join(dir, "api")
	writeFile := func(name, content string) {
		must(t, os.WriteFile(filepath.Join(e.repo, name), []byte(content), 0o600))
		e.run("add", name)
	}
	must(t, os.Mkdir(e.repo, 0o700))
	e.run("init", "-q", "-b", "main")
	e.run("remote", "add", "origin", "agent@"+gwHost+":github/acme/api.git")
	// Long messages make the host's commits bigger than the new ones, so the repack stores the new ones as deltas
	// against them.
	long := strings.Repeat(" with a long description", 20)
	for i := range 4 {
		writeFile("f", strings.Repeat(fmt.Sprintf("line %d\n", i), i+1))
		e.run("commit", "-q", "-m", fmt.Sprintf("change %d%s", i, long))
	}
	e.run("push", "-q", "origin", "main")
	e.run("checkout", "-q", "-b", "other")
	writeFile("g", "other\n")
	e.run("commit", "-q", "-m", "other work")
	e.run("push", "-q", "origin", "other")
	e.run("checkout", "-q", "main")
	e.old = e.run("rev-parse", "HEAD")
	if e.hostRef("main") != e.old {
		t.Fatalf("host main = %q, want %q", e.hostRef("main"), e.old)
	}
	writeFile("f", "new work\n")
	e.run("commit", "-q", "-m", "new work")
	e.run("merge", "-q", "--no-edit", "other")
	e.merge = e.run("rev-parse", "HEAD")
	e.run("repack", "-q", "-a", "-d", "-f", "-b")

	// The host must really have what the push is "thin" against: the thin cases below are meaningless otherwise.
	if got := e.hostRef("other"); got != e.run("rev-parse", "other") {
		t.Fatalf("host other = %q, want %q", got, e.run("rev-parse", "other"))
	}
	e.requireThinPack()
	return e
}

// requireThinPack fails the fixture when the pack git would send for the push is not thin. A thin pack holds a
// REF_DELTA against a base outside it, which a stand-alone index-pack cannot resolve; a self-contained pack indexes
// cleanly. It fails instead of skipping: a skip would let the thin-push coverage vanish silently on a git that packs
// differently, while a failure names the git version to look at.
func (e *thinPushEnv) requireThinPack() {
	e.t.Helper()
	ver, _ := e.git(e.repo, nil, "version")
	ver = strings.TrimSpace(ver)
	cmd := exec.Command("git", "pack-objects", "--thin", "--stdout", "--revs", "-q") //nolint:noctx // local, bounded
	cmd.Dir = e.repo
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	cmd.Stdin = strings.NewReader(e.merge + "\n^" + e.old + "\n^" + e.run("rev-parse", "other") + "\n")
	var pack, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &pack, &stderr
	if err := cmd.Run(); err != nil {
		e.t.Fatalf("fixture: git pack-objects: %v %s", err, stderr.String())
	}
	scratch := e.t.TempDir()
	if out, code := e.git(scratch, nil, "init", "-q", "--bare", "."); code != 0 {
		e.t.Fatalf("fixture: init scratch repository: %s", out)
	}
	idx := exec.Command("git", "index-pack", "--stdin") //nolint:noctx // local, bounded
	idx.Dir, idx.Stdin = scratch, bytes.NewReader(pack.Bytes())
	idx.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := idx.CombinedOutput(); err == nil || !strings.Contains(string(out), "unresolved delta") {
		e.t.Fatalf("fixture: pack not thin (%s): index-pack: %v %s", ver, err, out)
	}
}

// refusedThin checks that the default (thin) push was refused with the --no-thin hint, main is unchanged on the host
// and the refusal recorded the given base_fetch result.
func (e *thinPushEnv) refusedThin(out string, code int, result string) map[string]any {
	e.t.Helper()
	if code == 0 || !strings.Contains(out, "hallpass: push refused: refs/heads/main: cannot prove a fast-forward") ||
		!strings.Contains(out, "push again with git push --no-thin") {
		if code == 0 {
			// The push was accepted: show what the gateway recorded (base_fetch, thin) to tell why.
			e.t.Logf("git.push event: %v", e.lastEvent("git.push"))
		}
		e.t.Fatalf("thin push: %d %s", code, out)
	}
	if got := e.hostRef("main"); got != e.old {
		e.t.Fatalf("refused push moved main on the host to %q", got)
	}
	bf := e.baseFetchOf("git.push_refused")
	if bf["result"] != result {
		e.t.Fatalf("base_fetch = %v, want result %q", bf, result)
	}
	return bf
}

// refusedThinOrEnded is refusedThin for a role edit made while the push runs: either the base fetch revalidation refuses
// the push (result) or, since ADR-0067, the enforcer ends the channel first with role_changed. Both leave the host's
// ref where it was; which one wins is a race between the two.
func (e *thinPushEnv) refusedThinOrEnded(out string, code int, result string) {
	e.t.Helper()
	if code != 0 && strings.Contains(out, "access ended (role_changed)") {
		if got := e.hostRef("main"); got != e.old {
			e.t.Fatalf("a push ended by the role change moved main on the host to %q", got)
		}
		return
	}
	e.refusedThin(out, code, result)
}

// provenThin checks that the default (thin) push landed and was proven with bases fetched from the host.
func (e *thinPushEnv) provenThin(out string, code int, fallback bool) map[string]any {
	e.t.Helper()
	if code != 0 {
		e.t.Fatalf("thin push: %d %s", code, out)
	}
	if got := e.hostRef("main"); got != e.merge {
		e.t.Fatalf("host main = %q after the thin push, want %q", got, e.merge)
	}
	bf := e.baseFetchOf("git.push")
	bases, _ := bf["bases"].([]any)
	if bf["result"] != "proven" || len(bases) == 0 || bf["requested"] != float64(len(bases)) || bf["fallback_dial"] != fallback ||
		bf["received"].(float64) < 1 || bf["resolved"].(float64) < 1 || bf["bytes"].(float64) <= 0 {
		e.t.Fatalf("base_fetch = %v", bf)
	}
	for _, b := range bases {
		if s, _ := b.(string); len(s) != 40 {
			e.t.Fatalf("base_fetch bases = %v, want object IDs", bases)
		}
	}
	if tr := e.lastEvent("git.transferred"); tr["bytes_fetched"] != bf["bytes"] {
		e.t.Fatalf("git.transferred = %v, want bytes_fetched %v", tr, bf["bytes"])
	}
	return bf
}

// A fast-forward pushed with git's default thin pack after a repack with reachability bitmaps: git reuses the stored
// delta of a new commit against a commit the host already has, so the pack alone cannot prove the fast-forward. With
// the access profile opted into thin_push_bases, HallPass fetches the missing bases from the host (a second session on
// the push's connection, git-upload-pack with protocol v2), proves the fast-forward and lets the push land
// (R-17, ADR-0064). The host runs real git-receive-pack and git-upload-pack.
func TestGatewayGitPushThinPackAfterBitmapRepack(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true})
	logins := len(e.host.Logins())
	out, code := e.push("origin", "HEAD:main")
	e.provenThin(out, code, false)
	if n := e.uploadPacks(); n != 1 {
		t.Fatalf("host ran git-upload-pack %d times, want 1: %v", n, e.host.Commands())
	}
	if got := len(e.host.Logins()) - logins; got != 1 {
		t.Fatalf("%d logins on the host for the push, want 1 (the fetch shares the connection)", got)
	}
	var proto bool
	for _, kv := range e.host.Envs() {
		proto = proto || (kv[0] == "GIT_PROTOCOL" && kv[1] == "version=2")
	}
	if !proto {
		t.Fatalf("the fetch did not ask for protocol v2: %v", e.host.Envs())
	}
}

// Without the opt-in (the default) a thin push that cannot be proven is refused with the --no-thin hint as before, the
// host never runs git-upload-pack, and the --no-thin push is proven and lands.
func TestGatewayGitPushThinPackNotOptedIn(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{})
	out, code := e.push("origin", "HEAD:main")
	bf := e.refusedThin(out, code, "disabled")
	if bf["requested"] != float64(0) {
		t.Fatalf("base_fetch = %v, want nothing requested", bf)
	}
	if n := e.uploadPacks(); n != 0 {
		t.Fatalf("host ran git-upload-pack without the opt-in: %v", e.host.Commands())
	}
	if out, code := e.push("--no-thin", "origin", "HEAD:main"); code != 0 {
		t.Fatalf("push --no-thin: %d %s", code, out)
	}
	if got := e.hostRef("main"); got != e.merge {
		t.Fatalf("host main = %q after push --no-thin, want %q", got, e.merge)
	}
}

// A push of several updates where only some are unprovable: when no base fetch happens, an update the pack proved is
// reported as a fast-forward, not as unprovable (F2 of the security review).
func TestGatewayGitPushThinPackMultiUpdateReport(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{})
	e.run("checkout", "-q", "other")
	must(t, os.WriteFile(filepath.Join(e.repo, "h"), []byte("more\n"), 0o600))
	e.run("add", "h")
	e.run("commit", "-q", "-m", "more other work")
	e.run("checkout", "-q", "main")
	out, code := e.push("origin", "main:main", "other:other")
	if code == 0 || strings.Count(out, "hallpass: push refused:") != 1 || !strings.Contains(out, "refs/heads/main: cannot prove a fast-forward") {
		t.Fatalf("push: %d %s", code, out)
	}
	ups, _ := e.lastEvent("git.push_refused")["updates"].([]any)
	got := map[string]any{}
	for _, u := range ups {
		m := u.(map[string]any)
		got[m["ref"].(string)] = m["fast_forward"]
	}
	if got["refs/heads/other"] != true || got["refs/heads/main"] != false {
		t.Fatalf("updates = %v, want other proven and main not", ups)
	}
}

// The global switch turns the feature off for profiles that opted in.
func TestGatewayGitPushThinPackGloballyDisabled(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) { c.Git.ThinPushBases.Enabled = false }}})
	out, code := e.push("origin", "HEAD:main")
	e.refusedThin(out, code, "disabled")
	if n := e.uploadPacks(); n != 0 {
		t.Fatalf("host ran git-upload-pack with the feature switched off: %v", e.host.Commands())
	}
}

// A host that refuses a second session on one connection (OpenSSH MaxSessions 1): HallPass dials the host once more
// for the fetch, proves the push and records the fallback dial. With a certificate credential the fallback connection
// logs in with a fresh certificate (a new key) whose key ID names the same grant and connection.
func TestGatewayGitPushThinPackFallbackDial(t *testing.T) {
	for _, cert := range []bool{false, true} {
		t.Run(fmt.Sprintf("cert=%v", cert), func(t *testing.T) {
			e := setupThinPush(t, thinPushOpts{optIn: true, cert: cert})
			e.host.MaxSessions.Store(1)
			mark := len(e.host.Logins())
			out, code := e.push("origin", "HEAD:main")
			e.provenThin(out, code, true)
			logins := e.host.Logins()[mark:]
			if len(logins) != 2 {
				t.Fatalf("%d logins on the host for the push, want 2 (push and fallback): %+v", len(logins), logins)
			}
			if !cert {
				return
			}
			push, fetch := logins[0], logins[1]
			if push.CertKeyID == "" || fetch.CertKeyID != push.CertKeyID || !strings.HasPrefix(push.CertKeyID, "hallpass:"+e.role.ID+":") {
				t.Fatalf("certificate key IDs: push %q, fallback %q", push.CertKeyID, fetch.CertKeyID)
			}
			if fetch.Fingerprint == push.Fingerprint {
				t.Fatal("the fallback dial reused the push connection's certificate key")
			}
		})
	}
}

// Hosts that cannot serve the fetch: the push stays refused with the hint and the result says why.
func TestGatewayGitPushThinPackHostUnsupported(t *testing.T) {
	t.Run("no GIT_PROTOCOL", func(t *testing.T) {
		// An sshd without AcceptEnv GIT_PROTOCOL would run upload-pack with protocol v0: HallPass does not ask.
		e := setupThinPush(t, thinPushOpts{optIn: true})
		e.host.SetAcceptEnv(func(name string) bool { return name != "GIT_PROTOCOL" })
		out, code := e.push("origin", "HEAD:main")
		e.refusedThin(out, code, "unsupported")
		if n := e.uploadPacks(); n != 0 {
			t.Fatalf("host ran git-upload-pack although it refused GIT_PROTOCOL: %v", e.host.Commands())
		}
	})
	t.Run("no filter", func(t *testing.T) {
		e := setupThinPush(t, thinPushOpts{optIn: true, noFilter: true})
		out, code := e.push("origin", "HEAD:main")
		e.refusedThin(out, code, "unsupported")
	})
}

// The fetch resolves the bases (the graph proves a fast-forward) but the deadline passes before the checksum is
// written: the late proof is not used (result "timeout"), and the push is refused even though every update is a
// fast-forward in the resolved graph. This is the only thing that keeps a non-proven result after resolution from
// letting the push through (the guard in gitPushGate that reports the pre-fetch ancestry).
func TestGatewayGitPushThinPackLateProofRefused(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) {
		c.Git.ThinPushBases.Timeout = config.Duration(2 * time.Second)
	}}})
	hook := func() { time.Sleep(2200 * time.Millisecond) }
	sshproxy.AfterBaseFetchTestHook.Store(&hook)
	t.Cleanup(func() { sshproxy.AfterBaseFetchTestHook.Store(nil) })
	out, code := e.push("origin", "HEAD:main")
	bf := e.refusedThin(out, code, "timeout")
	if bf["resolved"].(float64) < 1 {
		t.Fatalf("base_fetch = %v, want the bases resolved before the deadline", bf)
	}
	if n := e.uploadPacks(); n != 1 {
		t.Fatalf("host ran git-upload-pack %d times, want 1", n)
	}
}

// pktLine encodes one pkt-line.
func pktLine(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// readRequest reads a protocol v2 command request up to its flush packet, as git-upload-pack does before answering.
func readRequest(r io.Reader) {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
		if err != nil || n == 0 {
			return
		}
		if n > 4 {
			if _, err := io.CopyN(io.Discard, r, int64(n-4)); err != nil {
				return
			}
		}
	}
}

// v2Advert is a protocol v2 capability advertisement that supports the base fetch.
var v2Advert = pktLine("version 2\n") + pktLine("agent=git/test\n") + pktLine("fetch=shallow filter\n") + "0000"

// Access that no longer holds when the bases would be fetched: nothing is fetched and the push stays refused.
func TestGatewayGitPushThinPackRevalidation(t *testing.T) {
	t.Run("git-read removed", func(t *testing.T) {
		e := setupThinPush(t, thinPushOpts{optIn: true})
		e.hooks.Store(&thinPushHooks{beforeReceive: func() {
			r, err := e.g.a.Inventory.GetRole(context.Background(), e.role.ID)
			must(t, err)
			_, err = e.g.a.Inventory.UpdateRole(context.Background(), admin, e.role.ID, inventory.RoleInput{Version: r.Version,
				Capabilities: ptr([]string{inventory.CapGitWrite}),
				Git:          &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}}})
			must(t, err)
		}})
		out, code := e.push("origin", "HEAD:main")
		e.refusedThin(out, code, "no_read") // push admission and the push fingerprint are unchanged: the channel is not ended
		if n := e.uploadPacks(); n != 0 {
			t.Fatalf("host ran git-upload-pack without git-read: %v", e.host.Commands())
		}
	})
	t.Run("repository no longer covered", func(t *testing.T) {
		e := setupThinPush(t, thinPushOpts{optIn: true})
		e.hooks.Store(&thinPushHooks{beforeReceive: func() {
			r, err := e.g.a.Inventory.GetRole(context.Background(), e.role.ID)
			must(t, err)
			_, err = e.g.a.Inventory.UpdateRole(context.Background(), admin, e.role.ID, inventory.RoleInput{Version: r.Version,
				Git: &inventory.GitRules{Repos: []string{"acme/web"}, Push: gitproto.RefRules{Branches: []string{"**"}}, ThinPushBases: true}})
			must(t, err)
		}})
		out, code := e.push("origin", "HEAD:main")
		e.refusedThinOrEnded(out, code, "revalidation_failed")
		if n := e.uploadPacks(); n != 0 {
			t.Fatalf("host ran git-upload-pack for an uncovered repository: %v", e.host.Commands())
		}
	})
}

// The role changes while a push waits for a fetch slot: the revalidation runs after the wait, so the fetch is never made
// (F1 of the security review of the sshproxy integration).
func TestGatewayGitPushThinPackRoleChangedWhileWaitingForSlot(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) {
		c.Git.ThinPushBases.MaxConcurrent, c.Git.ThinPushBases.MaxConcurrentPerAgent = 1, 1
		c.Git.ThinPushBases.Timeout = config.Duration(30 * time.Second)
	}}})
	started, release := make(chan struct{}, 1), make(chan struct{})
	e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return 1 // the first push's fetch fails
	}})
	type res struct {
		out  string
		code int
	}
	first := make(chan res, 1)
	go func() { o, c := e.push("origin", "HEAD:main"); first <- res{o, c} }()
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("the first push never fetched")
	}
	second := make(chan res, 1)
	go func() { o, c := e.push("origin", "HEAD:main"); second <- res{o, c} }()
	time.Sleep(time.Second) // the second push now waits for the slot the first holds
	r, err := e.g.a.Inventory.GetRole(context.Background(), e.role.ID)
	must(t, err)
	_, err = e.g.a.Inventory.UpdateRole(context.Background(), admin, e.role.ID, inventory.RoleInput{Version: r.Version,
		Capabilities: ptr([]string{inventory.CapGitWrite}),
		Git:          &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}}})
	must(t, err)
	close(release)
	for _, ch := range []chan res{first, second} {
		select {
		case o := <-ch:
			if o.code == 0 {
				t.Fatalf("a push landed: %s", o.out)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("a push did not finish")
		}
	}
	if n := e.uploadPacks(); n != 1 {
		t.Fatalf("host ran %d git-upload-pack commands, want only the first push's: %v", n, e.host.Commands())
	}
	var n int
	must(t, e.g.a.Store.ReadDB().QueryRowContext(context.Background(),
		"SELECT COUNT(*) FROM timeline_events WHERE type = 'git.push_refused' AND data_json LIKE '%\"result\":\"no_read\"%'").Scan(&n))
	if n != 1 {
		t.Fatalf("%d refusals with base_fetch result no_read, want 1", n)
	}
	if got := e.hostRef("main"); got != e.old {
		t.Fatalf("host main = %q, want unchanged", got)
	}
}

// Host upload-pack failures leave the push refused with the hint and the ref unchanged.
func TestGatewayGitPushThinPackHostFailures(t *testing.T) {
	t.Run("not our ref", func(t *testing.T) {
		e := setupThinPush(t, thinPushOpts{optIn: true})
		e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
			_, _ = io.WriteString(stdout, v2Advert)
			readRequest(stdin)
			_, _ = io.WriteString(stdout, pktLine("ERR upload-pack: not our ref 0000000000000000000000000000000000000000\n"))
			return 128
		}})
		out, code := e.push("origin", "HEAD:main")
		e.refusedThin(out, code, "host_refused")
		if strings.Contains(out, "not our ref") {
			t.Fatalf("host error text reached the agent: %s", out)
		}
	})
	t.Run("hangs past the timeout", func(t *testing.T) {
		e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) {
			c.Git.ThinPushBases.Timeout = config.Duration(time.Second)
		}}})
		e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
			_, _ = io.WriteString(stdout, v2Advert)
			_, _ = io.Copy(io.Discard, stdin) // never answers; ends when the gateway closes the session
			return 0
		}})
		start := time.Now()
		out, code := e.push("origin", "HEAD:main")
		e.refusedThin(out, code, "timeout")
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("push took %v with a 1s fetch timeout", d)
		}
	})
	t.Run("grant revoked while the fetch hangs", func(t *testing.T) {
		e := setupThinPush(t, thinPushOpts{optIn: true})
		started := make(chan struct{})
		e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
			_, _ = io.WriteString(stdout, v2Advert)
			close(started)
			_, _ = io.Copy(io.Discard, stdin)
			return 0
		}})
		type result struct {
			out  string
			code int
		}
		done := make(chan result, 1)
		go func() {
			out, code := e.push("origin", "HEAD:main")
			done <- result{out, code}
		}()
		select {
		case <-started:
		case <-time.After(30 * time.Second):
			t.Fatal("the base fetch never started")
		}
		ags, err := e.g.a.Agents.List(context.Background())
		must(t, err)
		grants, err := e.g.a.Access.ActiveGrantsForAgent(context.Background(), ags[0].ID, "")
		must(t, err)
		if len(grants) != 1 {
			t.Fatalf("grants %d", len(grants))
		}
		t0 := time.Now()
		_, err = e.g.a.Access.RevokeGrant(context.Background(), policy.OperatorInfo{ID: "opr_admin", Roles: []string{"administrator"}, Enabled: true}, grants[0].ID, "incident")
		must(t, err)
		select {
		case r := <-done:
			if r.code == 0 {
				t.Fatalf("push succeeded after the grant was revoked: %s", r.out)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the push channel did not end after the grant was revoked")
		}
		if d := time.Since(t0); d > 5*time.Second {
			t.Fatalf("channel ended %v after the revocation, want within 5s", d)
		}
		if got := e.hostRef("main"); got != e.old {
			t.Fatalf("main moved on the host to %q", got)
		}
	})
}
