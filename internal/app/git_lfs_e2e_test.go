package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/lfstest"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
	"github.com/aurimasniekis/go-hallpass/internal/testutil/sshtest"
)

// lfsFx is a gateway with a git remote whose host runs real git and answers git-lfs-authenticate for a reference LFS
// host (lfstest), reached through the gateway's Git LFS egress guard.
type lfsFx struct {
	*gw
	t        *testing.T
	host     *sshtest.Server
	ref      *lfstest.Server
	hostRoot string
	// guard is the fixture's LFS egress guard (resolving the test host names), built with tracking like the app's.
	guard *egress.Guard

	mu       sync.Mutex
	hostCmds []string
}

var lfsOn = &inventory.GitLFSRules{Enabled: true}

func newLFSFx(t *testing.T, profiles map[string]inventory.RoleInput, mod func(*sshproxy.LFSOptions), tweaks ...func(*config.Config)) *lfsFx {
	t.Helper()
	return newLFSFxWith(t, profiles, mod, nil, tweaks...)
}

// newLFSFxWith is newLFSFx with more App options.
func newLFSFxWith(t *testing.T, profiles map[string]inventory.RoleInput, mod func(*sshproxy.LFSOptions), opts []Option,
	tweaks ...func(*config.Config)) *lfsFx {
	t.Helper()
	ref := lfstest.New(t, "acme/api.git")
	var guard *egress.Guard
	g := startGatewayWith(t, append([]Option{WithLFSOptions(func(o *sshproxy.LFSOptions) {
		var err error
		guard, err = egress.NewPublic([]string{"0.0.0.0/0", "::/0"}, []string{"127.0.0.0/8"}, ref, 2*time.Second, egress.WithTracking())
		must(t, err)
		o.Guard, o.RootCAs, o.DialPort = guard, ref.Pool, ref.Port
		o.RequestTimeout = 10 * time.Second
		if mod != nil {
			mod(o)
		}
	})}, opts...), tweaks...)
	f := &lfsFx{gw: g, t: t, host: g.gitRemote(profiles), ref: ref, hostRoot: t.TempDir(), guard: guard}
	f.host.Exec = func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		f.mu.Lock()
		f.hostCmds = append(f.hostCmds, cmd)
		f.mu.Unlock()
		if strings.HasPrefix(cmd, gitproto.LFSAuthenticate+" ") {
			out, code := ref.Authenticate(cmd)
			_, _ = io.WriteString(stdout, out)
			return code
		}
		c := exec.Command("sh", "-c", cmd) //nolint:gosec,noctx // the test host runs what the gateway sends, like sshd
		c.Dir, c.Stdin, c.Stdout, c.Stderr = f.hostRoot, stdin, stdout, stderr
		c.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		if err := c.Run(); err != nil {
			return 1
		}
		return 0
	}
	return f
}

// lfsChannels waits until every git-lfs-transfer channel is closed and returns their operation and close reason.
func (f *lfsFx) lfsChannels() [][2]string {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var out [][2]string
		open := false
		f.query(`SELECT git_lfs_operation, git_repo, state, coalesce(close_reason, '') FROM ssh_channels WHERE git_service = 'git-lfs-transfer' ORDER BY opened_at`, func(rows *sql.Rows) {
			var op, repo, state, reason string
			must(f.t, rows.Scan(&op, &repo, &state, &reason))
			if repo != "acme/api" {
				f.t.Fatalf("channel repository %q", repo)
			}
			if state == "opening" || state == "active" {
				open = true
			}
			out = append(out, [2]string{op, reason})
		})
		if !open {
			return out
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("lfs channels still open: %v", out)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *lfsFx) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.hostCmds...)
}

// timeline returns the data of the timeline events of type typ, oldest first.
func (f *lfsFx) timeline(typ string) []map[string]any {
	f.t.Helper()
	rows, err := f.a.Store.ReadDB().QueryContext(context.Background(), `SELECT data_json FROM timeline_events WHERE type = ? ORDER BY at, seq`, typ)
	must(f.t, err)
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw string
		must(f.t, rows.Scan(&raw))
		var m map[string]any
		must(f.t, json.Unmarshal([]byte(raw), &m))
		out = append(out, m)
	}
	must(f.t, rows.Err())
	return out
}

// noSecrets fails when a timeline event or channel row carries a token, a signature or a storage URL.
func (f *lfsFx) noSecrets() {
	f.t.Helper()
	for _, q := range []string{`SELECT data_json FROM timeline_events`, `SELECT coalesce(close_detail, '') FROM ssh_channels`} {
		f.query(q, func(rows *sql.Rows) {
			var s string
			must(f.t, rows.Scan(&s))
			for _, bad := range []string{"tok-", "sig-", "RemoteAuth", "Storage ", "https://", "/dl/", "/ul/"} {
				if strings.Contains(s, bad) {
					f.t.Errorf("recorded data contains %q: %s", bad, s)
				}
			}
		})
	}
}

// query calls row for each row of q.
func (f *lfsFx) query(q string, row func(*sql.Rows)) {
	f.t.Helper()
	rows, err := f.a.Store.ReadDB().QueryContext(context.Background(), q)
	must(f.t, err)
	defer rows.Close()
	for rows.Next() {
		row(rows)
	}
	must(f.t, rows.Err())
}

// Real git-lfs through the gateway: a push uploads the object (git-lfs-transfer upload), a clone downloads it
// (download); the host only sees git-lfs-authenticate with the channel's operation and the git services, and the
// records hold OIDs, sizes and storage host names, never tokens or URLs.
func TestGatewayGitLFSEndToEnd(t *testing.T) {
	for _, bin := range []string{"git", "git-lfs", "ssh"} {
		if _, err := exec.LookPath(bin); err != nil {
			// CI must really run this test: a missing tool is a failure there, not a silent skip.
			if os.Getenv("CI") != "" {
				t.Fatalf("%s not available in CI (the workflow installs git-lfs): %v", bin, err)
			}
			t.Skip(bin + " not available")
		}
	}
	f := newLFSFx(t, map[string]inventory.RoleInput{
		"alice": {Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}),
			Git: &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}, LFS: lfsOn}},
	}, nil)
	git := func(dir string, env []string, args ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
			"GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@example.test", "GIT_COMMITTER_NAME=agent",
			"GIT_COMMITTER_EMAIL=agent@example.test", "HOME="+dir,
			// git-lfs's filters for every repository (a clone runs smudge before a local config could exist), and no
			// SSH connection sharing between the test's ssh processes.
			"GIT_CONFIG_COUNT=5",
			"GIT_CONFIG_KEY_0=filter.lfs.process", "GIT_CONFIG_VALUE_0=git-lfs filter-process",
			"GIT_CONFIG_KEY_1=filter.lfs.required", "GIT_CONFIG_VALUE_1=true",
			"GIT_CONFIG_KEY_2=filter.lfs.clean", "GIT_CONFIG_VALUE_2=git-lfs clean -- %f",
			"GIT_CONFIG_KEY_3=filter.lfs.smudge", "GIT_CONFIG_VALUE_3=git-lfs smudge -- %f",
			"GIT_CONFIG_KEY_4=lfs.ssh.automultiplex", "GIT_CONFIG_VALUE_4=false")
		cmd.Env = append(cmd.Env, env...)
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
	if out, code := git(f.hostRoot, nil, "init", "-q", "--bare", "-b", "main", "acme/api.git"); code != 0 {
		t.Fatalf("init host repository: %s", out)
	}
	dir := t.TempDir()
	blk, err := ssh.MarshalPrivateKey(f.key.Private, "")
	must(t, err)
	keyFile, knownHosts := filepath.Join(dir, "key"), filepath.Join(dir, "known_hosts")
	must(t, os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600))
	gwHost, gwPort, _ := net.SplitHostPort(f.addr)
	must(t, os.WriteFile(knownHosts, fmt.Appendf(nil, "[%s]:%s %s\n", gwHost, gwPort, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(f.hostPK)))), 0o600))
	sshEnv := []string{"GIT_SSH_COMMAND=ssh -F /dev/null -i " + keyFile + " -o IdentitiesOnly=yes -o UserKnownHostsFile=" +
		knownHosts + " -o StrictHostKeyChecking=yes -o BatchMode=yes -p " + gwPort}
	remote := "agent@" + gwHost + ":github/acme/api.git"

	repo := filepath.Join(dir, "api")
	must(t, os.Mkdir(repo, 0o700))
	run := func(dir string, args ...string) string {
		t.Helper()
		out, code := git(dir, sshEnv, args...)
		if code != 0 {
			t.Fatalf("git %v: %d %s", args, code, out)
		}
		return out
	}
	run(repo, "init", "-q", "-b", "main")
	if out, err := exec.Command("git", "-C", repo, "lfs", "install", "--local").CombinedOutput(); err != nil { //nolint:noctx // short local command
		t.Fatalf("git lfs install: %v %s", err, out)
	}
	run(repo, "lfs", "track", "*.bin")
	content := make([]byte, 300<<10) // several pkt-lines and HTTP chunks
	_, _ = rand.Read(content)
	oid := lfstest.OID(content)
	must(t, os.WriteFile(filepath.Join(repo, "asset.bin"), content, 0o600))
	run(repo, "add", ".gitattributes", "asset.bin")
	run(repo, "commit", "-q", "-m", "add an asset")
	run(repo, "remote", "add", "origin", remote)
	run(repo, "push", "-q", "origin", "main")
	if got, ok := f.ref.Object(oid); !ok || !bytes.Equal(got, content) {
		t.Fatalf("object not uploaded to the LFS host (present %v)", ok)
	}

	clone := filepath.Join(dir, "clone")
	run(dir, "clone", "-q", remote, clone)
	got, err := os.ReadFile(filepath.Join(clone, "asset.bin"))
	must(t, err)
	if !bytes.Equal(got, content) {
		t.Fatalf("clone checked out %d bytes (a pointer?), want the object", len(got))
	}

	// The host saw git-lfs-authenticate for the repository with each channel's operation, never git-lfs-transfer.
	var auths []string
	for _, c := range f.commands() {
		if strings.Contains(c, "lfs") {
			auths = append(auths, c)
		}
	}
	want := map[string]bool{"git-lfs-authenticate acme/api.git upload": false, "git-lfs-authenticate acme/api.git download": false}
	for _, c := range auths {
		if _, ok := want[c]; !ok {
			t.Fatalf("unexpected LFS command on the host: %q", c)
		}
		want[c] = true
	}
	for c, seen := range want {
		if !seen {
			t.Fatalf("host never ran %q (ran %q)", c, auths)
		}
	}

	// Channels carry the service and the operation.
	ops := map[string]int{}
	for _, c := range f.lfsChannels() {
		ops[c[0]]++
	}
	if ops["upload"] == 0 || ops["download"] == 0 {
		t.Fatalf("lfs channels by operation: %v", ops)
	}

	var put, get bool
	for _, e := range f.timeline("git.lfs.object") {
		if e["oid"] != oid {
			continue
		}
		switch {
		case e["command"] == "put-object" && e["result"] == "ok" && e["operation"] == "upload":
			put = e["size"] == float64(len(content)) && e["bytes"] == float64(len(content)) && e["storage_host"] == lfstest.StorageHost
		case e["command"] == "get-object" && e["result"] == "ok" && e["operation"] == "download":
			get = e["bytes"] == float64(len(content)) && e["storage_host"] == lfstest.StorageHost
		}
	}
	if !put || !get {
		t.Fatalf("object events: put %v get %v: %v", put, get, f.timeline("git.lfs.object"))
	}
	if len(f.timeline("git.lfs.batch")) < 2 {
		t.Fatal("batch events missing")
	}
	f.noSecrets()
}

// Who may use Git LFS: the profile's opt-in and the capability of the operation decide, a profile that may not do it
// answers like an unknown repository (exit 82, ADR-0065), and git-lfs-authenticate is refused before any lookup. (The
// gateway switch off: TestGatewayGitLFSRefused.)
func TestGatewayGitLFSAccess(t *testing.T) {
	f := newLFSFx(t, map[string]inventory.RoleInput{
		"reader": {Capabilities: ptr([]string{inventory.CapGitRead}), Git: &inventory.GitRules{Repos: []string{"acme/**"}, LFS: lfsOn}},
		"nolfs": {Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}),
			Git: &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}}},
		"off": {Capabilities: ptr([]string{inventory.CapGitRead}),
			Git: &inventory.GitRules{Repos: []string{"acme/**"}, LFS: &inventory.GitLFSRules{Enabled: false}}},
	}, nil)
	logins := len(f.host.Logins())
	for _, c := range []struct{ user, cmd string }{
		{"agent", "git-lfs-transfer 'github/acme/api.git' upload"},          // reader cannot write; nolfs has not opted in
		{"github+nolfs", "git-lfs-transfer 'github/acme/api.git' download"}, // write profile without LFS
		{"github+off", "git-lfs-transfer 'github/acme/api.git' download"},   // opted out explicitly
		{"agent", "git-lfs-transfer 'github/other/api.git' download"},       // outside the repository patterns
		{"agent", "git-lfs-transfer 'nosuch/acme/api.git' download"},        // unknown remote
	} {
		out, errOut, code := f.runAs(c.user, c.cmd)
		if code != 82 || !strings.Contains(errOut, "repository not found or not permitted") || out != "" {
			t.Fatalf("%s as %s: %d %q %q", c.cmd, c.user, code, out, errOut)
		}
	}
	for _, c := range []struct{ cmd, msg string }{
		{"git-lfs-authenticate 'github/acme/api.git' download", "upgrade git-lfs to 3.0 or newer"},
		{"git-lfs-authenticate 'github/acme/api.git' upload", "upgrade git-lfs to 3.0 or newer"},
		{"git-lfs-authenticate", "upgrade git-lfs to 3.0 or newer"},
		{"git-lfs-transfer 'github/acme/api.git' push", "invalid git-lfs-transfer command"},
		{"git-lfs-transfer 'github/acme/../api.git' download", "invalid repository path"},
	} {
		out, errOut, code := f.runAs("agent", c.cmd)
		if code != 81 || !strings.Contains(errOut, c.msg) || strings.Contains(errOut, "{") || out != "" {
			t.Fatalf("%s: %d %q %q", c.cmd, code, out, errOut)
		}
	}
	if n := len(f.host.Logins()) - logins; n != 0 {
		t.Fatalf("refused LFS commands reached the git host: %d logins", n)
	}
	// A download the reader may do reaches the host's connection (no command runs until the agent's first batch).
	if _, _, code := f.runAs("agent", "git-lfs-transfer 'github/acme/api.git' download"); code != 1 {
		t.Fatalf("download without a client: exit %d", code)
	}
	if len(f.host.Logins()) == logins {
		t.Fatal("a permitted download did not connect to the host")
	}

	off := startGateway(t, func(c *config.Config) { c.Git.LFS.Enabled = false })
	off.gitRemote(map[string]inventory.RoleInput{
		"reader": {Capabilities: ptr([]string{inventory.CapGitRead}), Git: &inventory.GitRules{Repos: []string{"acme/**"}, LFS: lfsOn}},
	})
	for _, cmd := range []string{"git-lfs-transfer 'github/acme/api.git' download", "git-lfs-authenticate 'github/acme/api.git' download"} {
		_, errOut, code := off.runAs("agent", cmd)
		if code != 81 || !strings.Contains(errOut, "Git LFS is not supported through this gateway yet") {
			t.Fatalf("switch off, %s: %d %q", cmd, code, errOut)
		}
	}
}

// --- a raw git-lfs SSH protocol client, for what git-lfs itself does not do ---

type lfsConn struct {
	t    *testing.T
	sess *ssh.Session
	in   io.WriteCloser
	out  *bufio.Reader
	errb *bytes.Buffer
	done chan error
}

func (f *lfsFx) open(user, cmd string) *lfsConn {
	f.t.Helper()
	c, err := ssh.Dial("tcp", f.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(f.key.Signer)},
		HostKeyCallback: ssh.FixedHostKey(f.hostPK), Timeout: 5 * time.Second})
	must(f.t, err)
	f.t.Cleanup(func() { _ = c.Close() })
	s, err := c.NewSession()
	must(f.t, err)
	in, err := s.StdinPipe()
	must(f.t, err)
	out, err := s.StdoutPipe()
	must(f.t, err)
	lc := &lfsConn{t: f.t, sess: s, in: in, out: bufio.NewReader(out), errb: &bytes.Buffer{}, done: make(chan error, 1)}
	s.Stderr = lc.errb
	must(f.t, s.Start(cmd))
	go func() { lc.done <- s.Wait() }()
	// Negotiation: the server speaks first.
	if l := lc.section(); len(l) != 1 || l[0] != "version=1" {
		f.t.Fatalf("capabilities %q", l)
	}
	lc.send("version 1")
	lc.flush()
	lc.status(200)
	return lc
}

func (c *lfsConn) pkt(b []byte) {
	_, _ = fmt.Fprintf(c.in, "%04x", len(b)+4)
	_, _ = c.in.Write(b)
}
func (c *lfsConn) send(lines ...string) {
	for _, l := range lines {
		c.pkt([]byte(l + "\n"))
	}
}
func (c *lfsConn) flush() { _, _ = io.WriteString(c.in, "0000") }
func (c *lfsConn) delim() { _, _ = io.WriteString(c.in, "0001") }

// read returns one pkt-line: kind 0 flush, 1 delim, 2 data.
func (c *lfsConn) read() (int, []byte) {
	c.t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(c.out, hdr[:]); err != nil {
		c.t.Fatalf("read pkt: %v (stderr %q)", err, c.errb.String())
	}
	n, err := strconv.ParseUint(string(hdr[:]), 16, 16)
	must(c.t, err)
	switch n {
	case 0:
		return 0, nil
	case 1:
		return 1, nil
	}
	b := make([]byte, n-4)
	_, err = io.ReadFull(c.out, b)
	must(c.t, err)
	return 2, b
}

// section reads text lines up to the next flush-pkt; a delim-pkt is returned as "--".
func (c *lfsConn) section() []string {
	var out []string
	for {
		k, b := c.read()
		switch k {
		case 0:
			return out
		case 1:
			out = append(out, "--")
		default:
			out = append(out, strings.TrimSuffix(string(b), "\n"))
		}
	}
}

func (c *lfsConn) status(want int) []string {
	c.t.Helper()
	l := c.section()
	if len(l) == 0 || l[0] != "status "+strconv.Itoa(want) {
		c.t.Fatalf("status %q, want %d", l, want)
	}
	return l[1:]
}

func (c *lfsConn) batch(want int, objs ...[]byte) []string {
	c.send("batch", "transfer=ssh", "hash-algo=sha256", "refname=refs/heads/main")
	c.delim()
	for _, o := range objs {
		c.send(fmt.Sprintf("%s %d", lfstest.OID(o), len(o)))
	}
	c.flush()
	return c.status(want)
}

// putData sends put-object with the first n bytes of data (all of it when n < 0); with n < len(data) it stops there.
func (c *lfsConn) putData(data []byte, n int) {
	c.send("put-object "+lfstest.OID(data), "size="+strconv.Itoa(len(data)))
	c.delim()
	if n < 0 {
		n = len(data)
	}
	for b := data[:n]; len(b) > 0; {
		k := min(len(b), 65516)
		c.pkt(b[:k])
		b = b[k:]
	}
	if n == len(data) {
		c.flush()
	}
}

// exit waits for the session to end and returns its exit status.
func (c *lfsConn) exit(within time.Duration) int {
	c.t.Helper()
	select {
	case err := <-c.done:
		var ee *ssh.ExitError
		switch {
		case err == nil:
			return 0
		case errors.As(err, &ee):
			return ee.ExitStatus()
		}
		c.t.Fatalf("session: %v", err)
	case <-time.After(within):
		c.t.Fatalf("session still running after %v", within)
	}
	return -1
}

func blob(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func writerProfile() map[string]inventory.RoleInput {
	return map[string]inventory.RoleInput{
		"alice": {Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}),
			Git: &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}, LFS: lfsOn}},
	}
}

func (f *lfsFx) objectEvents(cmd string) []map[string]any {
	var out []map[string]any
	for _, e := range f.timeline("git.lfs.object") {
		if e["command"] == cmd {
			out = append(out, e)
		}
	}
	return out
}

// The channel byte limit: an upload that would exceed it is refused with 413 and recorded as "limit" (not a
// protocol error), the refused upload's data still counts, and a channel that keeps sending data past the limit is
// ended with exit 89.
func TestGatewayGitLFSChannelByteLimit(t *testing.T) {
	f := newLFSFx(t, writerProfile(), func(o *sshproxy.LFSOptions) {
		o.MaxBytesPerChannel, o.MaxObjectBytes = 1<<20, 1<<20
	})
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
	a, b := blob(600<<10), blob(600<<10)
	more := [][]byte{blob(1 << 20), blob(1 << 20), blob(1 << 20)}
	c.batch(200, append([][]byte{a, b}, more...)...)
	c.putData(a, -1)
	c.status(200)
	c.putData(b, -1)
	if msg := c.status(413); len(msg) < 2 || !strings.Contains(msg[1], "byte limit") {
		t.Fatalf("413 message %q", msg)
	}
	if _, ok := f.ref.Object(lfstest.OID(b)); ok {
		t.Fatal("refused object reached the host")
	}
	// Keep sending refused data: the channel ends once more than one object's worth is over the limit.
	ended := false
	for _, o := range more {
		c.putData(o, -1)
		k, l := c.readOrEnd()
		if !k {
			ended = true
			break
		}
		if len(l) == 0 || l[0] != "status 413" {
			t.Fatalf("status %q", l)
		}
	}
	if !ended {
		t.Fatal("channel kept accepting data past the hard limit")
	}
	if code := c.exit(10 * time.Second); code != sshproxy.CodeLimitExceeded {
		t.Fatalf("exit %d, want %d", code, sshproxy.CodeLimitExceeded)
	}
	var limit, ok int
	for _, e := range f.objectEvents("put-object") {
		switch e["result"] {
		case "limit":
			limit++
		case "ok":
			ok++
		}
	}
	if ok != 1 || limit < 1 {
		t.Fatalf("put-object events: %v", f.objectEvents("put-object"))
	}
	if ch := f.lfsChannels(); len(ch) != 1 || ch[0] != [2]string{"upload", "lfs_byte_limit"} {
		t.Fatalf("channels %v", ch)
	}
	f.noSecrets()
}

// readOrEnd reads a response section; false when the session ended instead.
func (c *lfsConn) readOrEnd() (bool, []string) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.out, hdr[:]); err != nil {
		return false, nil
	}
	var out []string
	n, _ := strconv.ParseUint(string(hdr[:]), 16, 16)
	for n != 0 {
		if n > 4 {
			b := make([]byte, n-4)
			if _, err := io.ReadFull(c.out, b); err != nil {
				return false, nil
			}
			out = append(out, strings.TrimSuffix(string(b), "\n"))
		}
		if _, err := io.ReadFull(c.out, hdr[:]); err != nil {
			return false, nil
		}
		n, _ = strconv.ParseUint(string(hdr[:]), 16, 16)
	}
	return true, out
}

// A revoked grant ends an LFS channel at once, also in the middle of an upload; nothing incomplete is stored.
func TestGatewayGitLFSRevocationMidTransfer(t *testing.T) {
	f := newLFSFx(t, writerProfile(), nil)
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
	data := blob(1 << 20)
	c.batch(200, data)
	c.putData(data, 300<<10) // the rest never comes
	time.Sleep(300 * time.Millisecond)
	ags, err := f.a.Agents.List(context.Background())
	must(t, err)
	grants, err := f.a.Access.ActiveGrantsForAgent(context.Background(), ags[0].ID, "")
	must(t, err)
	if len(grants) == 0 {
		t.Fatal("no grant")
	}
	for _, g := range grants {
		_, err = f.a.Access.RevokeGrant(context.Background(), policy.OperatorInfo{ID: "opr_admin", Roles: []string{"administrator"}, Enabled: true}, g.ID, "incident")
		must(t, err)
	}
	if code := c.exit(5 * time.Second); code != sshproxy.CodeAccessEnded {
		t.Fatalf("exit %d, want %d", code, sshproxy.CodeAccessEnded)
	}
	if _, ok := f.ref.Object(lfstest.OID(data)); ok {
		t.Fatal("an incomplete upload was stored")
	}
	ev := f.objectEvents("put-object")
	if len(ev) != 1 || ev[0]["result"] != "aborted" || ev[0]["status"] != float64(0) {
		t.Fatalf("put-object events %v", ev)
	}
}

// An agent that stops sending is ended by the idle timeout, while time spent waiting for the host is not idle.
func TestGatewayGitLFSIdleTimeout(t *testing.T) {
	f := newLFSFx(t, writerProfile(), func(o *sshproxy.LFSOptions) { o.IdleTimeout = 400 * time.Millisecond })
	slow := make(chan struct{})
	f.ref.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/objects/batch") {
			select {
			case <-slow:
			case <-time.After(time.Second): // longer than the idle timeout: the host is slow, the agent waits
				close(slow)
			}
		}
		return false
	}
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
	data := blob(1000)
	c.batch(200, data)
	t0 := time.Now()
	if code := c.exit(5 * time.Second); code != sshproxy.CodeAccessEnded {
		t.Fatalf("exit %d", code)
	}
	if d := time.Since(t0); d < 300*time.Millisecond {
		t.Fatalf("ended after %v, before the idle timeout", d)
	}
	if ch := f.lfsChannels(); len(ch) != 1 || ch[0] != [2]string{"upload", "idle_timeout"} {
		t.Fatalf("channels %v", ch)
	}
}

// Downloads: an object the storage breaks off mid-stream is recorded as a host error (not as the agent's fault), and
// a storage host outside the remote's lfs.hosts is refused and named in the record.
func TestGatewayGitLFSDownloadFailures(t *testing.T) {
	f := newLFSFx(t, map[string]inventory.RoleInput{
		"reader": {Capabilities: ptr([]string{inventory.CapGitRead}), Git: &inventory.GitRules{Repos: []string{"acme/**"}, LFS: lfsOn}},
	}, nil)
	good, broken := blob(200<<10), blob(200<<10)
	f.ref.Put(good)
	f.ref.Put(broken)
	f.ref.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/dl/"+lfstest.OID(broken) {
			return false
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(broken)))
		_, _ = w.Write(broken[:len(broken)/2])
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
		return true
	}
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
	c.batch(200, good, broken)
	c.send("get-object "+lfstest.OID(good), "size="+strconv.Itoa(len(good)))
	c.flush()
	for _, want := range []string{"status 200\n", "size=" + strconv.Itoa(len(good)) + "\n", ""} {
		k, b := c.read()
		if (want == "" && k != 1) || (want != "" && (k != 2 || string(b) != want)) {
			t.Fatalf("get-object header: kind %d, %d bytes, want %q", k, len(b), want)
		}
	}
	var got []byte
	for {
		k, b := c.read()
		if k == 0 {
			break
		}
		got = append(got, b...)
	}
	if !bytes.Equal(got, good) {
		t.Fatal("download differs")
	}
	c.send("get-object "+lfstest.OID(broken), "size="+strconv.Itoa(len(broken)))
	c.flush()
	_ = c.exit(10 * time.Second) // the stream cannot be taken back: the session ends without the final flush
	var res []string
	for _, e := range f.objectEvents("get-object") {
		res = append(res, fmt.Sprint(e["result"]))
		if e["oid"] == lfstest.OID(broken) && e["result"] != "host_error" {
			t.Fatalf("broken download recorded as %v", e)
		}
	}
	if len(res) != 2 {
		t.Fatalf("get-object results %v", res)
	}

	// lfs.hosts on the remote: downloads from another storage host are refused and the host is recorded.
	srv, err := f.a.Inventory.GetServerByAlias(context.Background(), "github")
	must(t, err)
	_, err = f.a.Inventory.UpdateServer(context.Background(), admin, srv.ID, inventory.ServerInput{Version: srv.Version,
		Git: &inventory.GitRemote{LFS: inventory.GitRemoteLFS{Hosts: []string{lfstest.BatchHost, lfstest.StorageHost}}}})
	must(t, err)
	f.ref.DownloadHost = lfstest.OtherHost
	c = f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
	c.batch(200, good)
	c.send("get-object "+lfstest.OID(good), "size="+strconv.Itoa(len(good)))
	c.flush()
	if msg := c.status(403); len(msg) < 2 || !strings.Contains(msg[1], lfstest.OtherHost) {
		t.Fatalf("refusal %q", msg)
	}
	c.send("quit")
	c.flush()
	c.status(200)
	if code := c.exit(5 * time.Second); code != 0 {
		t.Fatalf("exit %d", code)
	}
	ev := f.objectEvents("get-object")
	last := ev[len(ev)-1]
	if last["result"] != "refused" || last["storage_host"] != lfstest.OtherHost {
		t.Fatalf("refusal event %v", last)
	}
	for _, r := range f.ref.Requests() {
		if r.Host == lfstest.OtherHost {
			t.Fatal("the refused host was contacted")
		}
	}
	f.noSecrets()
}

// The batch-command cap of a channel is the gateway's git.lfs.max_batches_per_channel, which a profile's
// git.lfs.max_batches may only lower; the refusal (429) is recorded as a batch event.
func TestGatewayGitLFSBatchCap(t *testing.T) {
	prof := func(n int) map[string]inventory.RoleInput {
		return map[string]inventory.RoleInput{
			"alice": {Capabilities: ptr([]string{inventory.CapGitRead, inventory.CapGitWrite}),
				Git: &inventory.GitRules{Repos: []string{"acme/**"}, Push: gitproto.RefRules{Branches: []string{"**"}}, LFS: &inventory.GitLFSRules{Enabled: true, MaxBatches: n}}},
		}
	}
	gatewayCap := func(n int) func(*config.Config) {
		return func(c *config.Config) { c.Git.LFS.MaxBatchesPerChannel = n }
	}
	for _, tc := range []struct {
		name    string
		profile int
		gateway int // 0: the default
		allowed int // batches answered before the 429
	}{
		{"profile lowers the gateway default", 1, 0, 1},
		{"profile cannot raise the gateway cap", 5, 1, 1},
		{"profile lowers the gateway cap", 2, 3, 2},
		{"gateway cap without a profile value", 0, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tweaks []func(*config.Config)
			if tc.gateway > 0 {
				tweaks = append(tweaks, gatewayCap(tc.gateway))
			}
			f := newLFSFx(t, prof(tc.profile), nil, tweaks...)
			c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
			data := blob(1 << 10)
			for i := 0; i < tc.allowed; i++ {
				c.batch(200, data)
			}
			if msg := c.batch(429, data); len(msg) < 2 || !strings.Contains(msg[1], "too many batch commands") {
				t.Fatalf("429 message %q", msg)
			}
			ev := f.timeline("git.lfs.batch")
			if len(ev) != tc.allowed+1 {
				t.Fatalf("batch events %v, want %d", ev, tc.allowed+1)
			}
			if last := ev[len(ev)-1]; last["status"] != float64(429) || last["operation"] != "upload" || last["repo"] != "acme/api" {
				t.Fatalf("refused batch event %v", last)
			}
		})
	}
}
