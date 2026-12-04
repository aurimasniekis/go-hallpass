package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/apiproxy"
	"github.com/aurimasniekis/go-hallpass/internal/apirules"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/lfstest"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/opauth"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
)

// ADR-0067 T5: role edits made through the operator REST API reach live channels end to end. A change that removes
// or changes what a running channel uses ends it within the enforcement bound (exit 87, reason role_changed, a
// classified detail); an identical re-save, a cosmetic edit and a server-level edit end nothing. Each test shares one
// gateway across its steps and waits on conditions with deadlines, never on fixed sleeps.

// restAPI is the gateway's operator REST API, served on a test listener and called with an administrator API token
// (as Terraform and other automation do).
type restAPI struct {
	base  string
	token string
}

// withREST serves the operator REST API of the gateway being started; call login once it runs.
func withREST(t *testing.T, api *restAPI) Option {
	return func(a *App) {
		ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // test listener
		must(t, err)
		t.Cleanup(func() { _ = ln.Close() })
		a.HTTPListener, api.base = ln, "http://"+ln.Addr().String()
	}
}

// login creates an administrator and an API token for it.
func (api *restAPI) login(t *testing.T, a *App) {
	t.Helper()
	ctx := context.Background()
	op, err := a.Auth.Create(ctx, admin, opauth.CreateInput{Email: "automation@example.com", DisplayName: "Automation",
		Roles: []string{opauth.RoleAdministrator}})
	must(t, err)
	_, api.token, err = a.Auth.CreateAPIToken(ctx, &opauth.Principal{Operator: op}, "role-edit-e2e", opauth.RoleAdministrator, 0, true)
	must(t, err)
}

// call sends one request (ifMatch > 0 sets If-Match) and fails unless it answers with status want.
func (api *restAPI) call(t *testing.T, want int, method, path string, body any, ifMatch int64) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		must(t, err)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, api.base+path, rd)
	must(t, err)
	req.Header.Set("Authorization", "Bearer "+api.token)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if ifMatch > 0 {
		req.Header.Set("If-Match", strconv.Quote(strconv.FormatInt(ifMatch, 10)))
	}
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	must(t, err)
	if res.StatusCode != want {
		t.Fatalf("%s %s: %d %s, want %d", method, path, res.StatusCode, b, want)
	}
	var out map[string]any
	if len(b) > 0 {
		must(t, json.Unmarshal(b, &out))
	}
	return out
}

func version(t *testing.T, obj map[string]any) int64 {
	t.Helper()
	v, ok := obj["version"].(float64)
	if !ok {
		t.Fatalf("no version in %v", obj)
	}
	return int64(v)
}

// patch edits an object (".../roles/<id>", ".../servers/<id>") at its current version and returns the new object.
func (api *restAPI) patch(t *testing.T, path string, body map[string]any) map[string]any {
	t.Helper()
	cur := api.call(t, http.StatusOK, http.MethodGet, path, nil, 0)
	return api.call(t, http.StatusOK, http.MethodPatch, path, body, version(t, cur))
}

func (api *restAPI) patchRole(t *testing.T, id string, body map[string]any) map[string]any {
	t.Helper()
	return api.patch(t, "/api/v1/roles/"+id, body)
}

// resaveRole writes a role back exactly as GET returns it (without the read-only fields), as a Terraform apply with
// no change in the configuration does. The version goes up; nothing else changes.
func (api *restAPI) resaveRole(t *testing.T, id string) map[string]any {
	t.Helper()
	cur := api.call(t, http.StatusOK, http.MethodGet, "/api/v1/roles/"+id, nil, 0)
	body := map[string]any{}
	for k, v := range cur {
		switch k {
		case "id", "server_id", "version", "created_at", "updated_at", "deleted_at":
		default:
			body[k] = v
		}
	}
	out := api.call(t, http.StatusOK, http.MethodPatch, "/api/v1/roles/"+id, body, version(t, cur))
	if version(t, out) != version(t, cur)+1 {
		t.Fatalf("re-save: version %d to %d", version(t, cur), version(t, out))
	}
	return out
}

// waitUntil polls cond until it holds or within passes.
func waitUntil(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		select {
		case <-ctx.Done():
			t.Fatalf("no %s within %s", what, within)
		case <-tick.C:
		}
	}
}

// wait receives from ch within d.
func wait[T any](t *testing.T, ch <-chan T, d time.Duration, what string) T {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	select {
	case v := <-ch:
		return v
	case <-ctx.Done():
		t.Fatalf("no %s within %s", what, d)
	}
	var zero T
	return zero
}

// rechecks reads hallpass_enforcer_role_rechecks_total{trigger, result}: role passes that checked live channels.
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

// rolePasses counts every role pass, whatever its trigger and result.
func (g *gw) rolePasses() int {
	n := 0
	for _, tr := range []string{"event", "reconcile", "register"} {
		for _, res := range []string{"pass", "ended", "error"} {
			n += g.rechecks(tr, res)
		}
	}
	return n
}

// channelRec is the newest channel row of a role.
type channelRec struct {
	id, state, reason, detail string
	gatewayCode               int
}

func (g *gw) newestChannel(t *testing.T, roleID string) channelRec {
	t.Helper()
	var c channelRec
	must(t, g.a.Store.ReadDB().QueryRowContext(context.Background(), `SELECT id, state, coalesce(close_reason, ''), coalesce(close_detail, ''),
		coalesce(gateway_exit_code, -1) FROM ssh_channels WHERE role_id = ? ORDER BY opened_at DESC, id DESC LIMIT 1`, roleID).
		Scan(&c.id, &c.state, &c.reason, &c.detail, &c.gatewayCode))
	return c
}

// closedChannel waits until the newest channel of a role is no longer open (rows close a moment after the agent sees
// the exit) and returns it.
func (g *gw) closedChannel(t *testing.T, roleID string) channelRec {
	t.Helper()
	var c channelRec
	waitUntil(t, 5*time.Second, "closed channel", func() bool {
		c = g.newestChannel(t, roleID)
		return c.state != "opening" && c.state != "active"
	})
	return c
}

// roleEnded asserts the newest channel of a role was ended by a role change with detail and the gateway exit code
// (87 for SSH channels; an API tunnel channel has none, -1).
func (g *gw) roleEnded(t *testing.T, roleID, detail string, code int) {
	t.Helper()
	c := g.closedChannel(t, roleID)
	if c.reason != access.ReasonRoleChanged || c.detail != detail || c.gatewayCode != code {
		t.Fatalf("channel %s closed with %q / %q, gateway exit %d; want %q / %q, %d", c.id, c.reason, c.detail, c.gatewayCode,
			access.ReasonRoleChanged, detail, code)
	}
}

// liveSession is a gateway session that keeps running (stdin stays open).
type liveSession struct {
	in   io.WriteCloser
	out  syncBuf
	errb syncBuf
	done chan error
}

func (g *gw) startSession(t *testing.T, user, cmd string) *liveSession {
	t.Helper()
	c, err := ssh.Dial("tcp", g.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(g.key.Signer)},
		HostKeyCallback: ssh.FixedHostKey(g.hostPK), Timeout: 5 * time.Second})
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	s, err := c.NewSession()
	must(t, err)
	l := &liveSession{done: make(chan error, 1)}
	l.in, err = s.StdinPipe()
	must(t, err)
	s.Stdout, s.Stderr = &l.out, &l.errb
	must(t, s.Start(cmd))
	go func() { l.done <- s.Wait() }()
	return l
}

// echo sends a line and waits for it to come back: the channel works end to end.
func (l *liveSession) echo(t *testing.T, line string) {
	t.Helper()
	_, err := io.WriteString(l.in, line+"\n")
	must(t, err)
	waitUntil(t, 10*time.Second, "echo of "+line, func() bool { return strings.Contains(l.out.String(), line) })
}

// ended asserts the session ended with exit 87 and the agent notice within the enforcement bound of t0.
func (l *liveSession) ended(t *testing.T, t0 time.Time, notice string) {
	t.Helper()
	err := wait(t, l.done, time.Until(t0.Add(access.EnforcementBound)), "end of the session within the bound")
	lat := time.Since(t0)
	var ee *ssh.ExitError
	if !errors.As(err, &ee) || ee.ExitStatus() != sshproxy.CodeAccessEnded {
		t.Fatalf("session ended with %v (stderr %q), want exit %d", err, l.errb.String(), sshproxy.CodeAccessEnded)
	}
	if !strings.Contains(l.errb.String(), notice) {
		t.Fatalf("agent notice %q, want %q", l.errb.String(), notice)
	}
	t.Logf("ended %s after the change", lat.Round(time.Millisecond))
}

const roleChangedNotice = "access ended (" + access.ReasonRoleChanged + ")"

// Git: a live fetch and a push whose checksum is withheld end when the profile loses git-read or git-write, a live
// fetch ends when the repository patterns stop covering it, and an identical re-save and a cosmetic edit during a
// push let it land.
func TestGatewayRoleEditEndsLiveGit(t *testing.T) {
	api := &restAPI{}
	e := setupThinPush(t, thinPushOpts{optIn: true, opts: []Option{withREST(t, api)}})
	g := e.g
	api.login(t, g.a)
	role := e.role.ID
	baseline := map[string]any{"capabilities": []string{inventory.CapGitRead, inventory.CapGitWrite},
		"git": map[string]any{"repos": []string{"acme/**"}, "push": map[string]any{"branches": []string{"**"}}, "thin_push_bases": true}}
	// only(c) keeps only capability c. thin_push_bases needs both git capabilities and push rules need git-write, so
	// they go in the same edit.
	only := func(c string) map[string]any {
		git := map[string]any{"repos": []string{"acme/**"}}
		if c == inventory.CapGitWrite {
			git["push"] = map[string]any{"branches": []string{"**"}}
		}
		return map[string]any{"capabilities": []string{c}, "git": git}
	}
	const fetch = "git-upload-pack 'github/acme/api.git'"
	liveFetch := func() *liveSession {
		l := g.startSession(t, "agent", fetch)
		waitUntil(t, 10*time.Second, "ref advertisement", func() bool { return strings.Contains(l.out.String(), "refs/heads/main") })
		return l
	}

	// A fetch the agent is in the middle of (the host's upload-pack waits for its wants) loses git-read.
	l := liveFetch()
	t0 := time.Now()
	api.patchRole(t, role, only(inventory.CapGitWrite))
	l.ended(t, t0, roleChangedNotice)
	g.roleEnded(t, role, access.DetailCapabilityRemoved, sshproxy.CodeAccessEnded)
	api.patchRole(t, role, baseline)

	// The same for a narrowed repository pattern.
	l = liveFetch()
	t0 = time.Now()
	api.patchRole(t, role, map[string]any{"git": map[string]any{"repos": []string{"acme/web"}, "push": map[string]any{"branches": []string{"**"}},
		"thin_push_bases": true}})
	l.ended(t, t0, roleChangedNotice)
	g.roleEnded(t, role, access.DetailRepositoryNotCovered, sshproxy.CodeAccessEnded)
	api.patchRole(t, role, baseline)

	// A push loses git-write while the gateway withholds its pack checksum (the thin-push base fetch hangs on the
	// host): the host gets a truncated pack and main stays where it was.
	type pushOut struct {
		out  string
		code int
	}
	fetching := make(chan struct{})
	var once sync.Once
	e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
		_, _ = io.WriteString(stdout, v2Advert)
		once.Do(func() { close(fetching) })
		_, _ = io.Copy(io.Discard, stdin) // never answers; ends when the gateway closes the session
		return 0
	}})
	pushed := make(chan pushOut, 1)
	go func() { out, code := e.push("origin", "HEAD:main"); pushed <- pushOut{out, code} }()
	wait(t, fetching, 30*time.Second, "base fetch")
	t0 = time.Now()
	api.patchRole(t, role, only(inventory.CapGitRead))
	r := wait(t, pushed, time.Until(t0.Add(access.EnforcementBound)), "end of the push within the bound")
	t.Logf("push ended %s after the change", time.Since(t0).Round(time.Millisecond))
	if r.code == 0 || !strings.Contains(r.out, roleChangedNotice) {
		t.Fatalf("push: %d %s", r.code, r.out)
	}
	if got := e.hostRef("main"); got != e.old {
		t.Fatalf("host main moved to %q, want %q", got, e.old)
	}
	g.roleEnded(t, role, access.DetailCapabilityRemoved, sshproxy.CodeAccessEnded)
	e.hooks.Store(nil)
	api.patchRole(t, role, baseline)

	// An identical re-save and then a cosmetic edit while a push runs (held on the host before receive-pack starts):
	// each makes the enforcer re-check the channel, which passes, and the push lands.
	holding, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	e.hooks.Store(&thinPushHooks{beforeReceive: func() { close(holding); <-release }})
	go func() { out, code := e.push("--no-thin", "origin", "HEAD:main"); pushed <- pushOut{out, code} }()
	wait(t, holding, 30*time.Second, "push on the host")
	// A cursor tick may see the row before the event does, so count both triggers.
	passed := func() int {
		return g.rechecks("event", "pass") + g.rechecks("reconcile", "pass") + g.rechecks("event", "ended") + g.rechecks("reconcile", "ended")
	}
	endedN := func() int { return g.rechecks("event", "ended") + g.rechecks("reconcile", "ended") }
	passes, ends := passed(), endedN()
	api.resaveRole(t, role)
	checked := func(n int) func() bool {
		return func() bool { return passed() == passes+n }
	}
	waitUntil(t, access.EnforcementBound, "re-check after the re-save", checked(1))
	api.patchRole(t, role, map[string]any{"display_name": "Alice (CI)", "description": "pushes for the CI agent",
		"labels": map[string]string{"team": "web"}, "restriction_notes": "no force pushes", "max_concurrent": 7})
	if n := endedN(); n != ends {
		t.Fatalf("the re-check after the identical re-save ended the push channel")
	}
	waitUntil(t, access.EnforcementBound, "re-check after the cosmetic edit", checked(2))
	if n := endedN(); n != ends {
		t.Fatalf("the re-check after the cosmetic edit ended the push channel")
	}
	if c := g.newestChannel(t, role); c.state != "active" {
		t.Fatalf("push channel is %s (%s / %s)", c.state, c.reason, c.detail)
	}
	releaseOnce.Do(func() { close(release) })
	r = wait(t, pushed, 30*time.Second, "push result")
	if r.code != 0 || e.hostRef("main") != e.merge {
		t.Fatalf("push after the re-save and the cosmetic edit: %d %s; host main %q, want %q", r.code, r.out, e.hostRef("main"), e.merge)
	}
	if c := g.closedChannel(t, role); c.reason == access.ReasonRoleChanged {
		t.Fatalf("push channel closed with %q / %q", c.reason, c.detail)
	}
}

// gate is a TCP proxy in front of the destination that can hold the next connection: the gateway dials the
// destination after RegisterChannel and before Enforcer.Register, so a held dial opens the window of ADR-0067 item 8.
type gate struct {
	ln      net.Listener
	target  string
	armed   atomic.Bool
	arrived chan struct{}
	release chan struct{}
	once    sync.Once
}

func startGate(t *testing.T, target string) *gate {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // test listener
	must(t, err)
	gt := &gate{ln: ln, target: target, arrived: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() { _ = ln.Close(); gt.open() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go gt.forward(c)
		}
	}()
	return gt
}

func (gt *gate) open() { gt.once.Do(func() { close(gt.release) }) }

func (gt *gate) forward(c net.Conn) {
	defer c.Close()
	if gt.armed.CompareAndSwap(true, false) {
		close(gt.arrived)
		<-gt.release
	}
	d, err := net.Dial("tcp", gt.target) //nolint:noctx // test proxy
	if err != nil {
		return
	}
	defer d.Close()
	go func() { _, _ = io.Copy(d, c); _ = d.Close() }()
	_, _ = io.Copy(c, d)
}

// SSH: a shell that loses shell, a role edit while a channel is being opened, and a server disable that ends the
// channel through its grant.
func TestGatewayRoleEditEndsLiveSSH(t *testing.T) {
	api := &restAPI{}
	g := startGatewayWith(t, []Option{withREST(t, api)})
	api.login(t, g.a)
	g.dest.Exec = func(_ string, stdin io.Reader, stdout, _ io.Writer) uint32 {
		_, _ = io.Copy(stdout, stdin) // runs until the gateway closes the channel
		return 0
	}
	role := g.role.ID
	caps := api.call(t, http.StatusOK, http.MethodGet, "/api/v1/roles/"+role, nil, 0)["capabilities"]
	without := func(c string) map[string]any {
		var out []string
		for _, v := range caps.([]any) {
			if v != c {
				out = append(out, v.(string))
			}
		}
		return map[string]any{"capabilities": out}
	}
	restore := map[string]any{"capabilities": caps}
	// The destination behind a gate, so that a dial can be held.
	host, port := g.dest.Addr()
	gt := startGate(t, net.JoinHostPort(host, strconv.Itoa(port)))
	gateHost, gatePort, _ := net.SplitHostPort(gt.ln.Addr().String())
	gp, _ := strconv.Atoi(gatePort)
	api.patch(t, "/api/v1/servers/"+g.srv.ID, map[string]any{"address": gateHost, "port": gp})

	// A shell (no PTY: the destination echoes) whose role loses shell.
	l := g.startSession(t, "agent", "connect web1 --role inspect")
	l.echo(t, "shell-is-live")
	t0 := time.Now()
	api.patchRole(t, role, without(inventory.CapShell))
	l.ended(t, t0, roleChangedNotice)
	g.roleEnded(t, role, access.DetailCapabilityRemoved, sshproxy.CodeAccessEnded)
	api.patchRole(t, role, restore)

	// A role edit while a second channel is being opened: RegisterChannel has read the old role and the gateway is
	// dialing the destination. The live channel ends; once its end shows the enforcer has the change, the dial goes on
	// and Enforcer.Register re-checks the opening channel against the new role and refuses it. The destination never
	// runs its command.
	live := g.startSession(t, "agent", "exec web1 --role inspect -- cat")
	live.echo(t, "exec-is-live")
	gt.armed.Store(true)
	opening := g.startSession(t, "agent", "exec web1 --role inspect -- cat")
	wait(t, gt.arrived, 10*time.Second, "dial of the opening channel")
	commands, refused := len(g.dest.Commands()), g.rechecks("register", "ended")
	t0 = time.Now()
	api.patchRole(t, role, without(inventory.CapExec))
	live.ended(t, t0, roleChangedNotice)
	gt.open()
	opening.ended(t, t0, `"code":"access_ended"`) // refused at open: the usual open-time refusal, not the end notice
	if n := len(g.dest.Commands()); n != commands {
		t.Fatalf("the refused channel reached the destination: %v", g.dest.Commands()[commands:])
	}
	if n := g.rechecks("register", "ended"); n != refused+1 {
		t.Fatalf("register re-checks that refused a channel: %d to %d", refused, n)
	}
	// Recorded as a channel that never started, like any refusal at open.
	if c := g.closedChannel(t, role); c.state != "failed" || c.reason != "failed_before_start" || c.gatewayCode != sshproxy.CodeAccessEnded {
		t.Fatalf("refused channel %s: %s %q / %q, gateway exit %d", c.id, c.state, c.reason, c.detail, c.gatewayCode)
	}
	// ... and attributed to the role edit: the close data names the role, the version and the role_changed detail.
	if c := g.closedChannel(t, role); !strings.Contains(c.detail, access.ReasonRoleChanged) || strings.Contains(c.detail, "access ended before") {
		t.Fatalf("refused channel %s: detail %q lacks the role_changed attribution", c.id, c.detail)
	}
	var closed string
	must(t, g.a.Store.ReadDB().QueryRowContext(context.Background(), `SELECT data_json FROM timeline_events
		WHERE type = 'channel.failed' AND channel_id = ?`, g.closedChannel(t, role).id).Scan(&closed))
	for _, want := range []string{`"reason":"failed_before_start"`, `"role_changed_detail":"capability_removed"`, `"role_id":"` + role + `"`, `"role_version":`} {
		if !strings.Contains(closed, want) {
			t.Errorf("refused channel's close data %s lacks %s", closed, want)
		}
	}
	api.patchRole(t, role, restore)

	// A server disable ends the channel through its grant (ADR-0067 item 12), not through a role pass.
	l = g.startSession(t, "agent", "exec web1 --role inspect -- cat")
	l.echo(t, "before-disable")
	t0 = time.Now()
	api.call(t, http.StatusOK, http.MethodPost, "/api/v1/servers/"+g.srv.ID+"/disable", nil, 0)
	l.ended(t, t0, "access ended ("+access.ReasonTargetDisabled+")")
	if c := g.closedChannel(t, role); c.reason != access.ReasonTargetDisabled || c.gatewayCode != sshproxy.CodeAccessEnded {
		t.Fatalf("channel closed with %q / %q, gateway exit %d", c.reason, c.detail, c.gatewayCode)
	}
}

// Git LFS: turning git.lfs off ends an upload in progress; removing a storage host from the git remote (a
// server-level edit, ADR-0067 item 12) ends nothing and refuses the next batch.
func TestGatewayRoleEditEndsLiveLFS(t *testing.T) {
	api := &restAPI{}
	f := newLFSFxWith(t, writerProfile(), nil, []Option{withREST(t, api)})
	api.login(t, f.a)
	ctx := context.Background()
	srv, err := f.a.Inventory.GetServerByAlias(ctx, "github")
	must(t, err)
	var role string
	must(t, f.a.Store.ReadDB().QueryRowContext(ctx, `SELECT id FROM server_roles WHERE alias = 'alice'`).Scan(&role))
	hosts := func(h ...string) map[string]any {
		return map[string]any{"git": map[string]any{"lfs": map[string]any{"hosts": h}}}
	}
	api.patch(t, "/api/v1/servers/"+srv.ID, hosts(lfstest.BatchHost, lfstest.StorageHost))

	// Server-level edit, pinned (item 12): the batch host leaves the remote's list while a download channel is open.
	// No role pass runs and the channel is not ended; its next batch is refused. A server-keyed trigger would change
	// this deliberately.
	obj := blob(10 << 10)
	f.ref.Put(obj)
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
	c.batch(200, obj)
	passes := f.rolePasses()
	api.patch(t, "/api/v1/servers/"+srv.ID, hosts(lfstest.OtherHost))
	c.send("batch", "transfer=ssh", "hash-algo=sha256", "refname=refs/heads/main")
	c.delim()
	c.send(lfstest.OID(obj) + " " + strconv.Itoa(len(obj)))
	c.flush()
	if l := c.section(); len(l) == 0 || l[0] == "status 200" {
		t.Fatalf("a batch for a host removed from the remote was served: %q", l)
	}
	if ch := f.newestChannel(t, role); ch.state != "active" {
		t.Fatalf("the server edit ended the channel: %+v", ch)
	}
	if n := f.rolePasses(); n != passes {
		t.Fatalf("a server edit started a role pass: %d to %d", passes, n)
	}
	c.send("quit")
	c.flush()
	if code := c.exit(5 * time.Second); code != 0 {
		t.Fatalf("quit after the server edit: exit %d", code)
	}
	if ch := f.closedChannel(t, role); ch.reason == access.ReasonRoleChanged {
		t.Fatalf("channel closed with %q / %q", ch.reason, ch.detail)
	}
	api.patch(t, "/api/v1/servers/"+srv.ID, hosts(lfstest.BatchHost, lfstest.StorageHost))

	// git.lfs turned off while an object is being uploaded: the channel ends, the storage request is cut before its
	// declared length and the object is recorded as aborted.
	up := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
	data := blob(1 << 20)
	up.batch(200, data)
	before := len(f.ref.Requests())
	up.putData(data, len(data)/2)
	waitUntil(t, 10*time.Second, "upload request to the storage host", func() bool {
		for _, r := range f.ref.Requests()[before:] {
			if r.Host == lfstest.StorageHost {
				return true
			}
		}
		return false
	})
	t0 := time.Now()
	api.patchRole(t, role, map[string]any{"git": map[string]any{"repos": []string{"acme/**"}, "push": map[string]any{"branches": []string{"**"}}}})
	if code := up.exit(time.Until(t0.Add(access.EnforcementBound))); code != sshproxy.CodeAccessEnded {
		t.Fatalf("upload ended with exit %d (stderr %q), want %d", code, up.errb.String(), sshproxy.CodeAccessEnded)
	}
	t.Logf("upload ended %s after the change", time.Since(t0).Round(time.Millisecond))
	if !strings.Contains(up.errb.String(), roleChangedNotice) {
		t.Fatalf("agent notice %q", up.errb.String())
	}
	f.roleEnded(t, role, access.DetailLFSDisabled, sshproxy.CodeAccessEnded)
	if _, ok := f.ref.Object(lfstest.OID(data)); ok {
		t.Fatal("the cut upload was stored")
	}
	waitUntil(t, 5*time.Second, "aborted put-object record", func() bool {
		for _, ev := range f.objectEvents("put-object") {
			if ev["oid"] == lfstest.OID(data) && ev["result"] == "aborted" {
				return true
			}
		}
		return false
	})
}

// ADR-0067 item 8 (LFS call site): a git-lfs-transfer channel whose role is edited while it opens is refused at open and
// recorded with the role_changed attribution, like an SSH channel.
func TestGatewayRoleEditRefusesOpeningLFS(t *testing.T) {
	api := &restAPI{}
	f := newLFSFxWith(t, writerProfile(), nil, []Option{withREST(t, api)})
	api.login(t, f.a)
	ctx := context.Background()
	srv, err := f.a.Inventory.GetServerByAlias(ctx, "github")
	must(t, err)
	var role string
	must(t, f.a.Store.ReadDB().QueryRowContext(ctx, `SELECT id FROM server_roles WHERE alias = 'alice'`).Scan(&role))
	host, port := f.host.Addr()
	gt := startGate(t, net.JoinHostPort(host, strconv.Itoa(port)))
	gateHost, gatePort, _ := net.SplitHostPort(gt.ln.Addr().String())
	gp, _ := strconv.Atoi(gatePort)
	api.patch(t, "/api/v1/servers/"+srv.ID, map[string]any{"address": gateHost, "port": gp})

	gt.armed.Store(true)
	c, err := ssh.Dial("tcp", f.addr, &ssh.ClientConfig{User: "agent", Auth: []ssh.AuthMethod{ssh.PublicKeys(f.key.Signer)},
		HostKeyCallback: ssh.FixedHostKey(f.hostPK), Timeout: 5 * time.Second})
	must(t, err)
	t.Cleanup(func() { _ = c.Close() })
	s, err := c.NewSession()
	must(t, err)
	done := make(chan error, 1)
	must(t, s.Start("git-lfs-transfer 'github/acme/api.git' download"))
	go func() { done <- s.Wait() }()
	wait(t, gt.arrived, 10*time.Second, "dial of the opening channel")
	refused := f.rechecks("register", "ended")
	api.patchRole(t, role, map[string]any{"git": map[string]any{"repos": []string{"acme/**"}, "push": map[string]any{"branches": []string{"**"}}}})
	gt.open()
	select {
	case err := <-done:
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || ee.ExitStatus() != sshproxy.CodeAccessEnded {
			t.Fatalf("refused channel: %v, want exit %d", err, sshproxy.CodeAccessEnded)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the opening channel was not refused")
	}
	if n := f.rechecks("register", "ended"); n != refused+1 {
		t.Fatalf("register re-checks that refused a channel: %d to %d", refused, n)
	}
	if c := f.closedChannel(t, role); c.state != "failed" || c.reason != "failed_before_start" || c.gatewayCode != sshproxy.CodeAccessEnded ||
		!strings.Contains(c.detail, access.ReasonRoleChanged) {
		t.Fatalf("refused channel %s: %s %q / %q, gateway exit %d", c.id, c.state, c.reason, c.detail, c.gatewayCode)
	}
	var closed string
	must(t, f.a.Store.ReadDB().QueryRowContext(ctx, `SELECT data_json FROM timeline_events WHERE type = 'channel.failed' AND channel_id = ?`,
		f.closedChannel(t, role).id).Scan(&closed))
	for _, want := range []string{`"role_changed_detail":"lfs_disabled"`, `"role_id":"` + role + `"`, `"role_version":`} {
		if !strings.Contains(closed, want) {
			t.Errorf("refused channel's close data %s lacks %s", closed, want)
		}
	}
}

// API tunnel: the channel of a profile that loses api ends and cancels its request in flight, while the same tunnel
// keeps serving the other profile. An API profile cannot lose api through an edit (validateRole allows only api on API
// targets, ADR-0067 T4 note 5), so the change is made in the database as an edit would commit it, and reaches the
// enforcer through its role cursor. Removing the host from the API target (a server-level edit, item 12) ends no
// channel; the next request is refused.
func TestGatewayRoleEditEndsAPITunnelChannel(t *testing.T) {
	port, pool, seen := fakeAPI(t)
	api := &restAPI{}
	g := startGatewayWith(t, []Option{WithAPIProxyOptions(func(o *apiproxy.Options) {
		o.Guard, _ = egress.NewPublic([]string{"0.0.0.0/0"}, []string{"127.0.0.0/8"}, wrapperResolver{}, 5*time.Second)
		o.RootCAs, o.UpstreamPort = pool, port
	}), withREST(t, api)})
	api.login(t, g.a)
	ctx := context.Background()
	srv, err := g.a.Inventory.CreateServer(ctx, admin, inventory.ServerInput{Alias: ptr("gh"), Kind: ptr(inventory.KindAPI),
		API: &inventory.APITarget{Hosts: []string{wrapperHost}}})
	must(t, err)
	profile := func(alias, method string) string {
		r, err := g.a.Inventory.CreateRole(ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr(alias),
			API: &inventory.APIRules{Rules: []apirules.Rule{{Effect: apirules.Allow, Methods: []string{method}}}}})
		must(t, err)
		_, err = g.a.APIService.SetCredential(ctx, admin, r.ID, apiproxy.CredentialInput{Type: apiproxy.CredBearer, Secret: "token-" + alias + "-0001"})
		must(t, err)
		return r.ID
	}
	read, write := profile("read", http.MethodGet), profile("write", http.MethodPost)
	bundle, _, code := g.run("api ca")
	if code != 0 {
		t.Fatalf("api ca: %d", code)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM([]byte(bundle))

	// One tunnel: every request goes over the same forwarded CONNECT connection.
	sc, err := g.client(g.key)
	must(t, err)
	defer sc.Close()
	var tunnels atomic.Int32
	tr := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "127.0.0.1:18080"}),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			tunnels.Add(1)
			return sc.Dial("tcp", apiproxy.Host+":443")
		},
		TLSClientConfig: &tls.Config{RootCAs: caPool}, MaxConnsPerHost: 1}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: 30 * time.Second}
	doErr := func(method, path string) (int, string, error) {
		req, err := http.NewRequestWithContext(ctx, method, "https://"+wrapperHost+path, strings.NewReader("{}"))
		if err != nil {
			return 0, "", err
		}
		res, err := hc.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer res.Body.Close()
		var e struct {
			HallPass struct {
				Code string `json:"code"`
			} `json:"hallpass"`
		}
		b, _ := io.ReadAll(res.Body)
		_ = json.Unmarshal(b, &e)
		return res.StatusCode, e.HallPass.Code, nil
	}
	do := func(method, path string) (int, string) {
		t.Helper()
		st, code, err := doErr(method, path)
		must(t, err)
		return st, code
	}
	if st, code := do(http.MethodGet, "/repos/acme/api"); st != http.StatusOK {
		t.Fatalf("read: %d %s", st, code)
	}

	// A write in flight when its profile loses api.
	type result struct {
		st   int
		code string
		err  error
	}
	inFlight := make(chan result, 1)
	go func() { st, code, err := doErr(http.MethodPost, "/hang"); inFlight <- result{st, code, err} }()
	waitUntil(t, 10*time.Second, "write in flight upstream", func() bool {
		for _, s := range seen() {
			if strings.HasPrefix(s, "POST /hang ") {
				return true
			}
		}
		return false
	})
	t0 := time.Now()
	must(t, g.a.Store.W().Exec(ctx, `UPDATE server_roles SET capabilities_json = '["exec"]', version = version + 1, updated_at = ? WHERE id = ?`,
		time.Now().UnixMicro(), write))
	r := wait(t, inFlight, time.Until(t0.Add(access.EnforcementBound)), "cancelled request within the bound")
	t.Logf("request in flight cancelled %s after the change", time.Since(t0).Round(time.Millisecond))
	if r.err != nil {
		t.Fatalf("request in flight: %v", r.err)
	}
	if r.st != http.StatusServiceUnavailable || r.code != "access_ended" {
		t.Fatalf("request in flight: %d %q, want 503 access_ended", r.st, r.code)
	}
	g.roleEnded(t, write, access.DetailCapabilityRemoved, -1) // a tunnel channel has no exit code: the agent got 503
	waitUntil(t, 5*time.Second, "cancellation of the request upstream", func() bool {
		for _, s := range seen() {
			if s == "cancelled POST /hang" {
				return true
			}
		}
		return false
	})
	// The tunnel and the read profile's channel keep working.
	if st, code := do(http.MethodGet, "/repos/acme/api"); st != http.StatusOK {
		t.Fatalf("read after the write profile's change: %d %s", st, code)
	}
	if c := g.newestChannel(t, read); c.state != "active" {
		t.Fatalf("read channel is %s (%s / %s)", c.state, c.reason, c.detail)
	}
	if n := tunnels.Load(); n != 1 {
		t.Fatalf("%d tunnels, want one", n)
	}

	// Server-level edit, pinned (item 12): the host leaves the API target. No role pass, no channel ends; the next
	// request is refused within the profile cache's lifetime.
	passes := g.rolePasses()
	api.patch(t, "/api/v1/servers/"+srv.ID, map[string]any{"api": map[string]any{"hosts": []string{"other.example.com"}}})
	upstream := len(seen())
	waitUntil(t, 5*time.Second, "refusal of the removed host", func() bool {
		st, code := do(http.MethodGet, "/repos/acme/api")
		if st == http.StatusOK {
			upstream = len(seen())
		}
		return st == http.StatusForbidden && code == "not_permitted"
	})
	if n := len(seen()); n != upstream {
		t.Fatalf("a request for the removed host reached the API: %v", seen()[upstream:])
	}
	if c := g.newestChannel(t, read); c.state != "active" {
		t.Fatalf("the server edit ended the read channel: %s (%s / %s)", c.state, c.reason, c.detail)
	}
	if n := g.rolePasses(); n != passes {
		t.Fatalf("a server edit started a role pass: %d to %d", passes, n)
	}
}
