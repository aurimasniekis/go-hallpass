package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/apiproxy"
	"github.com/aurimasniekis/go-hallpass/internal/apirules"
	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/lfstest"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics/metricstest"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
	"github.com/aurimasniekis/go-hallpass/internal/testutil/sshtest"
)

// reloadRunning writes the running configuration, changed by mutate, to a file and reloads the app from it, the way
// SIGHUP does (ADR-0069 §1). Only what mutate changes differs from the running configuration.
func reloadRunning(t *testing.T, a *App, mutate func(*config.Config)) *ReloadOutcome {
	t.Helper()
	a.reload.mu.Lock()
	b, err := yaml.Marshal(a.reload.running)
	a.reload.mu.Unlock()
	must(t, err)
	var c config.Config
	must(t, yaml.Unmarshal(b, &c))
	mutate(&c)
	b, err = yaml.Marshal(&c)
	must(t, err)
	path := filepath.Join(t.TempDir(), "hallpass.yaml")
	must(t, os.WriteFile(path, b, 0o600))
	a.reload.mu.Lock()
	a.reload.path = path
	a.reload.mu.Unlock()
	o, err := a.Reload(context.Background(), ReloadTriggerSignal)
	if err != nil {
		t.Fatalf("reload: %v (outcome %+v)", err, o)
	}
	return o
}

// forwarder is a TCP forwarder listening on another loopback address, so that one destination can be reached at an
// address a narrowing keeps while another is dropped. It closes its connections when the test ends.
type forwarder struct {
	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func startForwarder(t *testing.T, listen, target string) *forwarder {
	t.Helper()
	ln, err := net.Listen("tcp", listen) //nolint:noctx // test listener
	must(t, err)
	fw := &forwarder{ln: ln, conns: map[net.Conn]struct{}{}}
	fw.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fw.wg.Go(func() { fw.forward(c, target) })
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		fw.mu.Lock()
		for c := range fw.conns {
			_ = c.Close()
		}
		fw.mu.Unlock()
		fw.wg.Wait()
	})
	return fw
}

func (fw *forwarder) track(c net.Conn) bool {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.conns == nil {
		return false
	}
	fw.conns[c] = struct{}{}
	return true
}

func (fw *forwarder) forward(c net.Conn, target string) {
	defer c.Close()
	if !fw.track(c) {
		return
	}
	d, err := net.Dial("tcp", target) //nolint:noctx // test proxy
	if err != nil {
		return
	}
	defer d.Close()
	fw.track(d)
	go func() { _, _ = io.Copy(d, c); _ = d.Close() }()
	_, _ = io.Copy(c, d)
}

func (fw *forwarder) addr() (string, int) {
	a := fw.ln.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

// addSSHServer adds a server at host:port that dest answers (directly or through a forwarder), with an "inspect" role
// and an active credential, and returns the role.
func (g *gw) addSSHServer(t *testing.T, dest *sshtest.Server, alias, host string, port int) *inventory.Role {
	t.Helper()
	ctx := context.Background()
	srv, err := g.a.Inventory.CreateServer(ctx, admin, inventory.ServerInput{Alias: ptr(alias), Address: ptr(host), Port: ptr(port)})
	must(t, err)
	_, err = g.a.Inventory.AddHostIdentity(ctx, admin, srv.ID, dest.KnownHostsLine(0))
	must(t, err)
	role, err := g.a.Inventory.CreateRole(ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr("inspect"), RemoteUser: ptr("ro")})
	must(t, err)
	cred, err := g.a.Credentials.Generate(ctx, admin, role.ID)
	must(t, err)
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cred.PublicKey))
	must(t, err)
	dest.Authorize(pk)
	_, err = g.a.Credentials.Probe(ctx, admin, cred.ID)
	must(t, err)
	_, err = g.a.Credentials.Activate(ctx, admin, cred.ID, false)
	must(t, err)
	return role
}

// reloadable makes the test gateway's configuration pass the validation a reload runs (startGateway skips it: no
// HTTP listener, no public URL).
func reloadable(c *config.Config) {
	c.PublicURL = "https://hallpass.example.com"
	c.HTTP.Listen = "127.0.0.1:0"
}

const egressChangedNotice = "access ended (" + access.ReasonEgressChanged + ")"

// endedBy waits until done delivers the end of an agent session, at the latest at deadline, and checks that it ended
// with exit 87 and the egress_changed notice.
func endedBy(t *testing.T, what string, done <-chan error, stderr func() string, deadline time.Time) {
	t.Helper()
	select {
	case err := <-done:
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || ee.ExitStatus() != sshproxy.CodeAccessEnded {
			t.Fatalf("%s ended with %v (stderr %q), want exit %d", what, err, stderr(), sshproxy.CodeAccessEnded)
		}
		if !strings.Contains(stderr(), egressChangedNotice) {
			t.Fatalf("%s: agent notice %q, want %q", what, stderr(), egressChangedNotice)
		}
	case <-time.After(time.Until(deadline)):
		t.Fatalf("%s still running at the deadline", what)
	}
}

// channelsClosedWith counts the channel rows closed with reason.
func (g *gw) channelsClosedWith(t *testing.T, reason string) int {
	t.Helper()
	var n int
	must(t, g.a.Store.ReadDB().QueryRowContext(context.Background(),
		`SELECT count(*) FROM ssh_channels WHERE close_reason = ? AND gateway_exit_code = ?`, reason, sshproxy.CodeAccessEnded).Scan(&n))
	return n
}

// auditDetails returns the plain details of the audit events with action.
func (g *gw) auditDetails(t *testing.T, action string) []string {
	t.Helper()
	rows, err := g.a.Store.ReadDB().QueryContext(context.Background(), `SELECT details_json FROM audit_events WHERE action = ? ORDER BY seq`, action)
	must(t, err)
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		must(t, rows.Scan(&d))
		out = append(out, d)
	}
	must(t, rows.Err())
	return out
}

// ADR-0069 T4, decision a: a reload that narrows egress ends, within 1 s, a live shell, a live git fetch and a live
// Git LFS channel (through its SSH upstream) whose destination is no longer allowed, with egress_changed (exit 87,
// recorded, audited, counted), while a channel to a destination the narrowing keeps runs on. A widening afterwards ends
// nothing.
func TestGatewayEgressNarrowingEndsLiveChannels(t *testing.T) {
	f := newLFSFx(t, writerProfile(), nil, reloadable, func(c *config.Config) {
		c.Egress.AllowSpecialCIDRs = []string{"127.0.0.0/8"}
	})
	g := f.gw
	echo := func(_ string, stdin io.Reader, stdout, _ io.Writer) uint32 {
		_, _ = io.Copy(stdout, stdin) // runs until the gateway closes the channel
		return 0
	}
	g.dest.Exec = echo
	if out, code := runGit(t, f.hostRoot, "init", "-q", "--bare", "-b", "main", "acme/api.git"); code != 0 {
		t.Fatalf("init host repository: %s", out)
	}
	// web2 is reached at 127.0.0.2, which the narrowing keeps; web1 (127.0.0.1) and the git host (127.0.0.1) are
	// dropped.
	web2 := sshtest.Start(t)
	web2.Exec = echo
	host, port := web2.Addr()
	fw := startForwarder(t, "127.0.0.2:0", net.JoinHostPort(host, strconv.Itoa(port)))
	fwHost, fwPort := fw.addr()
	g.addSSHServer(t, web2, "web2", fwHost, fwPort)

	shell := g.startSession(t, "agent", "connect web1 --role inspect")
	shell.echo(t, "shell-is-live")
	kept := g.startSession(t, "agent", "exec web2 --role inspect -- cat")
	kept.echo(t, "kept-is-live")
	fetch := g.startSession(t, "agent", "git-upload-pack 'github/acme/api.git'")
	waitUntil(t, 10*time.Second, "advertisement of the git host", func() bool { return fetch.out.String() != "" })
	obj := blob(4 << 10)
	f.ref.Put(obj)
	lfsCh := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
	lfsCh.batch(200, obj)

	terms := metricstest.Value(t, g.a.Metrics, "hallpass_enforcer_terminations_total", "reason", access.ReasonEgressChanged)
	t0 := time.Now()
	o := reloadRunning(t, g.a, func(c *config.Config) { c.Egress.AllowSpecialCIDRs = []string{"127.0.0.2/32"} })
	deadline := t0.Add(time.Second)
	if o.Result != ReloadApplied || o.ChannelsEnded != 3 || o.ServersDenied != 2 {
		t.Fatalf("outcome %+v; want applied, 3 channels ended, 2 servers denied (web1, github)", o)
	}
	endedBy(t, "shell", shell.done, shell.errb.String, deadline)
	endedBy(t, "git fetch", fetch.done, fetch.errb.String, deadline)
	endedBy(t, "git lfs", lfsCh.done, lfsCh.errb.String, deadline)
	t.Logf("live channels ended %s after the reload started", time.Since(t0).Round(time.Millisecond))

	kept.echo(t, "kept-after-narrowing")
	// The destination connections were closed through the enforcer only: the egress guard tracks no connections, and
	// each channel is recorded with the enforcer's reason (a connection closed under the channel would end it as a
	// destination error instead).
	if g.a.Guard.Snapshot().Tracked {
		t.Fatal("the SSH egress guard tracks connections")
	}
	waitUntil(t, 5*time.Second, "channel records", func() bool { return g.channelsClosedWith(t, access.ReasonEgressChanged) == 3 })
	if v := metricstest.Value(t, g.a.Metrics, "hallpass_enforcer_terminations_total", "reason", access.ReasonEgressChanged); v != terms+3 {
		t.Fatalf("terminations{egress_changed} %v, want %v", v, terms+3)
	}
	if d := g.auditDetails(t, "activity.terminated"); len(d) != 3 || d[0] != `{"reason":"egress_changed"}` {
		t.Fatalf("activity.terminated audit details: %v", d)
	}
	rel := g.auditDetails(t, "config.reloaded")
	if len(rel) != 1 || !strings.Contains(rel[0], `"channels_ended":3`) || !strings.Contains(rel[0], `"servers_denied":2`) {
		t.Fatalf("config.reloaded details: %v", rel)
	}
	// A new channel to a dropped destination is refused at dial time; one to the kept destination opens.
	if _, _, code := g.run("exec web1 --role inspect -- true"); code == 0 {
		t.Fatal("a channel to a dropped destination opened")
	}

	// A widening ends nothing, and the dropped destination is reachable again.
	o = reloadRunning(t, g.a, func(c *config.Config) { c.Egress.AllowSpecialCIDRs = []string{"127.0.0.0/8"} })
	if o.Result != ReloadApplied || o.ChannelsEnded != 0 || o.ServersDenied != 0 {
		t.Fatalf("widening outcome %+v", o)
	}
	kept.echo(t, "kept-after-widening")
	if _, stderr, code := g.run("exec web1 --role inspect -- true"); code != 0 {
		t.Fatalf("exec on web1 after the widening: %d %q", code, stderr)
	}
	if n := g.channelsClosedWith(t, access.ReasonEgressChanged); n != 3 {
		t.Fatalf("channels ended with egress_changed: %d", n)
	}
}

// runGit runs git in dir and returns its combined output and exit code.
func runGit(t *testing.T, dir string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("git", args...) //nolint:noctx // test helper
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return string(out), ee.ExitCode()
	}
	must(t, err)
	return string(out), 0
}

// ADR-0069 T4: a git.lfs.* narrowing during an upload closes the LFS client's pooled connection to the storage host
// mid-transfer (the guard's sweep): the transfer fails and is not stored, and the next request to a dropped host is
// refused. The SSH channel itself is not ended: the egress lists did not change.
func TestGatewayLFSNarrowingClosesPooledConnection(t *testing.T) {
	f := newLFSFx(t, writerProfile(), nil, reloadable)
	// The fixture's guard resolves the test host names; the reload swaps it like the app's own LFS guard.
	f.a.lfsGuard = f.guard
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
	o := reloadRunning(t, f.a, func(c *config.Config) {
		c.Git.LFS.AllowCIDRs, c.Git.LFS.AllowSpecialCIDRs = []string{"0.0.0.0/0", "::/0"}, nil // 127.0.0.0/8 dropped
	})
	if o.Result != ReloadApplied || o.ChannelsEnded != 0 {
		t.Fatalf("outcome %+v", o)
	}
	go func() {
		for b := data[len(data)/2:]; len(b) > 0; {
			k := min(len(b), 65516)
			up.pkt(b[:k])
			b = b[k:]
		}
		up.flush()
	}()
	// The upload's connection was closed under it: the put fails and nothing is stored.
	if l := up.section(); len(l) == 0 || l[0] == "status 200" {
		t.Fatalf("put-object after the narrowing: %q", l)
	}
	if _, ok := f.ref.Object(lfstest.OID(data)); ok {
		t.Fatal("the cut upload was stored")
	}
	// The next request dials through the narrowed policy and is refused.
	reqs := len(f.ref.Requests())
	if l := up.batch(403, data); len(l) == 0 || !strings.Contains(l[len(l)-1], "egress policy") {
		t.Fatalf("batch after the narrowing: %q", l)
	}
	if n := len(f.ref.Requests()); n != reqs {
		t.Fatalf("the refused batch reached the LFS server (%d requests)", n-reqs)
	}
	// The channel itself runs on until the agent quits.
	up.send("quit")
	up.flush()
	if code := up.exit(5 * time.Second); code != 0 {
		t.Fatalf("quit after the narrowing: exit %d (stderr %q)", code, up.errb.String())
	}
}

// staticResolver resolves the names it holds and nothing else.
type staticResolver map[string]string

func (r staticResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := r[host]; ok {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// ADR-0069 T4: an api_proxy.* narrowing closes the API proxy's pooled connection to an address it no longer allows,
// and the next request through the agent's tunnel is refused without reaching the API. The API tunnel channel itself is
// not ended (its upstream changes per request).
func TestGatewayAPINarrowingClosesPooledConnection(t *testing.T) {
	const host = "api.example.com" // covered by the httptest certificate
	var hits atomic.Int32
	closed := make(chan struct{}, 16)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	up.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	up.StartTLS()
	t.Cleanup(up.Close)
	port := up.Listener.Addr().(*net.TCPAddr).Port
	pool := x509.NewCertPool()
	pool.AddCert(up.Certificate())
	var guard *egress.Guard
	g := startGatewayWith(t, []Option{WithAPIProxyOptions(func(o *apiproxy.Options) {
		var err error
		guard, err = egress.NewPublic([]string{"0.0.0.0/0", "::/0"}, []string{"127.0.0.0/8"}, staticResolver{host: "127.0.0.1"}, 2*time.Second,
			egress.WithTracking())
		must(t, err)
		o.Guard, o.RootCAs, o.UpstreamPort = guard, pool, port
	})}, reloadable)
	g.a.apiGuard = guard // the reload swaps the guard the proxy dials through
	ctx := context.Background()
	srv, err := g.a.Inventory.CreateServer(ctx, admin, inventory.ServerInput{Alias: ptr("gh"), Kind: ptr(inventory.KindAPI),
		API: &inventory.APITarget{Hosts: []string{host}}})
	must(t, err)
	role, err := g.a.Inventory.CreateRole(ctx, admin, srv.ID, inventory.RoleInput{Alias: ptr("read"),
		API: &inventory.APIRules{Rules: []apirules.Rule{{Effect: apirules.Allow, Methods: []string{"GET"}}}}})
	must(t, err)
	_, err = g.a.APIService.SetCredential(ctx, admin, role.ID, apiproxy.CredentialInput{Type: apiproxy.CredBearer, Secret: "test-token-0001"})
	must(t, err)
	bundle, _, code := g.run("api ca")
	if code != 0 {
		t.Fatalf("api ca: %d", code)
	}

	c, err := g.client(g.key)
	must(t, err)
	defer c.Close()
	conn, err := c.Dial("tcp", apiproxy.Host+":443")
	must(t, err)
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	must(t, err)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT: %d", resp.StatusCode)
	}
	cp := x509.NewCertPool()
	cp.AppendCertsFromPEM([]byte(bundle))
	tc := tls.Client(&bufConn{Conn: conn, r: br}, &tls.Config{ServerName: host, RootCAs: cp})
	must(t, tc.Handshake())
	tr := bufio.NewReader(tc)
	get := func() *http.Response {
		t.Helper()
		_, _ = io.WriteString(tc, "GET /user HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		resp, err := http.ReadResponse(tr, nil)
		must(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp
	}
	if r := get(); r.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("first GET: %d, %d upstream requests", r.StatusCode, hits.Load())
	}
	// The proxy now holds a pooled (idle, kept-alive) connection to 127.0.0.1.
	select {
	case <-closed:
		t.Fatal("the upstream connection closed before the reload")
	default:
	}

	o := reloadRunning(t, g.a, func(c *config.Config) {
		c.APIProxy.AllowCIDRs, c.APIProxy.AllowSpecialCIDRs = []string{"0.0.0.0/0", "::/0"}, nil // 127.0.0.0/8 dropped
	})
	if o.Result != ReloadApplied || o.ChannelsEnded != 0 {
		t.Fatalf("outcome %+v", o)
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("the pooled upstream connection was not closed within 1s of the reload")
	}
	r := get()
	if r.StatusCode == http.StatusOK || hits.Load() != 1 {
		t.Fatalf("GET after the narrowing: %d (%q), %d upstream requests", r.StatusCode, r.Header.Get("X-Hallpass-Error"), hits.Load())
	}
	if n := g.channelsClosedWith(t, access.ReasonEgressChanged); n != 0 {
		t.Fatalf("%d channels ended with egress_changed", n)
	}
}
