package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/lfstest"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
)

// R-18 T5a: the security cases of the Git LFS end-to-end suite that the first tests (git_lfs_e2e_test.go) did not
// cover. They speak the git-lfs SSH protocol with the raw client of that file, because real git-lfs never sends a
// wrong object, a refused host or an oversized batch; the real-git-lfs case is TestGatewayGitLFSEndToEnd.

func readerProfile(lfs *inventory.GitLFSRules) map[string]inventory.RoleInput {
	return map[string]inventory.RoleInput{
		"reader": {Capabilities: ptr([]string{inventory.CapGitRead}), Git: &inventory.GitRules{Repos: []string{"acme/**"}, LFS: lfs}},
	}
}

// getStatus sends get-object and returns the status line and message of the answer; the data of a 200 is read to its
// end.
func (c *lfsConn) getStatus(data []byte) (int, []string) {
	c.t.Helper()
	c.send("get-object "+lfstest.OID(data), "size="+strconv.Itoa(len(data)))
	c.flush()
	var l []string
	for { // the status section: a refusal ends with a flush-pkt, a success with a delim-pkt before the data
		k, b := c.read()
		if k == 0 {
			break
		}
		if k == 1 {
			for k, _ := c.read(); k != 0; k, _ = c.read() { // the data, up to the flush-pkt
			}
			break
		}
		l = append(l, strings.TrimSuffix(string(b), "\n"))
	}
	if len(l) == 0 || !strings.HasPrefix(l[0], "status ") {
		c.t.Fatalf("get-object answer %q", l)
	}
	code, err := strconv.Atoi(strings.TrimPrefix(l[0], "status "))
	must(c.t, err)
	return code, l[1:]
}

// putStatus sends put-object with the given declared OID, size and body and returns the answer.
func (c *lfsConn) putStatus(oid string, size int, body []byte) (int, []string) {
	c.t.Helper()
	c.send("put-object "+oid, "size="+strconv.Itoa(size))
	c.delim()
	for b := body; len(b) > 0; {
		k := min(len(b), 65516)
		c.pkt(b[:k])
		b = b[k:]
	}
	c.flush()
	l := c.section()
	if len(l) == 0 || !strings.HasPrefix(l[0], "status ") {
		c.t.Fatalf("put-object answer %q", l)
	}
	code, err := strconv.Atoi(strings.TrimPrefix(l[0], "status "))
	must(c.t, err)
	return code, l[1:]
}

func (c *lfsConn) quit() {
	c.t.Helper()
	c.send("quit")
	c.flush()
	c.status(200)
	if code := c.exit(5 * time.Second); code != 0 {
		c.t.Fatalf("exit %d", code)
	}
}

func (f *lfsFx) requestsTo(host string) int {
	n := 0
	for _, r := range f.ref.Requests() {
		if r.Host == host {
			n++
		}
	}
	return n
}

// verifyRequests is the number of POST .../verify requests the reference host saw.
func (f *lfsFx) verifyRequests() int {
	n := 0
	for _, r := range f.ref.Requests() {
		if r.Method == http.MethodPost && strings.HasSuffix(r.Path, "/verify") {
			n++
		}
	}
	return n
}

// countResolver counts the lookups of each host name made through the egress guard (a dial always resolves, so a
// host that was never looked up was never dialled).
type countResolver struct {
	inner egress.Resolver
	mu    sync.Mutex
	n     map[string]int
}

func (r *countResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	if r.n == nil {
		r.n = map[string]int{}
	}
	r.n[host]++
	r.mu.Unlock()
	return r.inner.LookupNetIP(ctx, network, host)
}

func (r *countResolver) count(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.n[host]
}

// except is the number of lookups of hosts other than the given ones.
func (r *countResolver) except(hosts ...string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := 0
	for h, n := range r.n {
		if !slices.Contains(hosts, h) {
			t += n
		}
	}
	return t
}

// newCountedFx is newLFSFx with a counting resolver in front of the reference host's names.
func newCountedFx(t *testing.T, profiles map[string]inventory.RoleInput) (*lfsFx, *countResolver) {
	t.Helper()
	rr := &countResolver{inner: lfstestResolver{}}
	f := newLFSFx(t, profiles, func(o *sshproxy.LFSOptions) { o.Guard = rebindGuard(t, rr) })
	return f, rr
}

func (f *lfsFx) setLFSHosts(hosts ...string) {
	f.t.Helper()
	srv, err := f.a.Inventory.GetServerByAlias(context.Background(), "github")
	must(f.t, err)
	_, err = f.a.Inventory.UpdateServer(context.Background(), admin, srv.ID, inventory.ServerInput{Version: srv.Version,
		Git: &inventory.GitRemote{LFS: inventory.GitRemoteLFS{Hosts: hosts}}})
	must(f.t, err)
}

// An object the batch of this repository's channel did not offer is never fetched, and a channel for another
// repository reaches the host's authentication for that repository only: the reference host refuses it, so the
// gateway never talks to the storage.
func TestGatewayGitLFSOtherRepository(t *testing.T) {
	f := newLFSFx(t, readerProfile(lfsOn), nil)
	mine, theirs := blob(1000), blob(1000)
	f.ref.Put(mine)
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
	c.batch(200, mine)
	before := f.requestsTo(lfstest.StorageHost)
	if code, msg := c.getStatus(theirs); code != 404 {
		t.Fatalf("get-object of an object no batch offered: %d %q", code, msg)
	}
	if n := f.requestsTo(lfstest.StorageHost); n != before {
		t.Fatalf("an unoffered object reached the storage host (%d requests)", n-before)
	}
	c.quit()

	// Another repository the profile may use: the git host does not issue credentials for it.
	other := f.requestsTo(lfstest.BatchHost) + f.requestsTo(lfstest.StorageHost)
	_, errOut, code := f.runAs("agent", "git-lfs-transfer 'github/acme/other.git' download")
	if code == 0 {
		t.Fatalf("a channel for a repository the host did not authenticate succeeded: %q", errOut)
	}
	if n := f.requestsTo(lfstest.BatchHost) + f.requestsTo(lfstest.StorageHost); n != other {
		t.Fatalf("a refused repository reached the LFS hosts (%d requests)", n-other)
	}
	for _, cmd := range f.commands() {
		if strings.Contains(cmd, "other") && !strings.HasPrefix(cmd, "git-lfs-authenticate 'acme/other.git' download") {
			t.Fatalf("unexpected host command %q", cmd)
		}
	}
	f.noSecrets()
}

// The object size limit: a batch that declares an object over the limit is refused with 413 before the host is
// asked; a profile may lower the gateway's limit but not raise it. At the limit the object passes.
func TestGatewayGitLFSMaxObjectBytes(t *testing.T) {
	prof := func(n int64) map[string]inventory.RoleInput {
		p := writerProfile()
		a := p["alice"]
		a.Git.LFS = &inventory.GitLFSRules{Enabled: true, MaxObjectBytes: n}
		p["alice"] = a
		return p
	}
	for _, tc := range []struct {
		name            string
		profile, global int64
	}{
		{"gateway limit", 0, 1 << 20},
		{"profile lowers the gateway limit", 1 << 20, 4 << 20},
		{"profile cannot raise the gateway limit", 4 << 20, 1 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLFSFx(t, prof(tc.profile), func(o *sshproxy.LFSOptions) { o.MaxObjectBytes = tc.global })
			c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
			big, ok := blob(1<<20+1), blob(1<<20)
			batches := f.requestsTo(lfstest.BatchHost)
			if msg := c.batch(413, big); len(msg) < 2 || !strings.Contains(msg[1], "larger than the limit of 1048576 bytes") {
				t.Fatalf("413 message %q", msg)
			}
			if n := f.requestsTo(lfstest.BatchHost); n != batches {
				t.Fatalf("an oversized batch reached the host (%d requests)", n-batches)
			}
			c.batch(200, ok)
			if code, msg := c.putStatus(lfstest.OID(ok), len(ok), ok); code != 200 {
				t.Fatalf("object at the limit: %d %q", code, msg)
			}
			if _, have := f.ref.Object(lfstest.OID(ok)); have {
				t.Fatal("stored before verify") // the reference host stores on verify
			}
			c.send("verify-object "+lfstest.OID(ok), "size="+strconv.Itoa(len(ok)))
			c.flush()
			c.status(200)
			if _, have := f.ref.Object(lfstest.OID(ok)); !have {
				t.Fatal("object at the limit was not stored")
			}
			if _, have := f.ref.Object(lfstest.OID(big)); have {
				t.Fatal("oversized object stored")
			}
			c.quit()
			ev := f.timeline("git.lfs.batch") // the refused batch, then the accepted one
			if len(ev) != 2 || ev[0]["status"] != float64(413) || ev[1]["status"] != float64(200) {
				t.Fatalf("batch events %v", ev)
			}
		})
	}
}

// An object whose bytes do not match the declared OID or size is refused with 422 (recorded as "mismatch"), the
// host never stores it, and the channel stays usable for a correct object.
func TestGatewayGitLFSObjectMismatch(t *testing.T) {
	f := newLFSFx(t, writerProfile(), nil)
	good, other := blob(5000), blob(5000)
	short := blob(3000)
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
	c.batch(200, good, short)
	// The OID is another object's: same size, different bytes.
	if code, msg := c.putStatus(lfstest.OID(good), len(good), other); code != 422 {
		t.Fatalf("wrong bytes for the OID: %d %q", code, msg)
	}
	// The body is shorter than the declared size, then longer.
	if code, msg := c.putStatus(lfstest.OID(good), len(good), good[:len(good)-1]); code != 422 {
		t.Fatalf("short body: %d %q", code, msg)
	}
	if code, msg := c.putStatus(lfstest.OID(good), len(good), append(append([]byte(nil), good...), 'x')); code != 422 {
		t.Fatalf("long body: %d %q", code, msg)
	}
	// A size other than the batch's is refused before any data is taken.
	if code, msg := c.putStatus(lfstest.OID(short), len(short)+1, append(append([]byte(nil), short...), 'x')); code != 400 {
		t.Fatalf("size differing from the batch: %d %q", code, msg)
	}
	for _, d := range [][]byte{good, other, short} {
		if _, have := f.ref.Object(lfstest.OID(d)); have {
			t.Fatal("a mismatching object was stored")
		}
	}
	// "Never stored": the reference host stores an object on verify only, so no refusal may have led to one.
	if n := f.verifyRequests(); n != 0 {
		t.Fatalf("%d verify requests after refused uploads", n)
	}
	if code, msg := c.putStatus(lfstest.OID(good), len(good), good); code != 200 {
		t.Fatalf("correct object after the refusals: %d %q", code, msg)
	}
	var mismatch int
	for _, e := range f.objectEvents("put-object") {
		if e["result"] == "mismatch" {
			mismatch++
		}
	}
	if mismatch != 3 {
		t.Fatalf("put-object events %v", f.objectEvents("put-object"))
	}
	c.quit()
	f.noSecrets()
}

// batchHook makes the reference host answer the download batch with the given href for every object, with the
// storage's own handler otherwise.
func batchHook(f *lfsFx, href func(oid string) string) {
	f.ref.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/objects/batch") {
			return false
		}
		var in struct {
			Objects []struct {
				OID  string `json:"oid"`
				Size int64  `json:"size"`
			} `json:"objects"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			return false
		}
		objs := []map[string]any{}
		for _, o := range in.Objects {
			objs = append(objs, map[string]any{"oid": o.OID, "size": o.Size, "actions": map[string]any{
				"download": map[string]any{"href": href(o.OID), "expires_in": 60}, "upload": map[string]any{"href": href(o.OID), "expires_in": 60}}})
		}
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		_ = json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": objs, "hash_algo": "sha256"})
		return true
	}
}

// URLs the git host chooses are checked before any connection: internal and metadata addresses (literal or by name),
// plain HTTP, another port, credentials in the URL. No such request reaches the network, the agent gets a fixed
// refusal and the record names no URL.
func TestGatewayGitLFSSSRFHrefs(t *testing.T) {
	for _, tc := range []struct {
		name, href string
		want       int
		hostSeen   string // a host of the reference server that must not have been contacted ("" for none)
		noLookup   bool   // the refusal comes from the URL policy: no host but the batch host may be resolved
	}{
		{"private address literal", "https://10.1.2.3/dl/x", 502, "", true},
		{"metadata address literal", "https://169.254.169.254/latest/meta-data/", 502, "", true},
		{"loopback literal", "https://127.0.0.1/dl/x", 502, "", true},
		{"private address by name", "https://" + lfstest.Internal + "/dl/x", 403, lfstest.Internal, false},
		{"metadata address by name", "https://" + lfstest.Metadata + "/dl/x", 403, lfstest.Metadata, false},
		{"plain http", "http://" + lfstest.StorageHost + "/dl/x", 502, lfstest.StorageHost, true},
		{"plain http on port 443", "http://" + lfstest.StorageHost + ":443/dl/x", 502, lfstest.StorageHost, true},
		{"another port", "https://" + lfstest.StorageHost + ":8443/dl/x", 502, lfstest.StorageHost, true},
		{"credentials in the URL", "https://user:pw@" + lfstest.StorageHost + "/dl/x", 502, lfstest.StorageHost, true},
		{"localhost name", "https://localhost/dl/x", 502, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, rr := newCountedFx(t, readerProfile(lfsOn))
			data := blob(500)
			batchHook(f, func(string) string { return tc.href })
			c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
			c.batch(200, data)
			code, msg := c.getStatus(data)
			if code != tc.want {
				t.Fatalf("get-object: %d %q, want %d", code, msg, tc.want)
			}
			for _, m := range msg {
				if strings.Contains(m, "10.1.2.3") || strings.Contains(m, "169.254") || strings.Contains(m, "user") || strings.Contains(m, "pw@") {
					t.Fatalf("the refusal repeats the URL: %q", msg)
				}
			}
			if tc.hostSeen != "" && f.requestsTo(tc.hostSeen) != 0 {
				t.Fatalf("%s was contacted", tc.hostSeen)
			}
			if f.requestsTo(lfstest.StorageHost) != 0 {
				t.Fatal("the storage host was contacted")
			}
			// Nothing is resolved before the refusal: for a redirect the URL policy refuses it, and for a batch href
			// Client.dial's port check does (the href's host is normalised without its port). A plain-http request sent to
			// the reference server's TLS port would also fail, but never reaches a handler, so check that nothing was resolved.
			if tc.noLookup {
				if n := rr.except(lfstest.BatchHost); n != 0 {
					t.Fatalf("the href's host was resolved (%d lookups): the URL policy did not refuse it", n)
				}
			}
			c.quit()
			f.noSecrets()
		})
	}

	t.Run("upload to an internal address", func(t *testing.T) {
		f := newLFSFx(t, writerProfile(), nil)
		data := blob(500)
		batchHook(f, func(string) string { return "https://" + lfstest.Internal + "/ul/x" })
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
		c.batch(200, data)
		if code, msg := c.putStatus(lfstest.OID(data), len(data), data); code != 403 {
			t.Fatalf("put-object: %d %q", code, msg)
		}
		if f.requestsTo(lfstest.Internal) != 0 {
			t.Fatal("the internal host was contacted")
		}
		c.quit()
	})
}

// Redirects from the storage host: to a host outside the remote's lfs.hosts, to an internal address, to plain HTTP
// and any redirect of an upload are refused; the target is never contacted and the credentials never leave the host
// they were issued for.
func TestGatewayGitLFSRedirects(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		hosts        bool // restrict lfs.hosts to the batch and storage hosts
		want         int
		contacted    string
		noRedial     bool // refused by the URL policy: the storage host was resolved once (the first request), no other host at all
	}{
		{"to a host outside lfs.hosts", "https://" + lfstest.OtherHost + "/dl/x", true, 403, lfstest.OtherHost, false},
		{"to an internal address by name", "https://" + lfstest.Internal + "/dl/x", false, 403, lfstest.Internal, false},
		{"to a metadata address by name", "https://" + lfstest.Metadata + "/dl/x", false, 403, lfstest.Metadata, false},
		{"to an address literal", "https://169.254.169.254/dl/x", false, 502, "", true},
		{"to plain http", "http://" + lfstest.StorageHost + "/dl/x", false, 502, "", true},
		{"to plain http on port 443", "http://" + lfstest.StorageHost + ":443/dl/x", false, 502, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, rr := newCountedFx(t, readerProfile(lfsOn))
			if tc.hosts {
				f.setLFSHosts(lfstest.BatchHost, lfstest.StorageHost)
			}
			data := blob(500)
			f.ref.Put(data)
			f.ref.Hook = func(w http.ResponseWriter, r *http.Request) bool {
				if !strings.HasPrefix(r.URL.Path, "/dl/") {
					return false
				}
				http.Redirect(w, r, tc.target, http.StatusFound)
				return true
			}
			c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
			c.batch(200, data)
			if code, msg := c.getStatus(data); code != tc.want {
				t.Fatalf("get-object through a redirect: %d %q, want %d", code, msg, tc.want)
			}
			if tc.contacted != "" && f.requestsTo(tc.contacted) != 0 {
				t.Fatalf("%s was contacted", tc.contacted)
			}
			if tc.noRedial {
				if n, o := rr.count(lfstest.StorageHost), rr.except(lfstest.BatchHost, lfstest.StorageHost); n != 1 || o != 0 {
					t.Fatalf("lookups: storage host %d (want 1), other hosts %d (want 0): the redirect was not refused by the URL policy", n, o)
				}
			}
			c.quit()
			f.noSecrets()
		})
	}

	t.Run("redirect of an upload", func(t *testing.T) {
		f := newLFSFx(t, writerProfile(), nil)
		data := blob(500)
		f.ref.Hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPut {
				return false
			}
			http.Redirect(w, r, "https://"+lfstest.StorageHost+"/ul/elsewhere", http.StatusFound)
			return true
		}
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
		c.batch(200, data)
		if code, msg := c.putStatus(lfstest.OID(data), len(data), data); code != 502 {
			t.Fatalf("put-object through a redirect: %d %q", code, msg)
		}
		for _, r := range f.ref.Requests() {
			if r.Path == "/ul/elsewhere" {
				t.Fatal("the redirect target of an upload was requested")
			}
		}
		c.quit()
	})
}

// rebindResolver answers a host name with a different address each time it is asked; the egress guard resolves a name
// once per connection and dials the address it checked.
type rebindResolver struct {
	inner egress.Resolver
	host  string
	seq   []netip.Addr

	mu    sync.Mutex
	calls int
}

func (r *rebindResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if host != r.host {
		return r.inner.LookupNetIP(ctx, network, host)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	a := r.seq[min(r.calls, len(r.seq)-1)]
	r.calls++
	return []netip.Addr{a}, nil
}

// DNS rebinding: a storage name that answers with a public address first and an internal one afterwards (or a mix)
// cannot move the connection. The only connection made goes to the address that was checked; a name whose answer
// includes an internal address is refused as a whole.
func TestGatewayGitLFSDNSRebinding(t *testing.T) {
	loop, meta := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("169.254.169.254")
	t.Run("internal answer is refused", func(t *testing.T) {
		var rr *rebindResolver
		f := newLFSFx(t, readerProfile(lfsOn), func(o *sshproxy.LFSOptions) {
			rr = &rebindResolver{inner: lfstestResolver{}, host: lfstest.StorageHost, seq: []netip.Addr{meta}}
			o.Guard = rebindGuard(t, rr)
		})
		data := blob(500)
		f.ref.Put(data)
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
		c.batch(200, data)
		if code, msg := c.getStatus(data); code != 403 {
			t.Fatalf("get-object: %d %q", code, msg)
		}
		if f.requestsTo(lfstest.StorageHost) != 0 {
			t.Fatal("the storage host was contacted")
		}
		c.quit()
	})
	t.Run("public then internal", func(t *testing.T) {
		var rr *rebindResolver
		f := newLFSFx(t, readerProfile(lfsOn), func(o *sshproxy.LFSOptions) {
			rr = &rebindResolver{inner: lfstestResolver{}, host: lfstest.StorageHost, seq: []netip.Addr{loop, meta}}
			o.Guard = rebindGuard(t, rr)
		})
		first, second := blob(500), blob(600)
		f.ref.Put(first)
		f.ref.Put(second)
		// Close the connection after each download so that the second object needs a new dial, which resolves the
		// name again (to the internal address).
		f.ref.Hook = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasPrefix(r.URL.Path, "/dl/") {
				w.Header().Set("Connection", "close")
			}
			return false
		}
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
		c.batch(200, first, second)
		if code, msg := c.getStatus(first); code != 200 {
			t.Fatalf("first get-object: %d %q", code, msg)
		}
		if code, msg := c.getStatus(second); code != 403 {
			t.Fatalf("second get-object after the name moved to an internal address: %d %q, want 403", code, msg)
		}
		rr.mu.Lock()
		calls := rr.calls
		rr.mu.Unlock()
		if calls != 2 {
			t.Fatalf("the storage name was resolved %d times, want 2 (one per dial)", calls)
		}
		if n := f.requestsTo(lfstest.StorageHost); n != 1 {
			t.Fatalf("%d requests reached the storage host, want 1 (the second dial must be refused)", n)
		}
		c.quit()
		f.noSecrets()
	})
}

// lfstestResolver resolves the reference host's names (the method keeps no state).
type lfstestResolver struct{}

func (lfstestResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return (&lfstest.Server{}).LookupNetIP(ctx, network, host)
}

func rebindGuard(t *testing.T, r egress.Resolver) *egress.Guard {
	t.Helper()
	g, err := egress.NewPublic([]string{"0.0.0.0/0", "::/0"}, []string{"127.0.0.0/8"}, r, 2*time.Second)
	must(t, err)
	return g
}

// The published git.lfs.batch event carries exactly these keys: counts, sizes and the status, never a URL, header,
// token or host name. A field added to the producer fails here until the contract (and the Pulse schema) is updated.
func TestGatewayGitLFSBatchEventKeys(t *testing.T) {
	f := newLFSFx(t, writerProfile(), nil, func(c *config.Config) { c.Events.Pulse.Enabled = true })
	a, b := blob(2048), blob(1024)
	f.ref.Put(a)
	c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' upload")
	c.batch(200, a, b) // one object the host has, one it wants
	// An oversized object: only its declared size matters (the refusal never reads data), so nothing is allocated.
	c.send("batch", "transfer=ssh", "hash-algo=sha256", "refname=refs/heads/main")
	c.delim()
	c.send(strings.Repeat("ab", 32) + " 3221225472")
	c.flush()
	c.status(413)
	c.quit()

	want := []string{"download", "noop", "objects", "operation", "repo", "status", "total_size", "upload"}
	rows, err := f.a.Store.ReadDB().QueryContext(context.Background(), `SELECT payload_json FROM event_outbox WHERE subject = 'evt.hallpass.session.git.lfs.batch' ORDER BY created_at`)
	must(t, err)
	defer rows.Close()
	n := 0
	for rows.Next() {
		var raw string
		must(t, rows.Scan(&raw))
		var p struct {
			Data map[string]any `json:"data"`
		}
		must(t, json.Unmarshal([]byte(raw), &p))
		keys := make([]string, 0, len(p.Data))
		for k := range p.Data {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if !slices.Equal(keys, want) {
			t.Fatalf("published git.lfs.batch keys %v, want %v", keys, want)
		}
		if n == 0 && (p.Data["objects"] != float64(2) || p.Data["total_size"] != float64(3072) || p.Data["noop"] != float64(1) || p.Data["upload"] != float64(1)) {
			t.Fatalf("first batch payload %v", p.Data)
		}
		n++
	}
	must(t, rows.Err())
	if n != 2 {
		t.Fatalf("%d git.lfs.batch events published, want 2", n)
	}
	f.query(`SELECT count(*) FROM event_outbox WHERE subject LIKE '%git.lfs.object%'`, func(r *sql.Rows) {
		var k int
		must(t, r.Scan(&k))
		if k != 0 {
			t.Errorf("%d git.lfs.object events published", k)
		}
	})
}

// A real git-lfs client pushing LFS objects through a read-only profile is refused (§6 T5): its upload channel is answered like an unknown repository, neither the git host nor the LFS hosts are contacted and
// the push fails.
func TestGatewayGitLFSReadOnlyPushRealClient(t *testing.T) {
	for _, bin := range []string{"git", "git-lfs", "ssh"} {
		if _, err := exec.LookPath(bin); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%s not available in CI (the workflow installs git-lfs): %v", bin, err)
			}
			t.Skip(bin + " not available")
		}
	}
	f := newLFSFx(t, readerProfile(lfsOn), nil)
	dir := t.TempDir()
	blk, err := ssh.MarshalPrivateKey(f.key.Private, "")
	must(t, err)
	keyFile, knownHosts := filepath.Join(dir, "key"), filepath.Join(dir, "known_hosts")
	must(t, os.WriteFile(keyFile, pem.EncodeToMemory(blk), 0o600))
	gwHost, gwPort, _ := net.SplitHostPort(f.addr)
	must(t, os.WriteFile(knownHosts, fmt.Appendf(nil, "[%s]:%s %s\n", gwHost, gwPort, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(f.hostPK)))), 0o600))
	env := append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0", "GIT_TRACE=1",
		"GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@example.test", "GIT_COMMITTER_NAME=agent",
		"GIT_COMMITTER_EMAIL=agent@example.test", "HOME="+dir, "GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=lfs.ssh.automultiplex", "GIT_CONFIG_VALUE_0=false",
		// git-lfs derives an https endpoint from the ssh URL for its locking API and would call it (the gateway
		// host's port 443, which is not ours to touch); the test is about the transfer channel only.
		"GIT_CONFIG_KEY_1=lfs.https://"+gwHost+"/github/acme/api.git/info/lfs.locksverify", "GIT_CONFIG_VALUE_1=false",
		"GIT_SSH_COMMAND=ssh -F /dev/null -i "+keyFile+" -o IdentitiesOnly=yes -o UserKnownHostsFile="+knownHosts+
			" -o StrictHostKeyChecking=yes -o BatchMode=yes -p "+gwPort)
	git := func(wd string, args ...string) (string, int) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second) // a regression must fail, not hang
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir, cmd.Env, cmd.WaitDelay = wd, env, 3*time.Second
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
	repo := filepath.Join(dir, "api")
	must(t, os.Mkdir(repo, 0o700))
	// The host's repository exists (git-lfs reads the remote's refs through a read-only git session).
	if out, code := git(f.hostRoot, "init", "-q", "--bare", "-b", "main", "acme/api.git"); code != 0 {
		t.Fatalf("init host repository: %s", out)
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"lfs", "install", "--local"}, {"lfs", "track", "*.bin"}} {
		if out, code := git(repo, args...); code != 0 {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	content := blob(64 << 10)
	must(t, os.WriteFile(filepath.Join(repo, "asset.bin"), content, 0o600))
	for _, args := range [][]string{{"add", ".gitattributes", "asset.bin"}, {"commit", "-q", "-m", "add an asset"},
		{"remote", "add", "origin", "agent@" + gwHost + ":github/acme/api.git"}} {
		if out, code := git(repo, args...); code != 0 {
			t.Fatalf("git %v: %s", args, out)
		}
	}
	// Not "git push": git itself is refused at the receive-pack connection before the pre-push hook would run git-lfs.
	// "git lfs push" is what the hook runs: the LFS client uploads the objects over its own SSH channel.
	// GIT_TRACE shows git-lfs's own attempt: it opens git-lfs-transfer upload, the gateway refuses the channel for the
	// profile's capability (the unknown-repository answer, exit 82), and git-lfs then falls back to git-lfs-authenticate.
	// The refusal must follow that attempt: a failure elsewhere (a tripped storage reserve, an internal error) does not
	// produce this text.
	out, code := git(repo, "lfs", "push", "origin", "main")
	if code == 0 {
		t.Fatalf("a read-only profile pushed LFS objects: %s", out)
	}
	attempt := strings.Index(out, "git-lfs-transfer github/acme/api.git upload")
	refusal := strings.Index(out, "hallpass: repository not found or not permitted")
	if attempt < 0 || refusal < attempt {
		t.Fatalf("the upload channel was not refused for the profile's capability (the failure is elsewhere): %s", out)
	}
	if _, ok := f.ref.Object(lfstest.OID(content)); ok {
		t.Fatal("the object reached the LFS host")
	}
	if n := f.requestsTo(lfstest.BatchHost) + f.requestsTo(lfstest.StorageHost); n != 0 {
		t.Fatalf("%d requests reached the LFS hosts", n)
	}
	for _, cmd := range f.commands() {
		if strings.Contains(cmd, "lfs") || strings.Contains(cmd, "receive-pack") {
			t.Fatalf("the git host was asked %q for a read-only push", cmd)
		}
	}
	f.noSecrets()
}
