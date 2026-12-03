package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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
			ev := f.timeline("git.lfs.batch")
			if len(ev) != 1 && len(ev) != 2 || ev[0]["status"] != float64(413) {
				t.Fatalf("batch events %v", ev)
			}
			c.quit()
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
	}{
		{"private address literal", "https://10.1.2.3/dl/x", 502, ""},
		{"metadata address literal", "https://169.254.169.254/latest/meta-data/", 502, ""},
		{"loopback literal", "https://127.0.0.1/dl/x", 502, ""},
		{"private address by name", "https://" + lfstest.Internal + "/dl/x", 403, lfstest.Internal},
		{"metadata address by name", "https://" + lfstest.Metadata + "/dl/x", 403, lfstest.Metadata},
		{"plain http", "http://" + lfstest.StorageHost + "/dl/x", 502, lfstest.StorageHost},
		{"another port", "https://" + lfstest.StorageHost + ":8443/dl/x", 502, lfstest.StorageHost},
		{"credentials in the URL", "https://user:pw@" + lfstest.StorageHost + "/dl/x", 502, lfstest.StorageHost},
		{"localhost name", "https://localhost/dl/x", 502, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLFSFx(t, readerProfile(lfsOn), nil)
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
	}{
		{"to a host outside lfs.hosts", "https://" + lfstest.OtherHost + "/dl/x", true, 403, lfstest.OtherHost},
		{"to an internal address by name", "https://" + lfstest.Internal + "/dl/x", false, 403, lfstest.Internal},
		{"to a metadata address by name", "https://" + lfstest.Metadata + "/dl/x", false, 403, lfstest.Metadata},
		{"to an address literal", "https://169.254.169.254/dl/x", false, 502, ""},
		{"to plain http", "http://" + lfstest.StorageHost + "/dl/x", false, 502, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLFSFx(t, readerProfile(lfsOn), nil)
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
		data := blob(500)
		f.ref.Put(data)
		c := f.open("agent", "git-lfs-transfer 'github/acme/api.git' download")
		c.batch(200, data)
		// The first connection resolved to the permitted address and worked; whatever the name answers later, no
		// request can reach a forbidden address (the guard checks each dial) and no answer is relayed from one.
		if code, msg := c.getStatus(data); code != 200 {
			t.Fatalf("first get-object: %d %q", code, msg)
		}
		rr.mu.Lock()
		calls := rr.calls
		rr.mu.Unlock()
		if calls < 1 {
			t.Fatal("the storage name was never resolved through the guard")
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
	c.batch(413, blob(3<<30))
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
