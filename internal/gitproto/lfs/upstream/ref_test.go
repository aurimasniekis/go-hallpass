package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/clock"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

// The reference LFS server: a git host's batch API and verify endpoint on lfs.example and an object store on
// storage.example (signed download URLs, an S3-like upload that checks the OID), modelled on what T0 observed.

const (
	repoPath = "acme/repo.git"
	lfsHost  = "lfs.example"
	stHost   = "storage.example"
)

var testHosts = []string{lfsHost, stHost, "other.example", "evil.example", "rebind.example", "internal.example", "meta.example"}

func oidOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type seenReq struct {
	Host, Method, Path, Query string
	Header                    http.Header
}

type refServer struct {
	t    *testing.T
	srv  *httptest.Server
	pool *x509.CertPool
	port int
	clk  *clock.Fake

	mu        sync.Mutex
	objects   map[string][]byte
	uploaded  map[string][]byte
	tokens    map[string]time.Time // batch tokens and their expiry
	sigs      map[string]bool      // valid storage signatures
	seq       int
	reqs      []seenReq
	actionTTL int64
	batches   int
	// complete lists the OIDs of uploads whose whole body arrived (whatever it hashed to).
	complete []string
	// hook, when set, may answer a request itself (return true).
	hook func(w http.ResponseWriter, r *http.Request) bool
}

func serverTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lfs test"},
		DNSNames: testHosts, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

// useHTTP2 makes new reference servers offer HTTP/2 (TestHTTP2; tests in this package do not run in parallel).
var useHTTP2 bool

func newRefServer(t *testing.T, clk *clock.Fake) *refServer {
	t.Helper()
	r := &refServer{t: t, clk: clk, objects: map[string][]byte{}, uploaded: map[string][]byte{}, tokens: map[string]time.Time{},
		sigs: map[string]bool{}, actionTTL: 3600}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	cfg, pool := serverTLS(t)
	r.srv.TLS = cfg
	r.srv.EnableHTTP2 = useHTTP2
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	r.pool = pool
	r.port, _ = strconv.Atoi(r.srv.URL[strings.LastIndex(r.srv.URL, ":")+1:])
	return r
}

func (r *refServer) put(b []byte) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	oid := oidOf(b)
	r.objects[oid] = b
	return oid
}

func (r *refServer) issueToken(ttl time.Duration) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	tok := fmt.Sprintf("tok-%d", r.seq)
	r.tokens[tok] = r.clk.Now().Add(ttl)
	return tok
}

func (r *refServer) revokeTokens() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tokens = map[string]time.Time{}
}

func (r *refServer) revokeSigs() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sigs = map[string]bool{}
}

func (r *refServer) newSig() string {
	r.seq++
	s := fmt.Sprintf("sig-%d", r.seq)
	r.sigs[s] = true
	return s
}

func (r *refServer) seen() []seenReq {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]seenReq(nil), r.reqs...)
}

func (r *refServer) seenOn(host string) []seenReq {
	var out []seenReq
	for _, s := range r.seen() {
		if s.Host == host {
			out = append(out, s)
		}
	}
	return out
}

func (r *refServer) authorized(req *http.Request) bool {
	tok := strings.TrimPrefix(req.Header.Get("Authorization"), "RemoteAuth ")
	r.mu.Lock()
	defer r.mu.Unlock()
	exp, ok := r.tokens[tok]
	return ok && r.clk.Now().Before(exp)
}

func (r *refServer) serve(w http.ResponseWriter, req *http.Request) {
	host, _, _ := net.SplitHostPort(req.Host)
	if host == "" {
		host = req.Host
	}
	r.mu.Lock()
	r.reqs = append(r.reqs, seenReq{Host: host, Method: req.Method, Path: req.URL.Path, Query: req.URL.RawQuery, Header: req.Header.Clone()})
	hook := r.hook
	r.mu.Unlock()
	if hook != nil && hook(w, req) {
		return
	}
	switch {
	case host == lfsHost && req.Method == http.MethodPost && req.URL.Path == "/"+repoPath+"/objects/batch":
		r.batch(w, req)
	case host == lfsHost && req.Method == http.MethodPost && req.URL.Path == "/"+repoPath+"/verify":
		r.verify(w, req)
	case host == stHost && req.Method == http.MethodGet && strings.HasPrefix(req.URL.Path, "/dl/"):
		r.download(w, req)
	case host == stHost && req.Method == http.MethodPut && strings.HasPrefix(req.URL.Path, "/ul/"):
		r.upload(w, req)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (r *refServer) batch(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	var in batchRequestJSON
	if err := json.NewDecoder(req.Body).Decode(&in); err != nil || in.HashAlgo != "sha256" || len(in.Transfers) != 1 ||
		in.Transfers[0] != "basic" || req.Header.Get("Content-Type") != mediaType {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.batches++
	type obj map[string]any
	var out []obj
	auth := req.Header.Get("Authorization")
	for _, o := range in.Objects {
		_, have := r.objects[o.OID]
		switch {
		case in.Operation == "download" && have:
			out = append(out, obj{"oid": o.OID, "size": o.Size, "actions": obj{"download": obj{
				"href": "https://" + stHost + "/dl/" + o.OID + "?sig=" + r.newSig(), "expires_in": r.actionTTL}}})
		case in.Operation == "download":
			out = append(out, obj{"oid": o.OID, "size": o.Size, "error": obj{"code": 404, "message": "Object does not exist https://secret.example/x"}})
		case have:
			out = append(out, obj{"oid": o.OID, "size": o.Size})
		default:
			out = append(out, obj{"oid": o.OID, "size": o.Size, "actions": obj{
				"upload": obj{"href": "https://" + stHost + "/ul/" + o.OID, "expires_in": r.actionTTL,
					"header": obj{"Authorization": "Storage " + r.newSig(), "X-Amz-Content-Sha256": o.OID, "X-Custom-Sig": "custom"}},
				"verify": obj{"href": "https://" + lfsHost + "/" + repoPath + "/verify", "expires_in": r.actionTTL,
					"header": obj{"Authorization": auth, "X-Verify-Sig": "vsig"}},
			}})
		}
	}
	w.Header().Set("Content-Type", mediaType)
	_ = json.NewEncoder(w).Encode(obj{"transfer": "basic", "objects": out, "hash_algo": "sha256"})
}

func (r *refServer) download(w http.ResponseWriter, req *http.Request) {
	oid := strings.TrimPrefix(req.URL.Path, "/dl/")
	r.mu.Lock()
	ok := r.sigs[req.URL.Query().Get("sig")]
	b, have := r.objects[oid]
	r.mu.Unlock()
	if !ok {
		http.Error(w, "signature expired", http.StatusForbidden)
		return
	}
	if !have {
		http.Error(w, "no such key", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

func (r *refServer) upload(w http.ResponseWriter, req *http.Request) {
	oid := strings.TrimPrefix(req.URL.Path, "/ul/")
	r.mu.Lock()
	ok := r.sigs[strings.TrimPrefix(req.Header.Get("Authorization"), "Storage ")]
	r.mu.Unlock()
	if !ok {
		http.Error(w, "signature expired", http.StatusForbidden)
		return
	}
	b, err := io.ReadAll(req.Body)
	if err != nil {
		return
	}
	r.mu.Lock()
	r.complete = append(r.complete, oid)
	r.mu.Unlock()
	if oidOf(b) != oid || req.Header.Get("X-Amz-Content-Sha256") != oid {
		http.Error(w, "XAmzContentSHA256Mismatch", http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	r.uploaded[oid] = b
	r.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (r *refServer) verify(w http.ResponseWriter, req *http.Request) {
	if !r.authorized(req) {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	var in objectJSON
	if err := json.NewDecoder(req.Body).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.uploaded[in.OID]
	if !ok || int64(len(b)) != in.Size {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	r.objects[in.OID] = b
	w.WriteHeader(http.StatusOK)
}

// --- the SSH side and DNS ---

type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	fn    func(cmd string) (stdout, stderr string, status int, err error)
}

func (f *fakeRunner) Run(_ context.Context, cmd string, stdout, stderr io.Writer) (int, error) {
	f.mu.Lock()
	f.calls = append(f.calls, cmd)
	fn := f.fn
	f.mu.Unlock()
	out, errOut, status, err := fn(cmd)
	if err != nil {
		return -1, err
	}
	if _, err := io.WriteString(stdout, out); err != nil {
		return -1, err
	}
	if _, err := io.WriteString(stderr, errOut); err != nil {
		return -1, err
	}
	return status, nil
}

func (f *fakeRunner) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeResolver struct {
	mu    sync.Mutex
	calls map[string]int
	// override, when set, answers instead of the defaults (n is the 1-based call number for the host).
	override func(host string, n int) []netip.Addr
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	f.calls[host]++
	n := f.calls[host]
	ov := f.override
	f.mu.Unlock()
	if ov != nil {
		if a := ov(host, n); a != nil {
			return a, nil
		}
	}
	switch host {
	case "internal.example":
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	case "meta.example":
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	case lfsHost, stHost, "other.example", "evil.example", "rebind.example":
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// --- fixture ---

type fx struct {
	t      *testing.T
	ref    *refServer
	run    *fakeRunner
	res    *fakeResolver
	clk    *clock.Fake
	c      *Client
	tokTTL time.Duration
}

func newFx(t *testing.T, op lfs.Operation, mod ...func(*Options)) *fx {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	f := &fx{t: t, clk: clk, ref: newRefServer(t, clk), res: &fakeResolver{calls: map[string]int{}}, tokTTL: 599 * time.Second}
	f.run = &fakeRunner{fn: func(string) (string, string, int, error) {
		tok := f.ref.issueToken(f.tokTTL)
		b, _ := json.Marshal(map[string]any{"href": "https://" + lfsHost + "/" + repoPath,
			"header":     map[string]string{"Authorization": "RemoteAuth " + tok, "Github-Deploy-Key": "key-1"},
			"expires_in": int(f.tokTTL / time.Second)})
		return string(b), "", 0, nil
	}}
	g, err := egress.NewPublic([]string{"0.0.0.0/0", "::/0"}, []string{"127.0.0.0/8"}, f.res, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Runner: f.run, Path: repoPath, Operation: op, Guard: g, RootCAs: f.ref.pool, Clock: clk,
		DialPort: f.ref.port, RequestTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second}
	for _, m := range mod {
		m(&o)
	}
	f.c, err = New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.c.Close)
	return f
}

func (f *fx) batch(objs ...lfs.Object) ([]lfs.BatchResult, error) {
	return f.c.Batch(context.Background(), lfs.BatchRequest{Operation: f.c.o.Operation, Ref: "refs/heads/main", Objects: objs})
}

func (f *fx) mustBatch(objs ...lfs.Object) []lfs.BatchResult {
	f.t.Helper()
	res, err := f.batch(objs...)
	if err != nil {
		f.t.Fatalf("batch: %v", err)
	}
	return res
}

func (f *fx) get(oid string, size int64) ([]byte, error) {
	rc, err := f.c.Get(context.Background(), oid, size)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

// checkSafe fails when an error's text (for logs) or its agent-facing message carries a URL, token or signature.
func checkSafe(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var se *lfs.StatusError
	if !errors.As(err, &se) {
		t.Errorf("error is not a StatusError: %v", err)
	} else if se.Code < 400 || se.Code > 599 {
		t.Errorf("status code %d", se.Code)
	}
	for _, s := range []string{err.Error(), func() string {
		if se != nil {
			return se.Message
		}
		return ""
	}()} {
		for _, bad := range []string{"https://", "sig-", "tok-", "RemoteAuth", "Storage ", "/dl/", "/ul/", "key-1", "secret"} {
			if strings.Contains(s, bad) {
				t.Errorf("error text contains %q: %s", bad, s)
			}
		}
	}
}

func statusOfErr(err error) int { return statusCode(err) }

var egressDenied = egress.ErrDenied
