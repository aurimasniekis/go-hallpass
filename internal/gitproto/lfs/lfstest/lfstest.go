// Package lfstest is a reference Git LFS host for tests: the batch API and verify endpoint of a git host on BatchHost
// and an object store on StorageHost (signed download URLs, an S3-like upload that checks the OID), modelled on what
// docs/security/git-lfs.md "T0 findings" observed on GitHub. It answers git-lfs-authenticate for a test SSH host and
// resolves its names to the loopback address for the gateway's egress guard. Test code only.
package lfstest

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
)

// Host names of the reference server. Internal and Metadata resolve to a private and a metadata address (for SSRF
// tests); Other resolves to the loopback address but is not used by the server.
const (
	BatchHost   = "lfs.example.test"
	StorageHost = "storage.example.test"
	OtherHost   = "other.example.test"
	Internal    = "internal.example.test"
	Metadata    = "meta.example.test"
)

// Request is a request the server saw (no headers: they carry the issued tokens).
type Request struct {
	Host, Method, Path string
}

// Server is a reference LFS host for one repository.
type Server struct {
	// Pool trusts the server's certificate; Port is its TCP port (URLs name port 443: dial this port instead).
	Pool *x509.CertPool
	Port int

	repo string
	srv  *httptest.Server

	mu       sync.Mutex
	objects  map[string][]byte
	uploaded map[string][]byte
	tokens   map[string]bool
	sigs     map[string]bool
	seq      int
	reqs     []Request
	// Hook, when set, may answer a request itself (return true).
	Hook func(w http.ResponseWriter, r *http.Request) bool
	// DownloadHost, when set, replaces StorageHost in download actions (to test host policies).
	DownloadHost string
}

// New starts a server for the repository path repo on the host (for example "acme/api.git").
func New(t testing.TB, repo string) *Server {
	t.Helper()
	s := &Server{repo: strings.TrimPrefix(repo, "/"), objects: map[string][]byte{}, uploaded: map[string][]byte{},
		tokens: map[string]bool{}, sigs: map[string]bool{}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lfs test"},
		DNSNames: []string{BatchHost, StorageHost, OtherHost, Internal, Metadata}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s.Pool = x509.NewCertPool()
	s.Pool.AddCert(cert)
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	s.Port, _ = strconv.Atoi(s.srv.URL[strings.LastIndex(s.srv.URL, ":")+1:])
	return s
}

// OID returns the SHA-256 OID of b.
func OID(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Put stores an object on the host and returns its OID.
func (s *Server) Put(b []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	oid := OID(b)
	s.objects[oid] = b
	return oid
}

// Object returns a stored (uploaded and verified, or Put) object.
func (s *Server) Object(oid string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.objects[oid]
	return b, ok
}

// Requests returns the requests seen so far.
func (s *Server) Requests() []Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Request(nil), s.reqs...)
}

// Authenticate answers git-lfs-authenticate for the test SSH host: a fresh token for the batch API. It returns the
// JSON for stdout and the exit status (1 for an operation other than download or upload).
func (s *Server) Authenticate(cmd string) (string, uint32) {
	f := strings.Fields(cmd)
	// GitHub answers "ERROR: invalid repository: '<path>'" (exit 1) for a quoted path, so the fake does too.
	if len(f) == 3 && strings.ContainsAny(f[1], `'"`) {
		return "", 1
	}
	if len(f) != 3 || f[0] != "git-lfs-authenticate" || (f[2] != "download" && f[2] != "upload") ||
		strings.Trim(f[1], "/") != s.repo {
		return "", 1
	}
	s.mu.Lock()
	s.seq++
	tok := fmt.Sprintf("tok-%d", s.seq)
	s.tokens[tok] = true
	s.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"href": "https://" + BatchHost + "/" + s.repo,
		"header": map[string]string{"Authorization": "RemoteAuth " + tok}, "expires_in": 600})
	return string(b), 0
}

// LookupNetIP resolves the server's names (egress.Resolver).
func (s *Server) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	switch host {
	case BatchHost, StorageHost, OtherHost:
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	case Internal:
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	case Metadata:
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func (s *Server) newSig() string {
	s.seq++
	sig := fmt.Sprintf("sig-%d", s.seq)
	s.sigs[sig] = true
	return sig
}

func (s *Server) authorized(r *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "RemoteAuth ")]
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = r.Host
	}
	s.mu.Lock()
	s.reqs = append(s.reqs, Request{Host: host, Method: r.Method, Path: r.URL.Path})
	hook := s.Hook
	s.mu.Unlock()
	if hook != nil && hook(w, r) {
		return
	}
	switch {
	case host == BatchHost && r.Method == http.MethodPost && r.URL.Path == "/"+s.repo+"/objects/batch":
		s.batch(w, r)
	case host == BatchHost && r.Method == http.MethodPost && r.URL.Path == "/"+s.repo+"/verify":
		s.verify(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/dl/"):
		s.download(w, r)
	case host == StorageHost && r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/ul/"):
		s.upload(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

type object struct {
	OID  string `json:"oid"`
	Size int64  `json:"size"`
}

func (s *Server) batch(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	var in struct {
		Operation string   `json:"operation"`
		Objects   []object `json:"objects"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dl := StorageHost
	if s.DownloadHost != "" {
		dl = s.DownloadHost
	}
	type obj = map[string]any
	out := []obj{}
	for _, o := range in.Objects {
		_, have := s.objects[o.OID]
		switch {
		case in.Operation == "download" && have:
			out = append(out, obj{"oid": o.OID, "size": o.Size, "actions": obj{"download": obj{
				"href": "https://" + dl + "/dl/" + o.OID + "?sig=" + s.newSig(), "expires_in": 3600}}})
		case in.Operation == "download":
			out = append(out, obj{"oid": o.OID, "size": o.Size, "error": obj{"code": 404, "message": "Object does not exist"}})
		case have:
			out = append(out, obj{"oid": o.OID, "size": o.Size})
		default:
			out = append(out, obj{"oid": o.OID, "size": o.Size, "actions": obj{
				"upload": obj{"href": "https://" + StorageHost + "/ul/" + o.OID, "expires_in": 900,
					"header": obj{"Authorization": "Storage " + s.newSig(), "X-Amz-Content-Sha256": o.OID}},
				"verify": obj{"href": "https://" + BatchHost + "/" + s.repo + "/verify", "expires_in": 900,
					"header": obj{"Authorization": r.Header.Get("Authorization")}},
			}})
		}
	}
	w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
	_ = json.NewEncoder(w).Encode(obj{"transfer": "basic", "objects": out, "hash_algo": "sha256"})
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	oid := strings.TrimPrefix(r.URL.Path, "/dl/")
	s.mu.Lock()
	ok := s.sigs[r.URL.Query().Get("sig")]
	b, have := s.objects[oid]
	s.mu.Unlock()
	switch {
	case !ok:
		http.Error(w, "signature expired", http.StatusForbidden)
	case !have:
		http.Error(w, "no such key", http.StatusNotFound)
	default:
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		_, _ = w.Write(b)
	}
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	oid := strings.TrimPrefix(r.URL.Path, "/ul/")
	s.mu.Lock()
	ok := s.sigs[strings.TrimPrefix(r.Header.Get("Authorization"), "Storage ")]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "signature expired", http.StatusForbidden)
		return
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	if OID(b) != oid || r.Header.Get("X-Amz-Content-Sha256") != oid {
		http.Error(w, "XAmzContentSHA256Mismatch", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.uploaded[oid] = b
	s.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r) {
		http.Error(w, "bad credentials", http.StatusUnauthorized)
		return
	}
	var in object
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.uploaded[in.OID]
	if !ok || int64(len(b)) != in.Size {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	s.objects[in.OID] = b
	w.WriteHeader(http.StatusOK)
}
