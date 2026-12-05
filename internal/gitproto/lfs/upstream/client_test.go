package upstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

func TestDownload(t *testing.T) {
	f := newFx(t, lfs.Download)
	data := bytes.Repeat([]byte("lfs object "), 40000)
	oid := f.ref.put(data)
	missing := oidOf([]byte("missing"))
	res := f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))}, lfs.Object{OID: missing, Size: 7})
	if len(res) != 2 || res[0].Action != lfs.ActionDownload || res[0].Err != nil || res[1].Action != lfs.ActionNoop || statusOfErr(res[1].Err) != 404 {
		t.Fatalf("batch: %+v", res)
	}
	checkSafe(t, res[1].Err) // the host's message (with a URL) is not passed on
	got, err := f.get(oid, int64(len(data)))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("get: %v (%d bytes)", err, len(got))
	}
	if _, err := f.get(missing, 7); statusOfErr(err) != 404 {
		t.Fatalf("get of a refused object: %v", err)
	}
	if _, err := f.get(oidOf([]byte("never")), 5); statusOfErr(err) != 404 {
		t.Fatalf("get of an object not in a batch: %v", err)
	}
	if _, err := f.get(oid, 5); statusOfErr(err) != 404 {
		t.Fatalf("get with another size: %v", err)
	}
	if want := "git-lfs-authenticate acme/repo.git download"; len(f.run.calls) != 1 || f.run.calls[0] != want {
		t.Fatalf("runner calls %q", f.run.calls)
	}
	// The batch went to href + /objects/batch with the host's headers; storage got none of them.
	for _, s := range f.ref.seenOn(lfsHost) {
		if !strings.HasPrefix(s.Header.Get("Authorization"), "RemoteAuth tok-") || s.Header.Get("Github-Deploy-Key") != "key-1" {
			t.Fatalf("batch headers %v", s.Header)
		}
	}
	for _, s := range f.ref.seenOn(stHost) {
		if s.Header.Get("Authorization") != "" || s.Header.Get("Github-Deploy-Key") != "" {
			t.Fatalf("storage got host headers: %v", s.Header)
		}
	}
	// Put and Verify are not allowed in a download session.
	if err := f.c.Put(context.Background(), oid, int64(len(data)), bytes.NewReader(data)); statusOfErr(err) != 403 {
		t.Fatalf("put in a download session: %v", err)
	}
	if _, err := f.c.Batch(context.Background(), lfs.BatchRequest{Operation: lfs.Upload, Objects: []lfs.Object{{OID: oid, Size: 1}}}); statusOfErr(err) != 403 {
		t.Fatalf("upload batch in a download session: %v", err)
	}
}

func TestUpload(t *testing.T) {
	f := newFx(t, lfs.Upload)
	data := []byte("new object for the host")
	oid := oidOf(data)
	existing := f.ref.put([]byte("already there"))
	res := f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))}, lfs.Object{OID: existing, Size: 13})
	if res[0].Action != lfs.ActionUpload || res[1].Action != lfs.ActionNoop || res[1].Err != nil {
		t.Fatalf("batch: %+v", res)
	}
	ctx := context.Background()
	if err := f.c.Verify(ctx, oid, int64(len(data))); statusOfErr(err) != 409 {
		t.Fatalf("verify before put: %v", err)
	}
	if err := f.c.Put(ctx, oid, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := f.c.Verify(ctx, oid, int64(len(data))); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if _, ok := f.ref.objects[oid]; !ok {
		t.Fatal("object not stored after verify")
	}
	if want := "git-lfs-authenticate acme/repo.git upload"; f.run.calls[0] != want {
		t.Fatalf("runner calls %q", f.run.calls)
	}
	// The upload carried exactly the storage headers it was issued; verify carried the host token.
	for _, s := range f.ref.seen() {
		switch {
		case s.Method == http.MethodPut:
			if !strings.HasPrefix(s.Header.Get("Authorization"), "Storage sig-") || s.Header.Get("X-Custom-Sig") != "custom" ||
				s.Header.Get("Github-Deploy-Key") != "" || s.Header.Get("Content-Type") != "application/octet-stream" {
				t.Fatalf("upload headers %v", s.Header)
			}
		case strings.HasSuffix(s.Path, "/verify"):
			if !strings.HasPrefix(s.Header.Get("Authorization"), "RemoteAuth tok-") || s.Header.Get("X-Custom-Sig") != "" {
				t.Fatalf("verify headers %v", s.Header)
			}
		}
	}
	if _, err := f.get(oid, int64(len(data))); statusOfErr(err) != 403 {
		t.Fatalf("get in an upload session: %v", err)
	}
}

func TestUploadEmptyObject(t *testing.T) {
	f := newFx(t, lfs.Upload)
	oid := oidOf(nil)
	f.mustBatch(lfs.Object{OID: oid, Size: 0})
	if err := f.c.Put(context.Background(), oid, 0, bytes.NewReader(nil)); err != nil {
		t.Fatal(err)
	}
	if err := f.c.Verify(context.Background(), oid, 0); err != nil {
		t.Fatal(err)
	}
}

func TestUploadMismatch(t *testing.T) {
	f := newFx(t, lfs.Upload)
	data := []byte("declared content")
	oid := oidOf(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	ctx := context.Background()
	for name, body := range map[string]io.Reader{
		"same size, other bytes":       strings.NewReader("other  content!!"),
		"same size, other bytes, slow": iotest.OneByteReader(strings.NewReader("other  content!!")),
		"too long":                     strings.NewReader(string(data) + "x"),
		"too long, slow":               iotest.OneByteReader(strings.NewReader(string(data) + "x")),
		"too short":                    strings.NewReader(string(data[:5])),
		"fails before the last byte":   io.MultiReader(bytes.NewReader(data[:len(data)-1]), errReader{lfs.ErrMismatch}),
		"fails before last byte, slow": iotest.OneByteReader(io.MultiReader(bytes.NewReader(data[:len(data)-1]), errReader{lfs.ErrMismatch})),
	} {
		err := f.c.Put(ctx, oid, int64(len(data)), body)
		if !errors.Is(err, lfs.ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
		checkSafe(t, err)
	}
	// HallPass's own check: no mismatching body ever completed upstream (storage's OID check never had to act).
	if len(f.ref.uploaded) != 0 || len(f.ref.complete) != 0 {
		t.Fatalf("storage got a whole mismatching body: %v", f.ref.complete)
	}
	if err := f.c.Verify(ctx, oid, int64(len(data))); statusOfErr(err) != 409 {
		t.Fatalf("verify after a failed put: %v", err)
	}
	// The real body, slowly, still works.
	if err := f.c.Put(ctx, oid, int64(len(data)), iotest.OneByteReader(bytes.NewReader(data))); err != nil {
		t.Fatalf("slow put: %v", err)
	}
	if err := f.c.Verify(ctx, oid, int64(len(data))); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestDownloadMismatchAndOversize(t *testing.T) {
	f := newFx(t, lfs.Download)
	data := []byte("the real object")
	oid := f.ref.put(data)
	size := int64(len(data))
	f.mustBatch(lfs.Object{OID: oid, Size: size})
	serve := func(body string, length bool) {
		f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if !strings.HasPrefix(r.URL.Path, "/dl/") {
				return false
			}
			if !length {
				w.Header().Set("Transfer-Encoding", "chunked")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
			}
			_, _ = io.WriteString(w, body)
			return true
		}
	}
	for name, tc := range map[string]struct {
		body   string
		length bool
	}{
		"same size other bytes": {"the fake object", true},
		"longer, chunked":       {"the real object and more", false},
		"shorter, chunked":      {"the real", false},
		"wrong content-length":  {"the real objec", true},
	} {
		serve(tc.body, tc.length)
		_, err := f.get(oid, size)
		if !errors.Is(err, lfs.ErrMismatch) {
			t.Errorf("%s: %v", name, err)
		}
		checkSafe(t, err)
	}
}

func TestTokenRenewal(t *testing.T) {
	f := newFx(t, lfs.Download)
	f.tokTTL = 60 * time.Second
	oid := f.ref.put([]byte("x"))
	f.mustBatch(lfs.Object{OID: oid, Size: 1})
	f.clk.Advance(29 * time.Second) // 31 s left: still used
	f.mustBatch(lfs.Object{OID: oid, Size: 1})
	if f.run.count() != 1 {
		t.Fatalf("renewed too early: %d", f.run.count())
	}
	f.clk.Advance(2 * time.Second) // 29 s left: renewed before use
	f.mustBatch(lfs.Object{OID: oid, Size: 1})
	if f.run.count() != 2 {
		t.Fatalf("not renewed within the margin: %d", f.run.count())
	}
}

func TestRenewOnceOn401(t *testing.T) {
	f := newFx(t, lfs.Download)
	oid := f.ref.put([]byte("x"))
	f.mustBatch(lfs.Object{OID: oid, Size: 1})
	f.ref.revokeTokens() // the host forgot the token early (clock skew, rotation)
	f.mustBatch(lfs.Object{OID: oid, Size: 1})
	if f.run.count() != 2 {
		t.Fatalf("authenticate calls %d", f.run.count())
	}
	// A host that refuses every token: one renewal, then the batch fails as refused.
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/objects/batch") {
			http.Error(w, "nope https://secret.example", http.StatusForbidden)
			return true
		}
		return false
	}
	_, err := f.batch(lfs.Object{OID: oid, Size: 1})
	if statusOfErr(err) != 403 || f.run.count() != 3 {
		t.Fatalf("err %v, authenticate calls %d", err, f.run.count())
	}
	checkSafe(t, err)
}

func TestAuthenticateFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		out, errOut string
		status      int
		runErr      error
		code        int
	}{
		"read-only key": {errOut: `{"auth_status":"bad_permissions","message":"key is marked as read only https://secret.example"}`, status: 1, code: 403},
		"other failure": {errOut: "repository not found secret", status: 128, code: 502},
		"cannot run":    {runErr: errors.New("ssh: session refused"), code: 502},
		"not json":      {out: "hello secret", code: 502},
		"http href":     {out: `{"href":"http://lfs.example/acme/repo.git","header":{}}`, code: 502},
		"ip href":       {out: `{"href":"https://127.0.0.1/acme/repo.git"}`, code: 502},
		"port href":     {out: `{"href":"https://lfs.example:8443/acme/repo.git"}`, code: 502},
		"userinfo":      {out: `{"href":"https://u:p@lfs.example/acme/repo.git"}`, code: 502},
		"bad header":    {out: `{"href":"https://lfs.example/acme/repo.git","header":{"X-A":"a\r\nX-B: b"}}`, code: 502},
		"bad expiry":    {out: `{"href":"https://lfs.example/acme/repo.git","expires_at":"soon"}`, code: 502},
		"huge output":   {out: strings.Repeat(" ", maxAuthStdout+1), code: 502},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t, lfs.Upload)
			f.run.fn = func(string) (string, string, int, error) { return tc.out, tc.errOut, tc.status, tc.runErr }
			_, err := f.batch(lfs.Object{OID: oidOf([]byte("a")), Size: 1})
			if statusOfErr(err) != tc.code {
				t.Fatalf("got %v, want status %d", err, tc.code)
			}
			checkSafe(t, err)
			if len(f.ref.seen()) != 0 {
				t.Fatal("a request reached the host")
			}
		})
	}
}

func TestLFSHosts(t *testing.T) {
	f := newFx(t, lfs.Download, func(o *Options) { o.Hosts = []string{lfsHost} })
	oid := f.ref.put([]byte("x"))
	res := f.mustBatch(lfs.Object{OID: oid, Size: 1})
	if res[0].Action != lfs.ActionNoop || statusOfErr(res[0].Err) != 403 || !strings.Contains(res[0].Err.Error(), stHost) {
		t.Fatalf("storage host outside lfs.hosts: %+v", res)
	}
	checkSafe(t, res[0].Err)
	f2 := newFx(t, lfs.Download, func(o *Options) { o.Hosts = []string{lfsHost, stHost} })
	f2.ref.put([]byte("x"))
	if res := f2.mustBatch(lfs.Object{OID: oid, Size: 1}); res[0].Action != lfs.ActionDownload {
		t.Fatalf("listed hosts: %+v", res)
	}
	f3 := newFx(t, lfs.Download, func(o *Options) { o.Hosts = []string{stHost} })
	if _, err := f3.batch(lfs.Object{OID: oid, Size: 1}); statusOfErr(err) != 403 || len(f3.ref.seen()) != 0 {
		t.Fatalf("batch href outside lfs.hosts: %v", err)
	}
}

func TestRebatchNearExpiry(t *testing.T) {
	f := newFx(t, lfs.Download)
	f.ref.actionTTL = 40
	oid := f.ref.put([]byte("abc"))
	f.mustBatch(lfs.Object{OID: oid, Size: 3})
	f.clk.Advance(11 * time.Second) // 29 s left on the action
	f.ref.revokeSigs()              // the old signed URL would be refused
	got, err := f.get(oid, 3)
	if err != nil || string(got) != "abc" || f.ref.batches != 2 {
		t.Fatalf("get %q %v, batches %d", got, err, f.ref.batches)
	}
	// The repeated batch was for the one OID only.
	if b := f.ref.seenOn(lfsHost); len(b) != 2 {
		t.Fatalf("batch requests %d", len(b))
	}
}

func TestRebatchOnceOnStorage403(t *testing.T) {
	f := newFx(t, lfs.Download)
	oid := f.ref.put([]byte("abc"))
	f.mustBatch(lfs.Object{OID: oid, Size: 3})
	f.ref.revokeSigs()
	if got, err := f.get(oid, 3); err != nil || string(got) != "abc" || f.ref.batches != 2 {
		t.Fatalf("get %q %v, batches %d", got, err, f.ref.batches)
	}
	// Storage refusing every signature: one re-batch, then a refusal.
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/dl/") {
			http.Error(w, "denied", http.StatusForbidden)
			return true
		}
		return false
	}
	_, err := f.get(oid, 3)
	if statusOfErr(err) != 403 || f.ref.batches != 3 {
		t.Fatalf("err %v, batches %d", err, f.ref.batches)
	}
	checkSafe(t, err)
}

func TestUploadRebatch(t *testing.T) {
	f := newFx(t, lfs.Upload)
	data := []byte("upload me")
	oid := oidOf(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	f.ref.revokeSigs() // storage refuses the first signature before reading the body
	if err := f.c.Put(context.Background(), oid, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatalf("put: %v", err)
	}
	if f.ref.batches != 2 {
		t.Fatalf("batches %d", f.ref.batches)
	}
	// A verify refused once: the token is renewed and the OID re-batched.
	f.ref.revokeTokens()
	if err := f.c.Verify(context.Background(), oid, int64(len(data))); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if f.ref.objects[oid] == nil || f.run.count() != 2 {
		t.Fatalf("object %v, authenticate calls %d", f.ref.objects[oid] != nil, f.run.count())
	}
}

func TestRedirects(t *testing.T) {
	setup := func(t *testing.T, hops map[string]string, opts ...func(*Options)) (*fx, string) {
		f := newFx(t, lfs.Upload, opts...)
		f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
			host := strings.Split(r.Host, ":")[0]
			if to, ok := hops[host+r.URL.Path]; ok {
				w.Header().Set("Location", to)
				w.WriteHeader(http.StatusTemporaryRedirect)
				return true
			}
			if host != lfsHost && host != stHost && r.Method == http.MethodPost {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
				return true
			}
			return false
		}
		data := []byte("r")
		oid := oidOf(data)
		f.mustBatch(lfs.Object{OID: oid, Size: 1})
		if err := f.c.Put(context.Background(), oid, 1, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		return f, oid
	}
	verifyPath := lfsHost + "/" + repoPath + "/verify"

	t.Run("host change drops issued headers", func(t *testing.T) {
		f, oid := setup(t, map[string]string{verifyPath: "https://other.example/v"})
		if err := f.c.Verify(context.Background(), oid, 1); err != nil {
			t.Fatal(err)
		}
		other := f.ref.seenOn("other.example")
		if len(other) != 1 {
			t.Fatalf("redirect not followed: %v", other)
		}
		h := other[0].Header
		if h.Get("Authorization") != "" || h.Get("Referer") != "" || h.Get("X-Verify-Sig") != "" {
			t.Fatalf("issued headers followed the redirect: %v", h)
		}
		if h.Get("Content-Type") != mediaType {
			t.Fatalf("own headers lost: %v", h)
		}
	})
	t.Run("same host keeps issued headers", func(t *testing.T) {
		f, oid := setup(t, map[string]string{verifyPath: "https://" + lfsHost + "/" + repoPath + "/verify2",
			lfsHost + "/" + repoPath + "/verify2": "https://" + lfsHost + "/" + repoPath + "/verify"})
		// a loop A -> A2 -> A -> ... ends after maxRedirects
		err := f.c.Verify(context.Background(), oid, 1)
		if statusOfErr(err) != 502 || !strings.Contains(err.Error(), "redirected too often") {
			t.Fatalf("redirect loop: %v", err)
		}
		for _, s := range f.ref.seenOn(lfsHost) {
			if strings.HasSuffix(s.Path, "verify2") && (!strings.HasPrefix(s.Header.Get("Authorization"), "RemoteAuth") || s.Header.Get("X-Verify-Sig") != "vsig") {
				t.Fatalf("same-host redirect lost the token: %v", s.Header)
			}
			if s.Header.Get("Referer") != "" {
				t.Fatalf("referer sent: %v", s.Header)
			}
		}
	})
	t.Run("redirect outside lfs.hosts", func(t *testing.T) {
		f, oid := setup(t, map[string]string{verifyPath: "https://evil.example/v"},
			func(o *Options) { o.Hosts = []string{lfsHost, stHost} })
		err := f.c.Verify(context.Background(), oid, 1)
		if statusOfErr(err) != 403 || len(f.ref.seenOn("evil.example")) != 0 {
			t.Fatalf("err %v", err)
		}
		checkSafe(t, err)
	})
	for name, to := range map[string]string{
		"to http":       "http://other.example/v",
		"to ip literal": "https://127.0.0.1/v",
		"to other port": "https://other.example:8443/v",
	} {
		t.Run(name, func(t *testing.T) {
			f, oid := setup(t, map[string]string{verifyPath: to})
			err := f.c.Verify(context.Background(), oid, 1)
			if statusOfErr(err) != 502 || len(f.ref.seenOn("other.example")) != 0 || len(f.ref.seenOn("127.0.0.1")) != 0 {
				t.Fatalf("err %v", err)
			}
			checkSafe(t, err)
		})
	}
	for _, host := range []string{"internal.example", "meta.example"} {
		t.Run("to "+host, func(t *testing.T) {
			f, oid := setup(t, map[string]string{verifyPath: "https://" + host + "/v"})
			err := f.c.Verify(context.Background(), oid, 1)
			if statusOfErr(err) != 403 || !errors.Is(err, egressDenied) || !strings.Contains(err.Error(), host) {
				t.Fatalf("err %v", err)
			}
			checkSafe(t, err)
		})
	}
}

func TestEgressGuard(t *testing.T) {
	f := newFx(t, lfs.Download)
	f.run.fn = func(string) (string, string, int, error) {
		return `{"href":"https://internal.example/acme/repo.git","header":{"Authorization":"RemoteAuth tok-x"}}`, "", 0, nil
	}
	_, err := f.batch(lfs.Object{OID: oidOf([]byte("a")), Size: 1})
	if statusOfErr(err) != 403 || !errors.Is(err, egressDenied) {
		t.Fatalf("internal batch href: %v", err)
	}
	checkSafe(t, err)
}

// TestDNSRebinding: a name that resolves to a public address when checked and to an internal one when dialed is
// refused, because the guard checks (and dials) the address resolved at dial time.
func TestDNSRebinding(t *testing.T) {
	f := newFx(t, lfs.Download)
	data := []byte("x")
	oid := f.ref.put(data)
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasPrefix(r.URL.Path, "/dl/") && strings.HasPrefix(r.Host, stHost) {
			w.Header().Set("Location", "https://rebind.example/dl/"+oid)
			w.WriteHeader(http.StatusFound)
			return true
		}
		return false
	}
	f.res.override = func(host string, n int) []netip.Addr {
		if host == "rebind.example" && n > 1 {
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}
		}
		return nil
	}
	// Time of check: the name is public.
	if _, err := f.c.o.Guard.Resolve(context.Background(), "rebind.example", 443); err != nil {
		t.Fatal(err)
	}
	f.mustBatch(lfs.Object{OID: oid, Size: 1})
	_, err := f.get(oid, 1)
	if statusOfErr(err) != 403 || !errors.Is(err, egressDenied) {
		t.Fatalf("rebinding: %v", err)
	}
	if len(f.ref.seenOn("rebind.example")) != 0 {
		t.Fatal("the rebound name was reached")
	}
}

func TestBoundedBatchResponse(t *testing.T) {
	f := newFx(t, lfs.Download)
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/objects/batch") {
			_, _ = io.WriteString(w, `{"objects":[],"pad":"`)
			_, _ = io.Copy(w, io.LimitReader(zeros{}, maxBatchResponse+10))
			_, _ = io.WriteString(w, `"}`)
			return true
		}
		return false
	}
	_, err := f.batch(lfs.Object{OID: oidOf([]byte("a")), Size: 1})
	if statusOfErr(err) != 502 {
		t.Fatalf("oversize batch response: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestIdleTimeout(t *testing.T) {
	f := newFx(t, lfs.Download, func(o *Options) { o.IdleTimeout = 200 * time.Millisecond })
	data := []byte("0123456789")
	oid := f.ref.put(data)
	f.mustBatch(lfs.Object{OID: oid, Size: 10})
	release := make(chan struct{})
	defer close(release)
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/dl/") {
			return false
		}
		w.Header().Set("Content-Length", "10")
		_, _ = w.Write(data[:5])
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
		return true
	}
	start := time.Now()
	_, err := f.get(oid, 10)
	if statusOfErr(err) != 504 || time.Since(start) > 3*time.Second {
		t.Fatalf("stalled download: %v after %s", err, time.Since(start))
	}
}

// rtFunc is a fake storage transport.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// cancelAt is a body that cancels the channel while the transfer is in progress.
type cancelAt struct {
	data   []byte
	cancel context.CancelFunc
	reads  int
}

func (b *cancelAt) Read(p []byte) (int, error) {
	b.reads++
	b.cancel()
	n := copy(p, b.data)
	return n, io.EOF // a complete, valid object racing the cancel
}
func (b *cancelAt) Close() error { return nil }

func storageResponse(r *http.Request, body io.ReadCloser, n int) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{}, ContentLength: int64(n), Body: body, Request: r}
}

func TestDownloadCancelDuringTransfer(t *testing.T) {
	f := newFx(t, lfs.Download)
	data := []byte("0123456789")
	oid := f.ref.put(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	body := &cancelAt{data: data, cancel: cancel}
	f.c.http.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		return storageResponse(r, body, len(data)), nil
	})
	rc, err := f.c.Get(ctx, oid, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	n, err := rc.Read(make([]byte, 64))
	if n != 0 || err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read after the channel ended delivered %d bytes, err %v", n, err)
	}
	if n, err := rc.Read(make([]byte, 64)); n != 0 || err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("second read: %d bytes, err %v", n, err)
	}
}

// A transfer ended only by the idle watchdog (the parent context is alive) delivers nothing that raced it: Read must
// use the transfer's own context, not the caller's.
func TestDownloadWatchdogCancelDuringRead(t *testing.T) {
	f := newFx(t, lfs.Download, func(o *Options) { o.IdleTimeout = 100 * time.Millisecond })
	data := []byte("0123456789")
	oid := f.ref.put(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	f.c.http.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		return storageResponse(r, &stallThenData{ctx: r.Context(), data: data}, len(data)), nil
	})
	rc, err := f.c.Get(context.Background(), oid, int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	n, err := rc.Read(make([]byte, 64))
	if n != 0 || err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read after the watchdog fired delivered %d bytes, err %v", n, err)
	}
	if statusOfErr(err) != 504 {
		t.Fatalf("err = %v, want an idle timeout", err)
	}
}

// stallThenData blocks until the transfer's context ends (the watchdog fired), then returns a complete object.
type stallThenData struct {
	ctx  context.Context
	data []byte
}

func (b *stallThenData) Read(p []byte) (int, error) {
	<-b.ctx.Done()
	return copy(p, b.data), io.EOF
}
func (b *stallThenData) Close() error { return nil }

func TestDownloadCancelBeforeResponse(t *testing.T) {
	f := newFx(t, lfs.Download)
	data := []byte("0123456789")
	oid := f.ref.put(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.c.http.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		cancel() // the channel ends while the response is on its way
		return storageResponse(r, io.NopCloser(bytes.NewReader(data)), len(data)), nil
	})
	rc, err := f.c.Get(ctx, oid, int64(len(data)))
	if err == nil {
		rc.Close()
		t.Fatal("a response that arrived after the channel ended was forwarded")
	}
}

func TestNew(t *testing.T) {
	f := newFx(t, lfs.Download)
	base := f.c.o
	for name, mod := range map[string]func(*Options){
		"no runner":     func(o *Options) { o.Runner = nil },
		"no guard":      func(o *Options) { o.Guard = nil },
		"bad operation": func(o *Options) { o.Operation = "lock" },
		"climbing path": func(o *Options) { o.Path = "acme/../x.git" },
		"quote in path": func(o *Options) { o.Path = "acme/it's.git" },
		"empty path":    func(o *Options) { o.Path = "" },
		"bad host":      func(o *Options) { o.Hosts = []string{"10.0.0.1"} },
		"bad wildcard":  func(o *Options) { o.Hosts = []string{"*"} },
		"tld wildcard":  func(o *Options) { o.Hosts = []string{"*.com"} },
	} {
		o := base
		mod(&o)
		if _, err := New(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	o := base
	o.Path = "/acme/repo.git"
	if _, err := New(o); err != nil {
		t.Errorf("ssh:// style path: %v", err)
	}
}

func TestURLPolicy(t *testing.T) {
	p, err := newURLPolicy([]string{"lfs.example", "*.Storage.Example"})
	if err != nil {
		t.Fatal(err)
	}
	for raw, want := range map[string]int{
		"https://lfs.example/a":                     0,
		"https://LFS.example:443/a#frag":            0,
		"https://a.storage.example/x?s=1":           0,
		"https://b.a.storage.example/x":             0,
		"https://storage.example/x":                 403,
		"https://evil.example/x":                    403,
		"http://lfs.example/a":                      502,
		"https://lfs.example:444/a":                 502,
		"https://u@lfs.example/a":                   502,
		"https://127.0.0.1/a":                       502,
		"https://[::1]/a":                           502,
		"https://2130706433/a":                      502,
		"https://lfs.0x7f/a":                        502,
		"https://localhost/a":                       502,
		"https://lfs.example./a":                    502,
		"https:lfs.example/a":                       502,
		"//lfs.example/a":                           502,
		"https://lfs_example.com/a":                 502,
		"https://lfs.example%2fx/a":                 502,
		"https://" + strings.Repeat("a", maxURLLen): 502,
	} {
		u, host, err := p.parse(raw)
		if got := statusCode(err); got != want {
			t.Errorf("%s: status %d, want %d (%v)", raw, got, want, err)
			continue
		}
		if err == nil && (u.Fragment != "" || u.Port() != "" || host != strings.ToLower(host)) {
			t.Errorf("%s: not normalised: %s", raw, u)
		}
	}
}
