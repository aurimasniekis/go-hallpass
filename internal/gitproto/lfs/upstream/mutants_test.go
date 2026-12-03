package upstream

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

// Tests that pin behaviour a reviewer's mutants (small deliberate breakages) had survived.

func TestUploadRedirectRefused(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		for _, size := range []int{0, 5} {
			t.Run(http.StatusText(code)+"/"+string(rune('0'+size)), func(t *testing.T) {
				f := newFx(t, lfs.Upload)
				data := bytes.Repeat([]byte("u"), size)
				oid := oidOf(data)
				f.mustBatch(lfs.Object{OID: oid, Size: int64(size)})
				f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
					if r.Method == http.MethodPut {
						w.Header().Set("Location", "https://other.example/stolen")
						w.WriteHeader(code)
						return true
					}
					return false
				}
				err := f.c.Put(context.Background(), oid, int64(size), bytes.NewReader(data))
				if err == nil || statusOfErr(err) != 502 {
					t.Fatalf("put followed a redirect or failed in another class: %v", err)
				}
				if errorsIsMismatch(err) {
					t.Fatalf("a redirect is a host error, not a mismatch: %v", err)
				}
				checkSafe(t, err)
				if n := len(f.ref.seenOn("other.example")); n != 0 {
					t.Fatalf("redirect target was contacted %d times", n)
				}
				f.ref.hook = nil
				if err := f.c.Verify(context.Background(), oid, int64(size)); statusOfErr(err) != 409 {
					t.Fatalf("verify after a refused redirect must not pass: %v", err)
				}
			})
		}
	}
}

func errorsIsMismatch(err error) bool { return strings.Contains(err.Error(), lfs.ErrMismatch.Error()) }

func TestRedirectLimit(t *testing.T) {
	run := func(t *testing.T, hops int) (int, error) {
		f := newFx(t, lfs.Upload)
		data := []byte("r")
		oid := oidOf(data)
		f.mustBatch(lfs.Object{OID: oid, Size: 1})
		if err := f.c.Put(context.Background(), oid, 1, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Host[:5] == "other" || strings.HasSuffix(r.URL.Path, "/verify") {
				n := 0
				if r.Host[:5] == "other" {
					n = int(r.URL.Path[len(r.URL.Path)-1] - '0')
				}
				if n < hops {
					w.Header().Set("Location", "https://other.example/h"+string(rune('0'+n+1)))
					w.WriteHeader(http.StatusTemporaryRedirect)
					return true
				}
				w.WriteHeader(http.StatusOK)
				return true
			}
			return false
		}
		err := f.c.Verify(context.Background(), oid, 1)
		return len(f.ref.seenOn("other.example")), err
	}
	if n, err := run(t, 3); err != nil || n != 3 {
		t.Fatalf("three redirects must be followed: %v (%d hops)", err, n)
	}
	n, err := run(t, 4)
	if statusOfErr(err) != 502 || !strings.Contains(err.Error(), "redirected too often") || n != 3 {
		t.Fatalf("the fourth redirect must be refused before it is requested: %v (%d hops)", err, n)
	}
}

func TestVerifyRetriesOnce(t *testing.T) {
	f := newFx(t, lfs.Upload)
	data := []byte("verify me")
	oid := oidOf(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	if err := f.c.Put(context.Background(), oid, int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	for _, code := range []int{401, 403} {
		before := f.run.count()
		batches := f.ref.batches
		verifies := 0
		f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
			if strings.HasSuffix(r.URL.Path, "/verify") {
				verifies++
				http.Error(w, "no", code)
				return true
			}
			return false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := f.c.Verify(ctx, oid, int64(len(data)))
		cancel()
		if statusOfErr(err) != 403 || verifies != 2 {
			t.Fatalf("%d: err %v after %d verify requests (want 2)", code, err, verifies)
		}
		if f.run.count()-before != 1 {
			t.Fatalf("%d: token renewed %d times", code, f.run.count()-before)
		}
		_ = batches
	}
}

func TestStorage403AfterBodyBytes(t *testing.T) {
	f := newFx(t, lfs.Upload)
	data := bytes.Repeat([]byte("d"), 1000)
	oid := oidOf(data)
	f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	puts := 0
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodPut {
			return false
		}
		puts++
		buf := make([]byte, 10)
		_, _ = r.Body.Read(buf) // storage consumes some of the streamed body, then refuses
		http.Error(w, "denied", http.StatusForbidden)
		return true
	}
	err := f.c.Put(context.Background(), oid, int64(len(data)), bytes.NewReader(data))
	if statusOfErr(err) != 403 || puts != 1 || f.ref.batches != 1 {
		t.Fatalf("err %v, put requests %d, batches %d: a consumed body must not be re-sent", err, puts, f.ref.batches)
	}
	checkSafe(t, err)
}

func TestDownloadContentEncoding(t *testing.T) {
	f := newFx(t, lfs.Download)
	oid := f.ref.put([]byte("abc"))
	f.mustBatch(lfs.Object{OID: oid, Size: 3})
	enc := "gzip"
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasPrefix(r.URL.Path, "/dl/") {
			return false
		}
		if enc != "" {
			w.Header().Set("Content-Encoding", enc)
		}
		w.Header().Set("Content-Length", "3")
		_, _ = w.Write([]byte("abc"))
		return true
	}
	_, err := f.get(oid, 3)
	if statusOfErr(err) != 502 {
		t.Fatalf("gzip: %v", err)
	}
	checkSafe(t, err)
	for _, enc = range []string{"identity", "Identity"} {
		if got, err := f.get(oid, 3); err != nil || string(got) != "abc" {
			t.Fatalf("%s: %q %v", enc, got, err)
		}
	}
}

func TestEnvironmentProxyIgnored(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	f := newFx(t, lfs.Download)
	// Go caches the environment on first use, so the transport itself is checked as well as the behaviour.
	if f.c.transport.Proxy != nil {
		t.Fatal("the transport has a proxy function")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://"+lfsHost+"/x", nil)
	if f.c.transport.Proxy != nil {
		if u, _ := f.c.transport.Proxy(req); u != nil {
			t.Fatalf("proxy %v", u)
		}
	}
	oid := f.ref.put([]byte("x"))
	if res := f.mustBatch(lfs.Object{OID: oid, Size: 1}); res[0].Action != lfs.ActionDownload {
		t.Fatalf("%+v", res)
	}
	if len(f.ref.seenOn(lfsHost)) == 0 {
		t.Fatal("the request did not go straight to the host")
	}
	_ = os.Getenv
}

func TestIssuedHeaderValidation(t *testing.T) {
	for name, m := range map[string]map[string]string{
		"CR in value":   {"X-A": "a\rb"},
		"LF in value":   {"X-A": "a\nX-B: b"},
		"CRLF in value": {"Authorization": "x\r\nX-B: b"},
		"NUL in value":  {"X-A": "a\x00b"},
		"DEL in value":  {"X-A": "a\x7fb"},
		"CRLF in name":  {"X-A\r\nX-B": "b"},
		"space in name": {"X A": "b"},
		"empty name":    {"": "b"},
		"colon in name": {"X:A": "b"},
	} {
		if _, err := issuedHeader(m); statusOfErr(err) != 502 {
			t.Errorf("%s accepted or wrong class: %v", name, err)
		}
	}
	if h, err := issuedHeader(map[string]string{"x-a": "a b\tc", "Host": "evil", "Content-Length": "1"}); err != nil || h.Get("X-A") != "a b\tc" || len(h) != 1 {
		t.Fatalf("valid headers: %v %v", h, err)
	}
	// And through a batch response: a CRLF in an action header fails that object, never reaches the wire.
	f := newFx(t, lfs.Upload)
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/objects/batch") {
			return false
		}
		oid := oidOf([]byte("a"))
		w.Header().Set("Content-Type", mediaType)
		_, _ = w.Write([]byte(`{"transfer":"basic","objects":[{"oid":"` + oid + `","size":1,"actions":{"upload":{"href":"https://` + stHost +
			`/ul/x","header":{"X-A":"a\r\nX-Injected: 1"}}}}]}`))
		return true
	}
	res, err := f.batch(lfs.Object{OID: oidOf([]byte("a")), Size: 1})
	if err == nil && (res[0].Action != lfs.ActionNoop || res[0].Err == nil) {
		t.Fatalf("a header with CRLF was accepted: %+v", res)
	}
}

func TestExpiryTakesTheEarlier(t *testing.T) {
	p, err := newURLPolicy([]string{lfsHost})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	href := "https://" + lfsHost + "/" + repoPath
	earlier := now.Add(100 * time.Second)
	later := now.Add(500 * time.Second)
	for name, tc := range map[string]struct {
		in   authResponse
		want time.Time
	}{
		"expires_at earlier": {authResponse{Href: href, ExpiresIn: 500, ExpiresAt: earlier.Format(time.RFC3339)}, earlier},
		"expires_in earlier": {authResponse{Href: href, ExpiresIn: 100, ExpiresAt: later.Format(time.RFC3339)}, earlier},
		"only expires_at":    {authResponse{Href: href, ExpiresAt: earlier.Format(time.RFC3339)}, earlier},
		"only expires_in":    {authResponse{Href: href, ExpiresIn: 100}, earlier},
		"no expiry":          {authResponse{Href: href}, time.Time{}},
	} {
		tg, err := p.target(tc.in, now)
		if err != nil || !tg.expires.Equal(tc.want) {
			t.Errorf("%s: expires %v, want %v (%v)", name, tg.expires, tc.want, err)
		}
	}
}
