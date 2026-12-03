package upstream

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

// FuzzParseBatchResponse feeds arbitrary batch responses to the parser: no panic, one entry per requested object,
// only accepted URLs in actions, and no host-chosen text in errors.
func FuzzParseBatchResponse(f *testing.F) {
	oidA, oidB := oidOf([]byte("a")), oidOf([]byte("b"))
	f.Add(`{"transfer":"basic","objects":[{"oid":"`+oidA+`","size":1,"actions":{"download":{"href":"https://storage.example/x?sig=1","expires_in":60}}}]}`, false)
	f.Add(`{"objects":[{"oid":"`+oidA+`","size":1,"actions":{"upload":{"href":"https://storage.example/u","header":{"Authorization":"x"}},"verify":{"href":"https://lfs.example/v"}}},{"oid":"`+oidB+`","size":2}]}`, true)
	f.Add(`{"objects":[{"oid":"`+oidB+`","size":2,"error":{"code":404,"message":"https://secret.example"}}]}`, false)
	f.Add(`{"objects":[{"oid":"`+oidA+`","size":1,"actions":{"download":{"href":"http://127.0.0.1/","expires_at":"2026-01-01T00:00:00Z"}}}]}`, false)
	f.Add(`{"transfer":"ssh"}`, true)
	f.Add(`[]`, false)
	p, err := newURLPolicy([]string{"lfs.example", "*.storage.example", "storage.example"})
	if err != nil {
		f.Fatal(err)
	}
	objs := []lfs.Object{{OID: oidA, Size: 1}, {OID: oidB, Size: 2}}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, body string, upload bool) {
		op := lfs.Download
		if upload {
			op = lfs.Upload
		}
		out, err := parseBatchResponse([]byte(body), op, objs, p, now)
		if err != nil {
			checkFuzzErr(t, err)
			return
		}
		if len(out) != len(objs) {
			t.Fatalf("%d entries for %d objects", len(out), len(objs))
		}
		for _, o := range objs {
			e := out[o.OID]
			if e == nil || e.size != o.Size {
				t.Fatalf("entry for %s: %+v", o.OID, e)
			}
			if e.err != nil {
				checkFuzzErr(t, e.err)
				if e.action != nil || e.verify != nil {
					t.Fatal("refused entry with actions")
				}
				continue
			}
			if op == lfs.Download && e.action == nil {
				t.Fatal("download entry without action or error")
			}
			if e.verify != nil && (op != lfs.Upload || e.action == nil) {
				t.Fatal("verify without upload")
			}
			for _, a := range []*target{e.action, e.verify} {
				if a == nil {
					continue
				}
				if _, err := p.check(a.url); err != nil || a.url.Scheme != "https" || a.url.Host != a.host {
					t.Fatalf("accepted a URL the policy refuses: %v", err)
				}
				for k, v := range a.header {
					if dropped[k] || len(v) != 1 || strings.ContainsAny(v[0], "\r\n") {
						t.Fatalf("header %q: %q", k, v)
					}
				}
			}
		}
	})
}

// FuzzAuthResponse feeds arbitrary git-lfs-authenticate output to the target parser.
func FuzzAuthResponse(f *testing.F) {
	f.Add(`{"href":"https://lfs.example/acme/repo","header":{"Authorization":"RemoteAuth x"},"expires_in":599}`)
	f.Add(`{"href":"https://lfs.example/a","expires_at":"2026-12-01T00:10:00Z","expires_in":-5}`)
	f.Add(`{"href":"https://lfs.example/a","header":{"Host":"evil","Content-Length":"1"},"expires_in":9223372036854775807}`)
	p, _ := newURLPolicy(nil)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, s string) {
		var a authResponse
		if json.Unmarshal([]byte(s), &a) != nil {
			return
		}
		tg, err := p.target(a, now)
		if err != nil {
			checkFuzzErr(t, err)
			return
		}
		if tg.url.Scheme != "https" || tg.header.Get("Host") != "" || tg.header.Get("Content-Length") != "" {
			t.Fatalf("accepted %+v", tg)
		}
		if !tg.expires.IsZero() && tg.expires.After(now.Add(maxLifetime)) {
			t.Fatalf("expiry beyond the cap: %s", tg.expires)
		}
	})
}

func checkFuzzErr(t *testing.T, err error) {
	t.Helper()
	var ue *upstreamError
	if !errors.As(err, &ue) || ue.status.Code < 400 || ue.status.Code > 599 {
		t.Fatalf("error type: %v", err)
	}
	if strings.Contains(ue.status.Message, "://") || strings.Contains(ue.status.Message, "secret") {
		t.Fatalf("host text in error: %q", ue.status.Message)
	}
}
