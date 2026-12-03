package upstream

import (
	"errors"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

func TestValidateHosts(t *testing.T) {
	for _, ok := range [][]string{nil, {}, {"lfs.github.com", "*.example.com", " Storage.Example.com "}} {
		if err := ValidateHosts(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range [][]string{{"*.com"}, {"localhost"}, {"10.0.0.1"}, {"exa mple.com"}, {"https://lfs.github.com"}, {"*"}, {"a.b:443"}} {
		if err := ValidateHosts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The recorder learns where an object went: the action's host for an allowed object, and the host lfs.hosts refused
// for a refused one (never a URL).
func TestStorageHostAndRefusedHost(t *testing.T) {
	f := newFx(t, lfs.Download)
	data := []byte("object")
	oid := f.ref.put(data)
	res := f.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	if res[0].Err != nil || f.c.StorageHost(oid) != stHost {
		t.Fatalf("allowed: %+v host %q", res, f.c.StorageHost(oid))
	}
	if f.c.StorageHost("0000000000000000000000000000000000000000000000000000000000000000") != "" {
		t.Fatal("unknown oid has a host")
	}

	g := newFx(t, lfs.Download, func(o *Options) { o.Hosts = []string{lfsHost} })
	oid = g.ref.put(data)
	res = g.mustBatch(lfs.Object{OID: oid, Size: int64(len(data))})
	if res[0].Err == nil || RefusedHost(res[0].Err) != stHost || g.c.StorageHost(oid) != "" {
		t.Fatalf("refused: %+v host %q", res, RefusedHost(res[0].Err))
	}
	if RefusedHost(errors.New("other")) != "" || RefusedHost(fail(502, nil, "x")) != "" || RefusedHost(nil) != "" {
		t.Fatal("RefusedHost names a host for another error")
	}
}
