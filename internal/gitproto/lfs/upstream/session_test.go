package upstream

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

// Sessions of the agent-facing lfs server (T2) with this client as its backend, against the reference server.

func pkt(s string) string  { return fmt.Sprintf("%04x%s", len(s)+4, s) }
func pktl(s string) string { return pkt(s + "\n") }

const (
	flushPkt = "0000"
	delimPkt = "0001"
)

func dataPkts(b []byte) string {
	var sb strings.Builder
	for len(b) > 0 {
		n := min(1000, len(b))
		sb.WriteString(pkt(string(b[:n])))
		b = b[n:]
	}
	return sb.String()
}

func batchCmd(objs ...lfs.Object) string {
	s := pktl("batch") + pktl("transfer=ssh") + pktl("hash-algo=sha256") + pktl("refname=refs/heads/main") + delimPkt
	for _, o := range objs {
		s += pktl(o.OID + " " + strconv.FormatInt(o.Size, 10))
	}
	return s + flushPkt
}

func putCmd(oid string, size int64, data []byte) string {
	return pktl("put-object "+oid) + pktl("size="+strconv.FormatInt(size, 10)) + delimPkt + dataPkts(data) + flushPkt
}

func runSession(t *testing.T, f *fx, script string) string {
	t.Helper()
	var out bytes.Buffer
	in := pktl("version 1") + flushPkt + script + pktl("quit") + flushPkt
	if err := lfs.Serve(context.Background(), strings.NewReader(in), &out, lfs.Config{Operation: f.c.o.Operation, Backend: f.c}); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return out.String()
}

// TestHTTP2 repeats the main paths with a reference server that negotiates HTTP/2, as real hosts do.
func TestHTTP2(t *testing.T) {
	useHTTP2 = true
	defer func() { useHTTP2 = false }()
	t.Run("sessions", TestSessionsThroughServer)
	t.Run("upload rebatch", TestUploadRebatch)
	t.Run("upload mismatch", TestUploadMismatch)
	t.Run("redirects", TestRedirects)
	t.Run("idle", TestIdleTimeout)
	f := newFx(t, lfs.Download)
	oid := f.ref.put([]byte("h2"))
	f.mustBatch(lfs.Object{OID: oid, Size: 2})
	f.ref.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.ProtoMajor != 2 {
			t.Errorf("request over %s", r.Proto)
		}
		return false
	}
	if _, err := f.get(oid, 2); err != nil {
		t.Fatal(err)
	}
}

func TestSessionsThroughServer(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 KB, many packets
	oid, size := oidOf(data), int64(len(data))
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] ^= 1
	badOID := oidOf([]byte("declared but not sent"))

	up := newFx(t, lfs.Upload)
	out := runSession(t, up, batchCmd(lfs.Object{OID: oid, Size: size}, lfs.Object{OID: badOID, Size: size})+
		putCmd(badOID, size, bad)+
		putCmd(oid, size, data)+
		pktl("verify-object "+oid)+pktl("size="+strconv.FormatInt(size, 10))+flushPkt)
	if !strings.Contains(out, oid+" "+strconv.FormatInt(size, 10)+" upload") || !strings.Contains(out, "status 422") {
		t.Fatalf("upload session output: %.300q", out)
	}
	if strings.Count(out, "status 200") != 5 { // version, batch, put, verify, quit
		t.Fatalf("upload session: %d successes: %.400q", strings.Count(out, "status 200"), out)
	}
	if !bytes.Equal(up.ref.objects[oid], data) || up.ref.uploaded[badOID] != nil {
		t.Fatal("the host did not get exactly the verified object")
	}
	// The mismatching body never completed upstream (the last byte was withheld), independent of the storage check.
	if len(up.ref.complete) != 1 || up.ref.complete[0] != oid {
		t.Fatalf("complete upload bodies: %v", up.ref.complete)
	}
	if strings.Contains(out, "https://") || strings.Contains(out, "sig-") || strings.Contains(out, "tok-") {
		t.Fatal("a URL or secret reached the agent")
	}

	down := newFx(t, lfs.Download)
	down.ref.put(data)
	out = runSession(t, down, batchCmd(lfs.Object{OID: oid, Size: size})+
		pktl("get-object "+oid)+pktl("size="+strconv.FormatInt(size, 10))+flushPkt)
	if !strings.Contains(out, oid+" "+strconv.FormatInt(size, 10)+" download") || !strings.Contains(out, string(data[:1000])) ||
		!strings.Contains(out, string(data[size-1000:])) {
		t.Fatalf("download session output: %.300q", out)
	}
}
