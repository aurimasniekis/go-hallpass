package lfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

// The transcripts below follow ssh_adapter.md (git-lfs v3.8.0) and the byte stream real git-lfs 3.8.0 sends
// (captured by TestRealGitLFS: version, batch with transfer, hash-algo and refname then the object lines,
// get-object/put-object/verify-object with size=, quit; and a list-lock even without the locking capability).

var (
	srvHello = pktl("version=1") + flushPkt
	cliHello = pktl("version 1") + flushPkt
	ok200    = pktl("status 200") + flushPkt
)

func errResp(code, msg string) string {
	return pktl("status "+code) + delimPkt + pktl(msg) + flushPkt
}

func batchReq(args []string, objs ...string) string {
	return pktl("batch") + lines(args...) + delimPkt + lines(objs...) + flushPkt
}

var stdArgs = []string{"transfer=ssh", "hash-algo=sha256", "refname=refs/heads/main"}

func dataPkts(b []byte, chunk int) string {
	var sb strings.Builder
	for len(b) > 0 {
		n := min(chunk, len(b))
		sb.WriteString(pkt(string(b[:n])))
		b = b[n:]
	}
	return sb.String()
}

func putReq(oid string, size int64, data []byte, chunk int) string {
	return pktl("put-object "+oid) + lines("size="+itoa(size)) + delimPkt + dataPkts(data, chunk) + flushPkt
}

func getReq(oid string, size int64) string {
	return pktl("get-object "+oid) + lines("size="+itoa(size)) + flushPkt
}

func verifyReq(oid string, size int64) string {
	return pktl("verify-object "+oid) + lines("size="+itoa(size)) + flushPkt
}

var quitReq = pktl("quit") + flushPkt

func run(t *testing.T, op Operation, be Backend, in string, mod ...func(*Config)) (string, error) {
	t.Helper()
	var out strings.Builder
	cfg := Config{Operation: op, Backend: be}
	for _, m := range mod {
		m(&cfg)
	}
	err := Serve(context.Background(), strings.NewReader(in), &out, cfg)
	return out.String(), err
}

func TestNegotiationDoesNotAdvertiseLocking(t *testing.T) {
	out, err := run(t, Download, newFake(), cliHello+quitReq)
	if err != nil {
		t.Fatal(err)
	}
	if want := srvHello + ok200 + ok200; out != want {
		t.Fatalf("got %q want %q", out, want)
	}
	if strings.Contains(out, "locking") {
		t.Fatal("locking advertised")
	}
}

func TestNegotiationRejectsOtherVersion(t *testing.T) {
	out, err := run(t, Download, newFake(), pktl("version 2")+flushPkt+quitReq)
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasPrefix(out, srvHello+pktl("status 400")) {
		t.Fatalf("got %q", out)
	}
}

func TestDownloadTranscript(t *testing.T) {
	f := newFake()
	data := []byte("hello lfs object")
	oid := oidOf(data)
	f.store(oid, data)
	missing := oidOf([]byte("missing"))
	in := cliHello +
		batchReq(stdArgs, oid+" "+itoa(int64(len(data))), missing+" 7") +
		getReq(oid, int64(len(data))) + quitReq
	out, err := run(t, Download, f, in)
	if err != nil {
		t.Fatal(err)
	}
	want := srvHello + ok200 +
		pktl("status 200") + delimPkt + lines(oid+" 16 download", missing+" 7 download") + flushPkt +
		pktl("status 200") + lines("size=16") + delimPkt + pkt(string(data)) + flushPkt +
		ok200
	if out != want {
		t.Fatalf("got\n%q\nwant\n%q", out, want)
	}
	if got := f.batches[0]; got.Operation != Download || got.Ref != "refs/heads/main" || len(got.Objects) != 2 {
		t.Fatalf("backend saw %+v", got)
	}
	// The object the backend refused is announced with the session's action (never noop) and refused on get-object,
	// without a call to the backend.
	f.getCalls = 0
	out, err = run(t, Download, f, cliHello+batchReq(stdArgs, missing+" 7")+getReq(missing, 7)+quitReq)
	if err != nil || !strings.Contains(out, errResp("404", "not found")) || strings.Contains(out, "noop") || f.getCalls != 0 {
		t.Fatalf("err=%v calls=%d out=%q", err, f.getCalls, out)
	}
}

func TestGetWithoutSizeArgument(t *testing.T) {
	f := newFake()
	data := []byte("x")
	oid := oidOf(data)
	f.store(oid, data)
	in := cliHello + batchReq(stdArgs, oid+" 1") + pktl("get-object "+oid) + flushPkt + quitReq
	out, err := run(t, Download, f, in)
	if err != nil || !strings.Contains(out, pktl("status 200")+lines("size=1")+delimPkt+pkt("x")+flushPkt) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestUploadTranscript(t *testing.T) {
	f := newFake()
	data := []byte(strings.Repeat("abcdefghij", 50))
	oid := oidOf(data)
	var events []ObjectEvent
	var batches []BatchEvent
	in := cliHello + batchReq(stdArgs, oid+" 500") + putReq(oid, 500, data, 64) + verifyReq(oid, 500) + quitReq
	out, err := run(t, Upload, f, in, func(c *Config) {
		c.OnObject = func(e ObjectEvent) { events = append(events, e) }
		c.OnBatch = func(e BatchEvent) { batches = append(batches, e) }
	})
	if err != nil {
		t.Fatal(err)
	}
	want := srvHello + ok200 + pktl("status 200") + delimPkt + lines(oid+" 500 upload") + flushPkt + ok200 + ok200 + ok200
	if out != want {
		t.Fatalf("got %q want %q", out, want)
	}
	if b, _ := f.load(oid); string(b) != string(data) {
		t.Fatal("object not stored")
	}
	if len(f.verified) != 1 {
		t.Fatalf("verified %v", f.verified)
	}
	if len(events) != 2 || events[0].Command != "put-object" || events[0].Bytes != 500 || events[0].Result != ResultOK || events[1].Command != "verify-object" {
		t.Fatalf("events %+v", events)
	}
	if len(batches) != 1 || batches[0].Upload != 1 || batches[0].TotalSize != 500 || batches[0].Status != 200 {
		t.Fatalf("batches %+v", batches)
	}
}

func TestUploadRefusalIsNotNoop(t *testing.T) {
	f := newFake()
	f.refuseUpload = NewStatusError(403, "read-only")
	data := []byte("refused")
	oid := oidOf(data)
	out, err := run(t, Upload, f, cliHello+batchReq(stdArgs, oid+" 7")+putReq(oid, 7, data, 3)+verifyReq(oid, 7)+quitReq)
	if err != nil {
		t.Fatal(err)
	}
	want := srvHello + ok200 + pktl("status 200") + delimPkt + lines(oid+" 7 upload") + flushPkt +
		errResp("403", "read-only") + errResp("403", "read-only") + ok200
	if out != want {
		t.Fatalf("got\n%q\nwant\n%q", out, want)
	}
	if f.putCalls != 0 || len(f.verified) != 0 {
		t.Fatal("backend called for a refused object")
	}
}

func TestUploadAlreadyStoredIsNoop(t *testing.T) {
	f := newFake()
	data := []byte("have")
	oid := oidOf(data)
	f.store(oid, data)
	out, err := run(t, Upload, f, cliHello+batchReq(stdArgs, oid+" 4")+putReq(oid, 4, data, 10)+quitReq)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, oid+" 4 noop") || !strings.Contains(out, errResp("404", "object was not offered for upload by a batch in this session")) {
		t.Fatalf("out=%q", out)
	}
	if f.putCalls != 0 {
		t.Fatal("backend Put called")
	}
}

func TestLockCommandsAreUnknown(t *testing.T) {
	for _, cmd := range []string{"lock", "unlock id1", "list-lock"} {
		for _, op := range []Operation{Download, Upload} {
			in := cliHello + pktl(cmd) + lines("path=a.bin", "refname=refs/heads/main") + flushPkt + quitReq
			out, err := run(t, op, newFake(), in)
			if err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
			want := srvHello + ok200 + errResp("400", "unknown command") + ok200
			if out != want {
				t.Fatalf("%s: got %q", cmd, out)
			}
		}
	}
}

func TestBatchRefusals(t *testing.T) {
	good := oidOf([]byte("a"))
	cases := []struct {
		name string
		args []string
		objs []string
		code string
	}{
		{"no transfer", []string{"hash-algo=sha256"}, nil, "400"},
		{"transfer basic", []string{"transfer=basic", "hash-algo=sha256"}, nil, "400"},
		{"empty transfer", []string{"transfer=", "hash-algo=sha256"}, nil, "400"},
		{"no hash-algo", []string{"transfer=ssh"}, nil, "400"},
		{"hash-algo sha1", []string{"transfer=ssh", "hash-algo=sha1"}, nil, "400"},
		{"hash-algo upper", []string{"transfer=ssh", "hash-algo=SHA256"}, nil, "400"},
		{"duplicate arg", []string{"transfer=ssh", "transfer=ssh", "hash-algo=sha256"}, nil, "400"},
		{"arg without equals", []string{"transfer=ssh", "hash-algo=sha256", "bogus"}, nil, "400"},
		{"uppercase oid", stdArgs, []string{strings.ToUpper(good) + " 1"}, "400"},
		{"short oid", stdArgs, []string{good[:63] + " 1"}, "400"},
		{"non-hex oid", stdArgs, []string{strings.Repeat("g", 64) + " 1"}, "400"},
		{"negative size", stdArgs, []string{good + " -1"}, "400"},
		{"plus size", stdArgs, []string{good + " +1"}, "400"},
		{"leading zero size", stdArgs, []string{good + " 01"}, "400"},
		{"huge size", stdArgs, []string{good + " 99999999999999999999"}, "400"},
		{"no size", stdArgs, []string{good}, "400"},
		{"too large", stdArgs, []string{good + " 1001"}, "413"},
		{"duplicate oid", stdArgs, []string{good + " 1", good + " 1"}, "400"},
		{"bad key", stdArgs, []string{good + " 1 =x"}, "400"},
		{"too many", stdArgs, []string{good + " 1", oidOf([]byte("b")) + " 1", oidOf([]byte("c")) + " 1"}, "413"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			out, err := run(t, Upload, f, cliHello+batchReq(tc.args, tc.objs...)+quitReq, func(c *Config) {
				c.MaxObjectBytes, c.MaxBatchObjects = 1000, 2
			})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(out, srvHello+ok200+pktl("status "+tc.code)+delimPkt) || !strings.HasSuffix(out, ok200) {
				t.Fatalf("out=%q", out)
			}
			if len(f.batches) != 0 {
				t.Fatal("backend was called")
			}
		})
	}
}

func TestBatchAcceptsUnknownArgumentsAndPairs(t *testing.T) {
	oid := oidOf([]byte("a"))
	args := append([]string{"future=thing"}, stdArgs...)
	out, err := run(t, Upload, newFake(), cliHello+batchReq(args, oid+" 1 extra=yes id=1")+quitReq)
	if err != nil || !strings.Contains(out, oid+" 1 upload") {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestBatchWithoutRefnameOrObjects(t *testing.T) {
	in := cliHello + pktl("batch") + lines("transfer=ssh", "hash-algo=sha256") + flushPkt + quitReq
	out, err := run(t, Download, newFake(), in)
	if err != nil || !strings.Contains(out, pktl("status 200")+delimPkt+flushPkt) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestBatchBackendErrors(t *testing.T) {
	oid := oidOf([]byte("a"))
	for _, tc := range []struct {
		err  error
		want string
	}{
		{NewStatusError(403, "not permitted\nsecond line"), errResp("403", "not permitted")[:0] + pktl("status 403") + delimPkt + lines("not permitted", "second line") + flushPkt},
		{errors.New("dial tcp 10.1.2.3: secret internal detail"), errResp("500", "internal error")},
		{NewStatusError(200, "bogus"), errResp("500", "internal error")},
	} {
		f := newFake()
		f.batchErr = tc.err
		out, err := run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 1")+quitReq)
		if err != nil || out != srvHello+ok200+tc.want+ok200 {
			t.Fatalf("err=%v out=%q", err, out)
		}
		if strings.Contains(out, "secret") {
			t.Fatal("backend error text leaked")
		}
	}
}

type oddBackend struct {
	*fakeBackend
	res []BatchResult
}

func (o oddBackend) Batch(context.Context, BatchRequest) ([]BatchResult, error) { return o.res, nil }

func TestBatchRejectsInconsistentBackend(t *testing.T) {
	a, b := oidOf([]byte("a")), oidOf([]byte("b"))
	for name, tc := range map[string]struct {
		op  Operation
		res []BatchResult
	}{
		"missing":         {Upload, []BatchResult{{OID: a, Action: ActionUpload}}},
		"extra":           {Upload, []BatchResult{{OID: a, Action: ActionUpload}, {OID: b, Action: ActionUpload}, {OID: a, Action: ActionNoop}}},
		"duplicate":       {Upload, []BatchResult{{OID: a, Action: ActionUpload}, {OID: a, Action: ActionUpload}}},
		"unknown oid":     {Upload, []BatchResult{{OID: a, Action: ActionUpload}, {OID: oidOf([]byte("z")), Action: ActionUpload}}},
		"download upload": {Upload, []BatchResult{{OID: a, Action: ActionDownload}, {OID: b, Action: ActionNoop}}},
		"upload download": {Download, []BatchResult{{OID: a, Action: ActionUpload}, {OID: b, Action: ActionNoop}}},
		"bad action":      {Upload, []BatchResult{{OID: a, Action: "delete"}, {OID: b, Action: ActionNoop}}},
	} {
		t.Run(name, func(t *testing.T) {
			be := oddBackend{newFake(), tc.res}
			out, err := run(t, tc.op, be, cliHello+batchReq(stdArgs, a+" 1", b+" 1")+quitReq)
			if err != nil || out != srvHello+ok200+errResp("500", "internal error")+ok200 {
				t.Fatalf("err=%v out=%q", err, out)
			}
		})
	}
}

func TestBatchReordersBackendAnswers(t *testing.T) {
	a, b := oidOf([]byte("a")), oidOf([]byte("b"))
	be := oddBackend{newFake(), []BatchResult{{OID: b, Action: ActionNoop}, {OID: a, Action: ActionUpload}}}
	out, err := run(t, Upload, be, cliHello+batchReq(stdArgs, a+" 1", b+" 2")+quitReq)
	if err != nil || !strings.Contains(out, lines(a+" 1 upload", b+" 2 noop")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestBatchCommandLimit(t *testing.T) {
	a := oidOf([]byte("a"))
	be := newFake()
	req := batchReq(stdArgs, a+" 1")
	var events []BatchEvent
	out, err := run(t, Upload, be, cliHello+req+req+req+quitReq, func(c *Config) {
		c.MaxBatches = 2
		c.OnBatch = func(e BatchEvent) { events = append(events, e) }
	})
	if err != nil {
		t.Fatalf("err=%v out=%q", err, out)
	}
	if !strings.Contains(out, errResp("429", "too many batch commands in this channel (limit 2)")) {
		t.Fatalf("third batch not refused: %q", out)
	}
	if n := strings.Count(out, a+" 1 upload"); n != 2 {
		t.Fatalf("want 2 answered batches, got %d: %q", n, out)
	}
	// The refusal is recorded like any other batch outcome.
	if len(events) != 3 || events[0].Status != 200 || events[1].Status != 200 || events[2].Status != 429 {
		t.Fatalf("batch events %+v, want statuses 200, 200, 429", events)
	}
}

func TestBatchSessionOIDLimit(t *testing.T) {
	a, b := oidOf([]byte("a")), oidOf([]byte("b"))
	out, err := run(t, Upload, newFake(), cliHello+batchReq(stdArgs, a+" 1")+batchReq(stdArgs, b+" 1")+quitReq, func(c *Config) { c.MaxSessionOIDs = 1 })
	if err != nil || !strings.Contains(out, errResp("413", "too many distinct objects in this session")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestPutRefusals(t *testing.T) {
	data := []byte("some object")
	oid := oidOf(data)
	other := oidOf([]byte("other"))
	n := int64(len(data))
	batch := batchReq(stdArgs, oid+" "+itoa(n))
	cases := []struct {
		name  string
		op    Operation
		batch bool
		req   string
		code  string
	}{
		{"not announced", Upload, true, putReq(other, n, data, 5), "404"},
		{"no batch at all", Upload, false, putReq(oid, n, data, 5), "404"},
		{"download session", Download, true, putReq(oid, n, data, 5), "403"},
		{"size differs from batch", Upload, true, putReq(oid, n+1, data, 5), "400"},
		{"no size", Upload, true, pktl("put-object "+oid) + delimPkt + dataPkts(data, 5) + flushPkt, "400"},
		{"bad oid", Upload, true, putReq("ABC", n, data, 5), "400"},
		{"no data section", Upload, true, pktl("put-object "+oid) + lines("size="+itoa(n)) + flushPkt, "400"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			in := cliHello
			if tc.batch {
				in += batch
			}
			out, err := run(t, tc.op, f, in+tc.req+quitReq)
			if err != nil {
				t.Fatalf("err=%v out=%q", err, out)
			}
			if !strings.Contains(out, pktl("status "+tc.code)+delimPkt) || !strings.HasSuffix(out, ok200) || f.putCalls != 0 {
				t.Fatalf("out=%q puts=%d", out, f.putCalls)
			}
		})
	}
}

func TestPutMismatchFailsBeforeLastByte(t *testing.T) {
	good := []byte(strings.Repeat("z", 300))
	oid := oidOf(good)
	for name, tc := range map[string]struct {
		data []byte
		size int64
	}{
		"wrong content, right size": {[]byte(strings.Repeat("y", 300)), 300},
		"too short":                 {good[:299], 300},
		"too long":                  {append(append([]byte{}, good...), 'x'), 300},
		"far too long":              {[]byte(strings.Repeat("z", 5000)), 300},
		"empty":                     {nil, 300},
	} {
		t.Run(name, func(t *testing.T) {
			var seen int
			var bodyErr error
			f := newFake()
			be := &hookPut{fakeBackend: f, put: func(body io.Reader) error {
				b, err := io.ReadAll(body)
				seen, bodyErr = len(b), err
				return err
			}}
			in := cliHello + batchReq(stdArgs, oid+" 300") + putReq(oid, tc.size, tc.data, 100) + verifyReq(oid, 300) + quitReq
			out, err := run(t, Upload, be, in)
			if err != nil {
				t.Fatalf("err=%v out=%q", err, out)
			}
			if !errors.Is(bodyErr, ErrMismatch) {
				t.Fatalf("backend body error = %v", bodyErr)
			}
			if seen >= 300 {
				t.Fatalf("backend saw %d bytes: the last byte was not withheld", seen)
			}
			// 422 for the put, 409 for the verify that must never reach the backend; the session stays in sync.
			if !strings.Contains(out, errResp("422", "object does not match its declared size or oid")+errResp("409", "object was not uploaded in this session")+ok200) {
				t.Fatalf("out=%q", out)
			}
			if len(f.verified) != 0 {
				t.Fatal("verify reached the backend")
			}
		})
	}
}

type hookPut struct {
	*fakeBackend
	put func(io.Reader) error
}

func (h *hookPut) Put(_ context.Context, _ string, _ int64, body io.Reader) error { return h.put(body) }

func TestPutBackendDoesNotReadBody(t *testing.T) {
	// A backend that returns success without reading is still held to the digest, and the stream stays in sync.
	data := []byte("abcdef")
	oid := oidOf(data)
	f := newFake()
	f.putReadAll = false
	out, err := run(t, Upload, f, cliHello+batchReq(stdArgs, oid+" 6")+putReq(oid, 6, data, 2)+verifyReq(oid, 6)+quitReq)
	if err != nil || !strings.HasSuffix(out, ok200+ok200+ok200) {
		t.Fatalf("err=%v out=%q", err, out)
	}
	bad := []byte("abcdeX")
	out, err = run(t, Upload, f, cliHello+batchReq(stdArgs, oid+" 6")+putReq(oid, 6, bad, 2)+quitReq)
	if err != nil || !strings.Contains(out, errResp("422", "object does not match its declared size or oid")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestPutBackendError(t *testing.T) {
	data := []byte("abcdef")
	oid := oidOf(data)
	for _, tc := range []struct {
		err  error
		want string
	}{
		{NewStatusError(507, "quota exceeded"), errResp("507", "quota exceeded")},
		{errors.New("PUT https://storage.example.com/x?sig=SECRET: boom"), errResp("500", "internal error")},
	} {
		f := newFake()
		f.putErr = tc.err
		out, err := run(t, Upload, f, cliHello+batchReq(stdArgs, oid+" 6")+putReq(oid, 6, data, 2)+quitReq)
		if err != nil || !strings.HasSuffix(out, tc.want+ok200) || strings.Contains(out, "SECRET") {
			t.Fatalf("err=%v out=%q", err, out)
		}
	}
}

func TestVerifyRefusals(t *testing.T) {
	data := []byte("abcdef")
	oid := oidOf(data)
	batch := batchReq(stdArgs, oid+" 6")
	// not uploaded yet
	out, err := run(t, Upload, newFake(), cliHello+batch+verifyReq(oid, 6)+quitReq)
	if err != nil || !strings.Contains(out, errResp("409", "object was not uploaded in this session")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
	// verify in a download session
	out, err = run(t, Download, newFake(), cliHello+verifyReq(oid, 6)+quitReq)
	if err != nil || !strings.Contains(out, pktl("status 403")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
	// backend refusal
	f := newFake()
	f.verifyErr = NewStatusError(404, "gone")
	out, err = run(t, Upload, f, cliHello+batch+putReq(oid, 6, data, 6)+verifyReq(oid, 6)+quitReq)
	if err != nil || !strings.Contains(out, errResp("404", "gone")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestGetRefusals(t *testing.T) {
	data := []byte("abcdef")
	oid := oidOf(data)
	// get in an upload session
	out, err := run(t, Upload, newFake(), cliHello+batchReq(stdArgs, oid+" 6")+getReq(oid, 6)+quitReq)
	if err != nil || !strings.Contains(out, pktl("status 403")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
	f := newFake()
	f.store(oid, data)
	// not announced, wrong size, bad oid
	for name, req := range map[string]string{
		"not announced": getReq(oid, 6),
		"bad oid":       getReq("zz", 6),
	} {
		out, err = run(t, Download, f, cliHello+req+quitReq)
		if err != nil || !strings.HasSuffix(out, ok200) || !strings.Contains(out, "status 40") {
			t.Fatalf("%s: err=%v out=%q", name, err, out)
		}
	}
	out, err = run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 6")+getReq(oid, 7)+quitReq)
	if err != nil || !strings.Contains(out, errResp("400", "size does not match the batch")) {
		t.Fatalf("err=%v out=%q", err, out)
	}
	// data after a get-object is refused and drained
	out, err = run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 6")+pktl("get-object "+oid)+delimPkt+pkt("junk")+flushPkt+quitReq)
	if err != nil || !strings.Contains(out, errResp("400", "get-object takes no data")) || !strings.HasSuffix(out, ok200) {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestGetBackendFailures(t *testing.T) {
	data := []byte(strings.Repeat("0123456789", 20))
	oid := oidOf(data)
	mk := func(b []byte) func(string) (io.ReadCloser, error) {
		return func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(b))), nil }
	}
	bad := append([]byte{}, data...)
	bad[199] ^= 1
	// Announce through a real stored object, then swap what Get returns.
	for name, tc := range map[string][]byte{
		"corrupt":  bad,
		"short":    data[:199],
		"long":     append(append([]byte{}, data...), 'x'),
		"far long": []byte(strings.Repeat("0123456789", 5000)),
		"empty":    nil,
	} {
		t.Run("stream "+name, func(t *testing.T) {
			f := newFake()
			f.store(oid, data)
			f.getHook = mk(tc)
			var ev []ObjectEvent
			out, err := run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 200")+getReq(oid, 200)+quitReq, func(c *Config) {
				c.OnObject = func(e ObjectEvent) { ev = append(ev, e) }
			})
			if !errors.Is(err, ErrMismatch) {
				t.Fatalf("err = %v", err)
			}
			// The header went out, but the stream is never terminated and the session ends: no flush-pkt
			// after the data, no answer to the quit.
			if strings.HasSuffix(out, flushPkt) || strings.Count(out, "status 200") != 3 {
				t.Fatalf("stream was terminated normally: %q", out)
			}
			if len(ev) != 1 || ev[0].Result != ResultMismatch {
				t.Fatalf("events %+v", ev)
			}
		})
	}
}

// A multi-packet object whose stream is bad: the last packet is never delivered and no flush-pkt follows.
func TestGetMultiPacketWithholdsLastPacket(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 5000) // 80000 bytes: one full packet and a 14484-byte last one
	size := int64(len(data))
	oid := oidOf(data)
	lastPkt := len(data) - maxPktData
	bad := append([]byte{}, data...)
	bad[len(bad)-1] ^= 1
	for name, tc := range map[string][]byte{
		"corrupt":      bad,
		"short by one": data[:len(data)-1],
		"long by one":  append(append([]byte{}, data...), 'x'),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.store(oid, data)
			f.getHook = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(tc)), nil }
			out, err := run(t, Download, f, cliHello+batchReq(stdArgs, oid+" "+itoa(size))+getReq(oid, size)+quitReq)
			if !errors.Is(err, ErrMismatch) {
				t.Fatalf("err = %v", err)
			}
			i := strings.Index(out, "size="+itoa(size)+"\n")
			if i < 0 {
				t.Fatalf("no header: %q", out)
			}
			rest := out[i+len("size="+itoa(size)+"\n"):]
			if !strings.HasPrefix(rest, delimPkt) {
				t.Fatal("no delim")
			}
			r := newPktReader(strings.NewReader(rest[4:]))
			delivered := 0
			for {
				kind, b, err := r.next(maxPktData)
				if err != nil {
					break // the stream is cut: expected
				}
				if kind == pktFlush {
					t.Fatal("stream was terminated with a flush-pkt")
				}
				delivered += len(b)
			}
			if delivered > len(data)-lastPkt {
				t.Fatalf("delivered %d bytes, at most %d allowed", delivered, len(data)-lastPkt)
			}
		})
	}
}

func TestGetOpenError(t *testing.T) {
	data := []byte("abc")
	oid := oidOf(data)
	f := newFake()
	f.store(oid, data)
	f.getHook = func(string) (io.ReadCloser, error) { return nil, errors.New("boom https://x.example/?sig=SECRET") }
	out, err := run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 3")+getReq(oid, 3)+quitReq)
	if err != nil || !strings.Contains(out, errResp("500", "internal error")) || strings.Contains(out, "SECRET") {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestGetLargeObjectPacketing(t *testing.T) {
	data := []byte(strings.Repeat("0123456789abcdef", 20000)) // 320000 bytes: several full packets
	oid := oidOf(data)
	f := newFake()
	f.store(oid, data)
	out, err := run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 320000")+getReq(oid, 320000)+quitReq)
	if err != nil {
		t.Fatal(err)
	}
	// Re-read the stream with the package's own reader.
	i := strings.Index(out, "size=320000\n") + len("size=320000\n")
	rest := out[i:]
	if !strings.HasPrefix(rest, delimPkt) {
		t.Fatal("no delim")
	}
	r := newPktReader(strings.NewReader(rest[4:]))
	var got []byte
	for {
		kind, b, err := r.next(maxPktData)
		if err != nil {
			t.Fatal(err)
		}
		if kind == pktFlush {
			break
		}
		if len(b) > maxPktData {
			t.Fatal("oversized packet")
		}
		got = append(got, b...)
	}
	if string(got) != string(data) {
		t.Fatal("data differs")
	}
}

func TestProtocolViolationsEndTheSession(t *testing.T) {
	long := pkt(strings.Repeat("a", maxTextLine+1))
	for name, in := range map[string]string{
		"bad header":         cliHello + "zzzz",
		"uppercase hex":      cliHello + "000A" + "quit\n",
		"reserved 0002":      cliHello + "0002",
		"reserved 0003":      cliHello + "0003",
		"header over limit":  cliHello + "fff1",
		"truncated header":   cliHello + "00",
		"truncated payload":  cliHello + "0010quit",
		"long command":       cliHello + long,
		"flush as command":   cliHello + flushPkt,
		"delim as command":   cliHello + delimPkt,
		"control char":       cliHello + pkt("qu\x00it\n") + flushPkt,
		"invalid utf8":       cliHello + pkt("quit \xff\n") + flushPkt,
		"command uppercase":  cliHello + pktl("QUIT") + flushPkt,
		"eof in request":     cliHello + pktl("batch"),
		"too many args":      cliHello + pktl("batch") + strings.Repeat(pktl("a=b"), maxArgLines+1) + flushPkt,
		"object list eof":    cliHello + pktl("batch") + lines(stdArgs...) + delimPkt + lines("x"),
		"delim in obj list":  cliHello + pktl("batch") + lines(stdArgs...) + delimPkt + delimPkt + flushPkt,
		"long object line":   cliHello + pktl("batch") + lines(stdArgs...) + delimPkt + pkt(strings.Repeat("a", maxOIDLineLen+1)) + flushPkt,
		"bad negotiation":    pkt("version 1\n"),
		"version delim":      delimPkt,
		"eof in negotiation": "",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := run(t, Upload, newFake(), in)
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestPutDataFramingViolation(t *testing.T) {
	data := []byte("abcdef")
	oid := oidOf(data)
	pre := cliHello + batchReq(stdArgs, oid+" 6") + pktl("put-object "+oid) + lines("size=6") + delimPkt
	for name, tail := range map[string]string{
		"eof mid data":  pkt("abc"),
		"delim in data": pkt("abc") + delimPkt,
		"bad header":    "zzzz",
	} {
		_, err := run(t, Upload, newFake(), pre+tail)
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestEOFWithoutQuit(t *testing.T) {
	_, err := run(t, Upload, newFake(), cliHello)
	if !errors.Is(err, ErrClosedWithoutQuit) {
		t.Fatalf("err = %v", err)
	}
}

func TestQuitStops(t *testing.T) {
	out, err := run(t, Upload, newFake(), cliHello+quitReq+pktl("batch"))
	if err != nil || out != srvHello+ok200+ok200 {
		t.Fatalf("err=%v out=%q", err, out)
	}
}

func TestContextCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := Serve(ctx, strings.NewReader(cliHello+quitReq), io.Discard, Config{Operation: Upload, Backend: newFake()})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	for _, c := range []Config{
		{Operation: Upload},
		{Operation: "both", Backend: newFake()},
		{Operation: Upload, Backend: newFake(), MaxObjectBytes: -1},
	} {
		if err := Serve(context.Background(), strings.NewReader(""), io.Discard, c); err == nil || errors.Is(err, ErrProtocol) {
			t.Fatalf("config %+v: err = %v", c, err)
		}
	}
}

func TestSanitizeMessage(t *testing.T) {
	if got := sanitizeMessage("a\x00b\r\nc\x1b[0m"); got != "a?b?\nc?[0m" {
		t.Fatalf("got %q", got)
	}
	if sanitizeMessage("") != "error" || len(sanitizeMessage(strings.Repeat("x", 5000))) > 1100 {
		t.Fatal("empty or unbounded message")
	}
}

// chunkBody serves data in small reads and cancels the channel when the read position reaches cancelAt; afterwards
// it fails like the upstream body does (the transfer was cancelled).
type chunkBody struct {
	data     []byte
	chunk    int
	cancelAt int
	cancel   context.CancelFunc
	pos      int
	failed   bool // fail reads after the cancel; otherwise keep serving (a body that ignores the channel)
}

func (b *chunkBody) Read(p []byte) (int, error) {
	if b.failed && b.pos >= b.cancelAt {
		return 0, context.Canceled
	}
	if b.pos >= len(b.data) {
		return 0, io.EOF
	}
	n := min(len(p), b.chunk, len(b.data)-b.pos)
	copy(p, b.data[b.pos:b.pos+n])
	b.pos += n
	if b.pos >= b.cancelAt {
		b.cancel()
	}
	return n, nil
}
func (b *chunkBody) Close() error { return nil }

// objectBytes counts the object data packets of a get-object response.
func objectBytes(t *testing.T, out string) int {
	t.Helper()
	i := strings.LastIndex(out, "status 200\n"+"") // the get-object header precedes its delim
	if i >= 0 {
		i += strings.Index(out[i:], delimPkt)
	}
	if i < 0 {
		t.Fatalf("no delim: %q", out)
	}
	r := newPktReader(strings.NewReader(out[i+4:]))
	total := 0
	for {
		kind, b, err := r.next(maxPktData)
		if err != nil {
			return total
		}
		if kind == pktFlush {
			t.Fatal("stream was terminated with a flush-pkt")
		}
		total += len(b)
	}
}

// TestGetCancelDuringSecondPacket: the channel ends while the second packet is being read in small chunks. The first
// packet is held back until the second is complete, so no object byte may reach the agent, and the stream is not
// terminated.
func TestGetCancelDuringSecondPacket(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 5000) // 80000 bytes
	size := int64(len(data))
	oid := oidOf(data)
	for name, failed := range map[string]bool{"body fails": true, "body ignores the cancel": false} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f := newFake()
			f.store(oid, data)
			f.getHook = func(string) (io.ReadCloser, error) {
				// cancel in the middle of the second packet
				return &chunkBody{data: data, chunk: 1000, cancelAt: maxPktData + 5000, cancel: cancel, failed: failed}, nil
			}
			var out strings.Builder
			in := cliHello + batchReq(stdArgs, oid+" "+itoa(size)) + getReq(oid, size) + quitReq
			err := Serve(ctx, strings.NewReader(in), &out, Config{Operation: Download, Backend: f})
			if err == nil {
				t.Fatal("serve succeeded after the channel ended")
			}
			if n := objectBytes(t, out.String()); n != 0 {
				t.Fatalf("%d object bytes reached the agent after the cancel", n)
			}
		})
	}
}

// TestGetCancelBeforeFinalPacket: the whole object is read and verified, then the channel ends; the held last packet
// and the closing flush-pkt are not sent.
func TestGetCancelBeforeFinalPacket(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 100) // one packet
	size := int64(len(data))
	oid := oidOf(data)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newFake()
	f.store(oid, data)
	f.getHook = func(string) (io.ReadCloser, error) {
		return &chunkBody{data: data, chunk: 100, cancelAt: len(data), cancel: cancel}, nil
	}
	var out strings.Builder
	in := cliHello + batchReq(stdArgs, oid+" "+itoa(size)) + getReq(oid, size) + quitReq
	if err := Serve(ctx, strings.NewReader(in), &out, Config{Operation: Download, Backend: f}); err == nil {
		t.Fatal("serve succeeded after the channel ended")
	}
	if n := objectBytes(t, out.String()); n != 0 {
		t.Fatalf("%d object bytes sent after the cancel", n)
	}
}
