package lfs

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

// FuzzReadRequest feeds arbitrary bytes to the packet and request parsers: no panic, bounded work, and every
// error either io.EOF or a protocol error.
func FuzzReadRequest(f *testing.F) {
	oid := oidOf([]byte("a"))
	for _, s := range []string{
		"", "0000", "0001", "0009quit\n0000", pktl("batch") + lines(stdArgs...) + delimPkt + lines(oid+" 1") + flushPkt,
		pktl("get-object "+oid) + lines("size=1") + flushPkt, "fff0", "0004", "0002", "zzzz", pkt("a\x00b"),
		putReq(oid, 1, []byte("a"), 1),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		p := newPktReader(strings.NewReader(string(in)))
		for i := 0; i < 1000; i++ {
			req, err := readRequest(p)
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, ErrProtocol) {
					t.Fatalf("unexpected error type: %v", err)
				}
				return
			}
			if len(req.args) > maxArgLines || len(req.name) > maxCommandName || !isToken(req.name) {
				t.Fatalf("limits violated: %+v", req)
			}
			if _, err := parseArgs(req.args); err != nil {
				var se *StatusError
				if !errors.As(err, &se) {
					t.Fatalf("parseArgs error type: %v", err)
				}
			}
			if req.end == pktDelim {
				if err := p.drain(1 << 20); err != nil {
					return
				}
			}
		}
	})
}

// FuzzParseBatch feeds arbitrary arguments and object lines to the batch parser and checks its guarantees.
func FuzzParseBatch(f *testing.F) {
	oid := oidOf([]byte("a"))
	f.Add("transfer=ssh\nhash-algo=sha256\nrefname=refs/heads/main", oid+" 5\n"+oidOf([]byte("b"))+" 0 id=1")
	f.Add("transfer=basic", "")
	f.Add("", oid+" -1")
	f.Add("transfer=ssh\nhash-algo=sha256", strings.ToUpper(oid)+" 1")
	lim := batchLimits{maxObjects: 4, maxObjectBytes: 1 << 20}
	f.Fuzz(func(t *testing.T, args, objs string) {
		var a, o []string
		if args != "" {
			a = strings.Split(args, "\n")
		}
		if objs != "" {
			o = strings.Split(objs, "\n")
		}
		ref, got, err := parseBatch(a, o, lim)
		if err != nil {
			var se *StatusError
			if !errors.As(err, &se) || se.Code < 400 || se.Code > 499 {
				t.Fatalf("error type/code: %v", err)
			}
			return
		}
		m, perr := parseArgs(a)
		if perr != nil || m["transfer"] != "ssh" || m["hash-algo"] != "sha256" || m["refname"] != ref {
			t.Fatalf("accepted bad arguments %q", a)
		}
		if len(got) > lim.maxObjects {
			t.Fatal("too many objects")
		}
		seen := map[string]bool{}
		for _, ob := range got {
			if !validOID(ob.OID) || ob.Size < 0 || ob.Size > lim.maxObjectBytes || seen[ob.OID] {
				t.Fatalf("bad object %+v", ob)
			}
			seen[ob.OID] = true
		}
	})
}

// FuzzServe runs whole sessions on arbitrary client bytes against the fake backend: no panic, no hang, no
// output beyond what the protocol allows, and locking is never advertised.
func FuzzServe(f *testing.F) {
	data := []byte("seed object")
	oid := oidOf(data)
	f.Add(cliHello+batchReq(stdArgs, oid+" 11")+putReq(oid, 11, data, 4)+verifyReq(oid, 11)+quitReq, true)
	f.Add(cliHello+batchReq(stdArgs, oid+" 11")+getReq(oid, 11)+quitReq, false)
	f.Add(cliHello+pktl("list-lock")+flushPkt+quitReq, false)
	f.Fuzz(func(t *testing.T, in string, upload bool) {
		be := newFake()
		be.store(oid, data)
		op := Download
		if upload {
			op = Upload
		}
		var out strings.Builder
		_ = Serve(context.Background(), strings.NewReader(in), &out, Config{Operation: op, Backend: be, MaxObjectBytes: 1 << 16, MaxBatchObjects: 8})
		if strings.Contains(out.String(), "locking") {
			t.Fatal("locking advertised")
		}
		if !strings.HasPrefix(out.String(), srvHello) {
			t.Fatalf("no capability advertisement: %q", out.String())
		}
	})
}
