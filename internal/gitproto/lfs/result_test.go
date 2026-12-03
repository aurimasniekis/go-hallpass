package lfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// errReader yields data, then fails with err.
type errReader struct {
	data []byte
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

// failWriter accepts n bytes, then fails.
type failWriter struct{ n int }

func (w *failWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		k := w.n
		w.n = 0
		return k, errors.New("agent gone")
	}
	w.n -= len(p)
	return len(p), nil
}

// A get-object stream that fails after its 200 header is recorded by who failed: the host side by its status
// (504 timeout, other errors host_error), the agent's side or an ended session as aborted (T4: the result class must
// not blame the host for the agent).
func TestGetStreamFailureResults(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), 1<<14) // 256 KiB: several packets and buffer flushes
	oid := oidOf(data)
	size := int64(len(data))
	half := data[:len(data)/2]
	for _, c := range []struct {
		name   string
		err    error
		writer io.Writer
		cancel bool
		want   string
	}{
		{name: "host timeout", err: NewStatusError(504, "the LFS storage made no progress"), want: ResultTimeout},
		{name: "host failure", err: NewStatusError(502, "storage failed"), want: ResultHostError},
		{name: "opaque failure", err: errors.New("connection reset"), want: ResultHostError},
		{name: "agent gone", err: io.EOF, writer: &failWriter{n: 100 << 10}, want: ResultAborted},
		{name: "session ended", err: errors.New("context canceled"), cancel: true, want: ResultAborted},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			f.store(oid, data)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			f.getHook = func(string) (io.ReadCloser, error) {
				if c.writer != nil {
					return io.NopCloser(bytes.NewReader(data)), nil
				}
				if c.cancel {
					cancel()
				}
				return io.NopCloser(&errReader{data: append([]byte(nil), half...), err: c.err}), nil
			}
			var ev []ObjectEvent
			cfg := Config{Operation: Download, Backend: f, OnObject: func(e ObjectEvent) { ev = append(ev, e) }}
			var w io.Writer = &strings.Builder{}
			if c.writer != nil {
				w = c.writer
			}
			in := cliHello + batchReq(stdArgs, oid+" "+itoa(size)) + getReq(oid, size) + quitReq
			// Serve checks the context only between commands; the cancel happens inside the get.
			err := Serve(ctx, strings.NewReader(in), w, cfg)
			if err == nil {
				t.Fatal("a broken stream ended the session normally")
			}
			if len(ev) != 1 || ev[0].Result != c.want || ev[0].Status != 200 || ev[0].Command != "get-object" {
				t.Fatalf("events %+v, want result %s", ev, c.want)
			}
		})
	}
}

// Backend statuses map to result classes: 413 is a limit, 504 a timeout.
func TestBackendStatusResults(t *testing.T) {
	data := []byte("hello")
	oid := oidOf(data)
	for code, want := range map[int]string{413: ResultLimit, 504: ResultTimeout, 503: ResultHostError, 403: ResultRefused} {
		f := newFake()
		f.putErr = NewStatusError(code, "x")
		var ev []ObjectEvent
		out, err := run(t, Upload, f, cliHello+batchReq(stdArgs, oid+" 5")+putReq(oid, 5, data, 5)+quitReq, func(c *Config) {
			c.OnObject = func(e ObjectEvent) { ev = append(ev, e) }
		})
		if err != nil || !strings.Contains(out, "status "+itoa(int64(code))) {
			t.Fatalf("%d: %v %q", code, err, out)
		}
		if len(ev) != 1 || ev[0].Result != want || ev[0].Status != code {
			t.Fatalf("%d: events %+v", code, ev)
		}
	}
}

// An upload whose data stream ends or fails inside the object is recorded as aborted with no status (none can be
// sent), and nothing is stored.
func TestPutStreamFailureIsAborted(t *testing.T) {
	data := bytes.Repeat([]byte("x"), 100000)
	oid := oidOf(data)
	f := newFake()
	var ev []ObjectEvent
	in := cliHello + batchReq(stdArgs, oid+" 100000") + pktl("put-object "+oid) + lines("size=100000") + delimPkt + dataPkts(data[:40000], 20000)
	_, err := run(t, Upload, f, in, func(c *Config) { c.OnObject = func(e ObjectEvent) { ev = append(ev, e) } })
	if err == nil {
		t.Fatal("a truncated upload ended the session normally")
	}
	if len(ev) != 1 || ev[0].Result != ResultAborted || ev[0].Status != 0 || ev[0].Bytes != 40000 {
		t.Fatalf("events %+v", ev)
	}
	if _, ok := f.load(oid); ok {
		t.Fatal("a truncated upload was stored")
	}
}

// Object events carry the command's duration.
func TestObjectEventDuration(t *testing.T) {
	data := []byte("hello")
	oid := oidOf(data)
	f := newFake()
	f.store(oid, data)
	f.getHook = func(string) (io.ReadCloser, error) {
		time.Sleep(30 * time.Millisecond)
		return io.NopCloser(bytes.NewReader(data)), nil
	}
	var ev []ObjectEvent
	if _, err := run(t, Download, f, cliHello+batchReq(stdArgs, oid+" 5")+getReq(oid, 5)+quitReq, func(c *Config) {
		c.OnObject = func(e ObjectEvent) { ev = append(ev, e) }
	}); err != nil {
		t.Fatal(err)
	}
	if len(ev) != 1 || ev[0].Result != ResultOK || ev[0].Duration < 30*time.Millisecond || ev[0].Duration > 10*time.Second {
		t.Fatalf("events %+v", ev)
	}
}
