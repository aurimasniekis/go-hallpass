package lfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

func oidOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fakeBackend is an in-memory (or directory-backed, so that several processes share it) Backend.
type fakeBackend struct {
	mu   sync.Mutex
	dir  string
	objs map[string][]byte

	batches  []BatchRequest
	verified []string
	// hooks
	batchErr   error
	getHook    func(oid string) (io.ReadCloser, error)
	putErr     error
	putReadAll bool // consume the body before returning
	verifyErr  error
	putCalls   int
	getCalls   int
	// refuseUpload, when set, refuses every object of an upload batch that is not stored.
	refuseUpload error
}

func newFake() *fakeBackend { return &fakeBackend{objs: map[string][]byte{}, putReadAll: true} }

func (f *fakeBackend) load(oid string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dir != "" {
		b, err := os.ReadFile(filepath.Join(f.dir, oid))
		return b, err == nil
	}
	b, ok := f.objs[oid]
	return b, ok
}

func (f *fakeBackend) store(oid string, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dir != "" {
		_ = os.WriteFile(filepath.Join(f.dir, oid), b, 0o600)
		return
	}
	f.objs[oid] = b
}

func (f *fakeBackend) Batch(_ context.Context, req BatchRequest) ([]BatchResult, error) {
	f.mu.Lock()
	f.batches = append(f.batches, req)
	f.mu.Unlock()
	if f.batchErr != nil {
		return nil, f.batchErr
	}
	var out []BatchResult
	for _, o := range req.Objects {
		_, have := f.load(o.OID)
		switch {
		case req.Operation == Download && have:
			out = append(out, BatchResult{OID: o.OID, Action: ActionDownload})
		case req.Operation == Download:
			out = append(out, BatchResult{OID: o.OID, Action: ActionNoop, Err: NewStatusError(404, "not found")})
		case have:
			out = append(out, BatchResult{OID: o.OID, Action: ActionNoop})
		case f.refuseUpload != nil:
			out = append(out, BatchResult{OID: o.OID, Action: ActionNoop, Err: f.refuseUpload})
		default:
			out = append(out, BatchResult{OID: o.OID, Action: ActionUpload})
		}
	}
	return out, nil
}

func (f *fakeBackend) Get(_ context.Context, oid string, size int64) (io.ReadCloser, error) {
	f.mu.Lock()
	f.getCalls++
	f.mu.Unlock()
	if f.getHook != nil {
		return f.getHook(oid)
	}
	b, ok := f.load(oid)
	if !ok {
		return nil, NewStatusError(404, "not found")
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (f *fakeBackend) Put(_ context.Context, oid string, size int64, body io.Reader) error {
	f.mu.Lock()
	f.putCalls++
	f.mu.Unlock()
	if f.putErr != nil {
		return f.putErr
	}
	if !f.putReadAll {
		return nil
	}
	b, err := io.ReadAll(body)
	if err != nil {
		return fmt.Errorf("upload failed: %w", err)
	}
	f.store(oid, b)
	return nil
}

func (f *fakeBackend) Verify(_ context.Context, oid string, size int64) error {
	f.mu.Lock()
	f.verified = append(f.verified, oid)
	f.mu.Unlock()
	return f.verifyErr
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func pkt(s string) string  { return fmt.Sprintf("%04x%s", len(s)+4, s) }
func pktl(s string) string { return pkt(s + "\n") }

const (
	flushPkt = "0000"
	delimPkt = "0001"
)

func lines(ss ...string) string {
	var sb strings.Builder
	for _, s := range ss {
		sb.WriteString(pktl(s))
	}
	return sb.String()
}
