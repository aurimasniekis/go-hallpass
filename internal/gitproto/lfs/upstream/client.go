package upstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/clock"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
)

// Defaults of Options.
const (
	DefaultRequestTimeout = 60 * time.Second
	DefaultIdleTimeout    = 60 * time.Second

	userAgent = "hallpass-lfs"
)

// Options configure a Client. A Client serves one channel: one repository, one operation.
type Options struct {
	// Runner runs git-lfs-authenticate on the git host (the profile's SSH connection).
	Runner Runner
	// Path is the validated forward path of the repository on the host (gitproto.Target.Forward).
	Path string
	// Operation is the channel's operation; it is the only operation sent upstream.
	Operation lfs.Operation
	// Guard is the public-only egress policy for LFS hosts (git.lfs.allow_cidrs, allow_special_cidrs). Required.
	Guard *egress.Guard
	// Hosts restricts the LFS host names (the git remote's lfs.hosts: exact names or "*.domain"); empty allows any.
	Hosts []string
	// RootCAs verifies the hosts' certificates (nil: the system roots).
	RootCAs *x509.CertPool
	// RequestTimeout bounds git-lfs-authenticate, batch and verify calls (default DefaultRequestTimeout).
	RequestTimeout time.Duration
	// IdleTimeout ends a transfer whose storage side makes no progress for this long (default DefaultIdleTimeout).
	IdleTimeout time.Duration
	// Clock decides token and action expiry (default the system clock).
	Clock clock.Clock
	// DialPort overrides the TCP port dialed for https URLs (tests only; URLs must still name port 443).
	DialPort int
}

// Client is an lfs.Backend for one channel. It is safe for use by one session (the lfs server calls it
// sequentially); its state is also guarded for concurrent use.
type Client struct {
	o         Options
	policy    atomic.Pointer[urlPolicy] // lfs.hosts; SetHosts replaces it
	transport *http.Transport
	http      *http.Client

	mu   sync.Mutex
	tok  *target
	ref  string
	objs map[string]*entry
}

var _ lfs.Backend = (*Client)(nil)

// New returns a Client. Call Close when the channel ends.
func New(o Options) (*Client, error) {
	if o.Runner == nil || o.Guard == nil {
		return nil, errors.New("lfs upstream: runner and egress guard are required")
	}
	if o.Operation != lfs.Download && o.Operation != lfs.Upload {
		return nil, fmt.Errorf("lfs upstream: invalid operation %q", o.Operation)
	}
	trimmed := strings.TrimPrefix(o.Path, "/")
	if t, err := gitproto.SplitPath("remote/" + trimmed); err != nil || t.Forward != trimmed {
		return nil, errors.New("lfs upstream: invalid repository path")
	}
	if o.RequestTimeout < 0 || o.IdleTimeout < 0 || o.DialPort < 0 || o.DialPort > 65535 {
		return nil, errors.New("lfs upstream: invalid option")
	}
	if o.RequestTimeout == 0 {
		o.RequestTimeout = DefaultRequestTimeout
	}
	if o.IdleTimeout == 0 {
		o.IdleTimeout = DefaultIdleTimeout
	}
	if o.Clock == nil {
		o.Clock = clock.System{}
	}
	if o.DialPort == 0 {
		o.DialPort = 443
	}
	p, err := newURLPolicy(o.Hosts)
	if err != nil {
		return nil, err
	}
	c := &Client{o: o, objs: map[string]*entry{}}
	c.policy.Store(&p)
	c.transport = &http.Transport{
		// Never an environment proxy: LFS hosts are dialed directly, through the egress policy.
		Proxy:                  nil,
		DialContext:            c.dial,
		TLSClientConfig:        &tls.Config{RootCAs: o.RootCAs, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:      true,
		DisableCompression:     true,
		MaxIdleConnsPerHost:    4,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    15 * time.Second,
		ResponseHeaderTimeout:  o.RequestTimeout,
		ExpectContinueTimeout:  time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	c.http = &http.Client{Transport: c.transport, CheckRedirect: c.checkRedirect}
	return c, nil
}

// pol returns the current URL policy.
func (c *Client) pol() urlPolicy { return *c.policy.Load() }

// SetHosts replaces the LFS host list (the git remote's lfs.hosts) for the requests that follow: a request already
// in flight keeps the list it was checked with. It fails, changing nothing, on an invalid pattern.
func (c *Client) SetHosts(hosts []string) error {
	p, err := newURLPolicy(hosts)
	if err != nil {
		return err
	}
	c.policy.Store(&p)
	return nil
}

// Close releases idle connections.
func (c *Client) Close() { c.transport.CloseIdleConnections() }

// dial connects to an LFS host through the egress guard, which resolves the name, checks every address and dials
// the checked one (the check is on the dialed IP: DNS rebinding cannot move the connection).
func (c *Client) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port != "443" || !validHostname(host) || !c.pol().allowed(host) {
		return nil, fail(502, nil, "%s", errBadURL)
	}
	conn, err := c.o.Guard.Dial(ctx, host, c.o.DialPort)
	if errors.Is(err, egress.ErrDenied) {
		return nil, fail(403, err, "LFS host %s is not permitted by the gateway's egress policy", host)
	}
	return conn, err
}

type bindingKey struct{}

// binding is the host a request's host-issued headers belong to.
type binding struct {
	host string
	keys []string
}

// checkRedirect refuses any redirect of a PUT and follows at most maxRedirects redirects whose targets pass the URL policy (the dial applies the
// egress guard). On any change of host the host-issued headers, Authorization and Cookie are removed; Referer
// (the previous, possibly signed, URL) is never sent.
func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return fail(502, nil, "the LFS host redirected too often")
	}
	// An upload is never redirected: Go would turn a 301/302/303 into a body-less GET (so a size 0 Put would
	// "succeed" with nothing stored) and cannot replay a streamed body for a 307/308.
	if last := via[len(via)-1]; last.Method == http.MethodPut {
		return fail(502, nil, "the LFS host redirected an upload")
	}
	req.Header.Del("Referer")
	host, err := c.pol().check(req.URL)
	if err != nil {
		return err
	}
	b, _ := req.Context().Value(bindingKey{}).(binding)
	if host != b.host {
		for _, k := range b.keys {
			req.Header.Del(k)
		}
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
	}
	return nil
}

// send makes one request to u (a URL of t's host) with t's host-issued headers.
func (c *Client) send(ctx context.Context, method string, t *target, u *url.URL, body io.Reader, length int64,
	set func(http.Header)) (*http.Response, error) {
	if _, err := c.pol().check(u); err != nil {
		return nil, err
	}
	if !strings.EqualFold(u.Hostname(), t.host) {
		return nil, fail(502, nil, "%s", errBadURL)
	}
	keys := make([]string, 0, len(t.header))
	for k := range t.header {
		keys = append(keys, k)
	}
	ctx = context.WithValue(ctx, bindingKey{}, binding{host: t.host, keys: keys})
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, fail(502, nil, "%s", errBadURL)
	}
	if body != nil {
		req.ContentLength = length
	}
	req.Header = t.header.Clone()
	if set != nil {
		set(req.Header)
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.http.Do(req)
	if err == nil && ctx.Err() != nil {
		// The channel ended (or the request timed out) while the response arrived: nothing of it is forwarded.
		_ = resp.Body.Close()
		err = ctx.Err()
	}
	if err != nil {
		var ue *upstreamError
		if errors.As(err, &ue) {
			return nil, ue
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, fail(504, err, "LFS host %s did not answer in time", t.host)
		}
		return nil, fail(502, err, "could not reach LFS host %s", t.host)
	}
	return resp, nil
}

// discard reads a bounded part of the body (so the connection can be reused) and closes it.
func discard(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxSmallResponse))
	_ = resp.Body.Close()
}

// readBounded reads at most limit bytes and fails when there are more.
func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("response too large")
	}
	return b, nil
}

// hostStatus maps an HTTP status of the git host's LFS API to a fixed message.
func hostStatus(what string, code int) error {
	switch {
	case code == 401 || code == 403:
		return fail(403, nil, "the git host refused the LFS %s request", what)
	case code == 404:
		return fail(404, nil, "the git host has no LFS endpoint for this repository or object")
	case code == 413 || code == 422 || code == 429 || code == 507:
		return fail(code, nil, "the git host refused the LFS %s request (status %d)", what, code)
	case code >= 500 && code <= 599:
		return fail(502, nil, "the git host's LFS %s request failed (status %d)", what, code)
	default:
		return fail(502, nil, "the git host answered the LFS %s request with status %d", what, code)
	}
}

// storageStatus maps an HTTP status of a storage request to a fixed message.
func storageStatus(code int) error {
	switch {
	case code == 401 || code == 403:
		return fail(403, nil, "storage refused the request (status %d)", code)
	case code == 404:
		return fail(404, nil, "object not found in storage")
	case code >= 500 && code <= 599:
		return fail(502, nil, "storage failed (status %d)", code)
	default:
		return fail(502, nil, "storage answered status %d", code)
	}
}

// --- batch ---

// Batch implements lfs.Backend.
func (c *Client) Batch(ctx context.Context, req lfs.BatchRequest) ([]lfs.BatchResult, error) {
	if req.Operation != c.o.Operation {
		return nil, fail(403, nil, "the batch operation does not match the session")
	}
	c.mu.Lock()
	c.ref = req.Ref
	c.mu.Unlock()
	entries, err := c.batch(ctx, req.Ref, req.Objects)
	if err != nil {
		return nil, err
	}
	act := lfs.ActionDownload
	if c.o.Operation == lfs.Upload {
		act = lfs.ActionUpload
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]lfs.BatchResult, 0, len(req.Objects))
	for _, o := range req.Objects {
		e := entries[o.OID]
		r := lfs.BatchResult{OID: o.OID, Action: lfs.ActionNoop}
		switch {
		case e.err != nil:
			r.Err = e.err
			delete(c.objs, o.OID)
		case e.action != nil:
			r.Action = act
			c.objs[o.OID] = e
		default:
			delete(c.objs, o.OID)
		}
		out = append(out, r)
	}
	return out, nil
}

// batch calls the host's batch API, renewing the token first when it is about to expire and once after a 401/403.
func (c *Client) batch(ctx context.Context, ref string, objs []lfs.Object) (map[string]*entry, error) {
	reqObjs := make([]objectJSON, len(objs))
	for i, o := range objs {
		reqObjs[i] = objectJSON{OID: o.OID, Size: o.Size}
	}
	body, err := json.Marshal(batchRequestJSON{Operation: string(c.o.Operation), Transfers: []string{"basic"},
		Ref: batchRef(ref), Objects: reqObjs, HashAlgo: "sha256"})
	if err != nil {
		return nil, err
	}
	tok, err := c.token(ctx, false)
	if err != nil {
		return nil, err
	}
	renewed := false
	for {
		data, code, err := c.batchOnce(ctx, tok, body)
		if err != nil {
			return nil, err
		}
		if (code == 401 || code == 403) && !renewed {
			renewed = true
			if tok, err = c.token(ctx, true); err != nil {
				return nil, err
			}
			continue
		}
		if code != http.StatusOK {
			return nil, hostStatus("batch", code)
		}
		return parseBatchResponse(data, c.o.Operation, objs, c.pol(), c.o.Clock.Now())
	}
}

func (c *Client) batchOnce(ctx context.Context, tok *target, body []byte) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, c.o.RequestTimeout)
	defer cancel()
	resp, err := c.send(ctx, http.MethodPost, tok, tok.url.JoinPath("objects", "batch"), bytes.NewReader(body),
		int64(len(body)), func(h http.Header) {
			h.Set("Accept", mediaType)
			h.Set("Content-Type", mediaType)
		})
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		discard(resp)
		return nil, resp.StatusCode, nil
	}
	defer resp.Body.Close()
	data, err := readBounded(resp.Body, maxBatchResponse)
	if err != nil {
		return nil, 0, fail(502, err, "could not read the git host's LFS batch response")
	}
	return data, resp.StatusCode, nil
}

// rebatch repeats the batch for one known OID (an action about to expire, or refused by storage) and stores the
// new entry. The result's action is nil when an upload batch answers that the host already has the object.
func (c *Client) rebatch(ctx context.Context, oid string) (*entry, error) {
	c.mu.Lock()
	old, ref := c.objs[oid], c.ref
	c.mu.Unlock()
	if old == nil {
		return nil, fail(404, nil, "object was not offered by a batch in this session")
	}
	entries, err := c.batch(ctx, ref, []lfs.Object{{OID: oid, Size: old.size}})
	if err != nil {
		return nil, err
	}
	e := entries[oid]
	c.mu.Lock()
	defer c.mu.Unlock()
	if e.err != nil {
		delete(c.objs, oid)
		return nil, e.err
	}
	if e.action == nil {
		e.present = true
	}
	e.putOK = old.putOK
	c.objs[oid] = e
	return e, nil
}

// StorageHost returns the validated host name of the stored download or upload action of oid ("" when there is
// none), so the caller can record where an object went (never the URL: it may be signed). A host that lfs.hosts
// refused is named by RefusedHost of the object's error instead.
func (c *Client) StorageHost(oid string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.objs[oid]; e != nil && e.action != nil {
		return e.action.host
	}
	return ""
}

func (c *Client) lookup(oid string, size int64) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.objs[oid]
	if e == nil || e.size != size {
		return nil
	}
	return e
}

// --- transfers ---

// watchdog cancels a transfer that makes no progress for d.
type watchdog struct {
	d     time.Duration
	t     *time.Timer
	fired atomic.Bool
}

func newWatchdog(d time.Duration, cancel context.CancelFunc) *watchdog {
	w := &watchdog{d: d}
	w.t = time.AfterFunc(d, func() {
		w.fired.Store(true)
		cancel()
	})
	w.t.Stop()
	return w
}

func (w *watchdog) start() { w.t.Reset(w.d) }
func (w *watchdog) stop()  { w.t.Stop() }

// failure returns err, or an idle-timeout error when the watchdog ended the transfer.
func (w *watchdog) failure(err error) error {
	if w.fired.Load() {
		return fail(504, err, "the LFS transfer made no progress for %s", w.d)
	}
	return err
}

// Get implements lfs.Backend: it streams the stored download action's body, checking its size and SHA-256.
func (c *Client) Get(ctx context.Context, oid string, size int64) (io.ReadCloser, error) {
	if c.o.Operation != lfs.Download {
		return nil, fail(403, nil, "get-object is not allowed in an upload session")
	}
	e := c.lookup(oid, size)
	if e == nil || e.action == nil {
		return nil, fail(404, nil, "object was not offered for download by a batch in this session")
	}
	retried := false
	if e.action.expiring(c.o.Clock.Now()) {
		var err error
		if e, err = c.rebatch(ctx, oid); err != nil {
			return nil, err
		}
		retried = true
	}
	for {
		tctx, cancel := context.WithCancel(ctx)
		wd := newWatchdog(c.o.IdleTimeout, cancel)
		wd.start()
		resp, err := c.send(tctx, http.MethodGet, e.action, e.action.url, nil, 0, nil)
		wd.stop()
		if err != nil {
			cancel()
			return nil, wd.failure(err)
		}
		if resp.StatusCode == http.StatusForbidden && !retried {
			discard(resp)
			cancel()
			retried = true
			if e, err = c.rebatch(ctx, oid); err != nil {
				return nil, err
			}
			continue
		}
		bad := error(nil)
		switch {
		case resp.StatusCode != http.StatusOK:
			bad = storageStatus(resp.StatusCode)
		case resp.ContentLength >= 0 && resp.ContentLength != size:
			bad = fail(502, lfs.ErrMismatch, "storage announced another size for the object")
		case resp.Header.Get("Content-Encoding") != "" && !strings.EqualFold(resp.Header.Get("Content-Encoding"), "identity"):
			bad = fail(502, nil, "storage sent an encoded object")
		}
		if bad != nil {
			discard(resp)
			cancel()
			return nil, bad
		}
		return &getBody{ctx: tctx, body: resp.Body, cancel: cancel, wd: wd, oid: oid, size: size, h: sha256.New()}, nil
	}
}

// getBody streams a download, failing with an error wrapping lfs.ErrMismatch when the body is longer or shorter
// than the object or has another SHA-256.
type getBody struct {
	ctx    context.Context // ends with the channel or the idle watchdog; nothing is delivered after it
	body   io.ReadCloser
	cancel context.CancelFunc
	wd     *watchdog
	oid    string
	size   int64
	n      int64
	h      hash.Hash
	err    error
}

func (g *getBody) Read(p []byte) (int, error) {
	if g.err != nil {
		return 0, g.err
	}
	if cerr := g.ctx.Err(); cerr != nil {
		g.err = g.wd.failure(fail(502, cerr, "the transfer from storage was cancelled"))
		return 0, g.err
	}
	g.wd.start()
	n, err := g.body.Read(p)
	g.wd.stop()
	if cerr := g.ctx.Err(); cerr != nil {
		// Cancelled during the read: the bytes (and an EOF) that raced the cancel are dropped.
		g.err = g.wd.failure(fail(502, cerr, "the transfer from storage was cancelled"))
		return 0, g.err
	}
	if int64(n) > g.size-g.n {
		g.err = fail(502, lfs.ErrMismatch, "storage sent more data than the object's size")
		return 0, g.err
	}
	g.h.Write(p[:n])
	g.n += int64(n)
	switch {
	case errors.Is(err, io.EOF):
		if g.n != g.size || hex.EncodeToString(g.h.Sum(nil)) != g.oid {
			g.err = fail(502, lfs.ErrMismatch, "storage sent an object that does not match its size or oid")
			return n, g.err
		}
		g.err = io.EOF
		return n, io.EOF
	case err != nil:
		g.err = g.wd.failure(fail(502, err, "the transfer from storage failed"))
		return n, g.err
	}
	return n, nil
}

func (g *getBody) Close() error {
	g.wd.stop()
	g.cancel()
	return g.body.Close()
}

// errDetached is returned to a transport that reads an upload body after Put has returned.
var errDetached = errors.New("upload body detached")

// putBody passes the agent's data to the upload request, checking its size and SHA-256. Like the lfs server's
// reader it holds back the last byte until the source has ended and matched, so a body that is too long, too short or
// has another digest fails before the storage request can complete. Once Put returns it is detached, so the
// transport (which may still hold it in another goroutine) never reads the session's stream again.
type putBody struct {
	mu       sync.Mutex
	r        io.Reader
	wd       *watchdog
	oid      string
	size     int64
	n        int64
	h        hash.Hash
	buf      []byte
	pending  []byte
	held     bool
	heldB    byte
	eof      bool
	err      error
	detached bool
}

func newPutBody(r io.Reader, wd *watchdog, oid string, size int64) *putBody {
	return &putBody{r: r, wd: wd, oid: oid, size: size, h: sha256.New(), buf: make([]byte, 32<<10)}
}

func (b *putBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.detached:
		return 0, errDetached
	case len(b.pending) > 0:
		n := copy(p, b.pending)
		b.pending = b.pending[n:]
		return n, nil
	case b.err != nil:
		return 0, b.err
	case b.eof:
		return 0, io.EOF
	case len(p) == 0:
		return 0, nil
	}
	// Time spent waiting for the agent is not storage idle time.
	b.wd.stop()
	defer b.wd.start()
	for {
		off := 0
		if b.held {
			b.buf[0], off = b.heldB, 1
		}
		n, err := b.r.Read(b.buf[off:])
		if int64(n) > b.size-b.n {
			b.err = lfs.ErrMismatch
			return 0, b.err
		}
		b.h.Write(b.buf[off : off+n])
		b.n += int64(n)
		k := off + n
		if errors.Is(err, io.EOF) {
			if b.n != b.size || hex.EncodeToString(b.h.Sum(nil)) != b.oid {
				b.err = lfs.ErrMismatch
				return 0, b.err
			}
			b.eof, b.held = true, false
			if k == 0 {
				return 0, io.EOF
			}
			b.pending = b.buf[:k]
			break
		}
		if err != nil {
			b.err = err
			return 0, err
		}
		if k <= 1 {
			b.held, b.heldB = k == 1, b.buf[0]
			continue
		}
		b.pending, b.heldB, b.held = b.buf[:k-1], b.buf[k-1], true
		break
	}
	n := copy(p, b.pending)
	b.pending = b.pending[n:]
	return n, nil
}

// detach stops further reads and returns how much was read, whether the whole body was read and matched, and the
// body's error.
func (b *putBody) detach() (n int64, complete bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.detached = true
	b.wd.stop()
	return b.n, b.eof && b.err == nil, b.err
}

// Put implements lfs.Backend: it streams body to the stored upload action with a Content-Length, hashing it. A body
// that fails (the lfs server fails it before the last byte on a mismatch) fails the storage request.
func (c *Client) Put(ctx context.Context, oid string, size int64, body io.Reader) error {
	if c.o.Operation != lfs.Upload {
		return fail(403, nil, "put-object is not allowed in a download session")
	}
	e := c.lookup(oid, size)
	if e == nil || (e.action == nil && !e.present) {
		return fail(404, nil, "object was not offered for upload by a batch in this session")
	}
	retried := false
	if e.action != nil && e.action.expiring(c.o.Clock.Now()) {
		var err error
		if e, err = c.rebatch(ctx, oid); err != nil {
			return err
		}
		retried = true
	}
	for {
		if e.action == nil {
			// The host already has the object; the body is still consumed (and checked by the caller).
			if _, err := io.Copy(io.Discard, body); err != nil {
				return fail(502, err, "reading the object failed")
			}
			return nil
		}
		code, n, err := c.putOnce(ctx, e.action, oid, size, body)
		if err != nil {
			return err
		}
		if code == http.StatusForbidden && !retried && n == 0 {
			retried = true
			if e, err = c.rebatch(ctx, oid); err != nil {
				return err
			}
			continue
		}
		if code < 200 || code > 299 {
			return storageStatus(code)
		}
		c.mu.Lock()
		e.putOK = true
		c.mu.Unlock()
		return nil
	}
}

// putOnce makes one upload request. It returns the status, the number of body bytes read and an error for a failed
// request or body.
func (c *Client) putOnce(ctx context.Context, a *target, oid string, size int64, body io.Reader) (int, int64, error) {
	tctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wd := newWatchdog(c.o.IdleTimeout, cancel)
	pb := newPutBody(body, wd, oid, size)
	var rb io.Reader = pb
	if size == 0 {
		rb = http.NoBody
	}
	wd.start()
	resp, err := c.send(tctx, http.MethodPut, a, a.url, rb, size, func(h http.Header) {
		if h.Get("Content-Type") == "" {
			h.Set("Content-Type", "application/octet-stream")
		}
		if size > 0 {
			h.Set("Expect", "100-continue")
		}
	})
	if err == nil {
		discard(resp)
	}
	cancel()
	n, complete, berr := pb.detach()
	switch {
	case berr != nil:
		return 0, n, fail(502, berr, "reading the object failed")
	case err != nil:
		return 0, n, wd.failure(err)
	case resp.StatusCode >= 200 && resp.StatusCode <= 299 && size > 0 && !complete:
		return 0, n, fail(502, lfs.ErrMismatch, "the uploaded data does not match the object's size or oid")
	}
	return resp.StatusCode, n, nil
}

// Verify implements lfs.Backend: it calls the stored verify action, if the host gave one, after a matching Put.
func (c *Client) Verify(ctx context.Context, oid string, size int64) error {
	if c.o.Operation != lfs.Upload {
		return fail(403, nil, "verify-object is not allowed in a download session")
	}
	e := c.lookup(oid, size)
	if e == nil || (!e.putOK && !e.present) {
		return fail(409, nil, "object was not uploaded in this session")
	}
	if e.present || e.verify == nil {
		return nil
	}
	retried := false
	if e.verify.expiring(c.o.Clock.Now()) {
		var err error
		if e, err = c.rebatch(ctx, oid); err != nil {
			return err
		}
		retried = true
	}
	body, err := json.Marshal(objectJSON{OID: oid, Size: size})
	if err != nil {
		return err
	}
	for {
		if e.present || e.verify == nil {
			return nil
		}
		code, err := c.verifyOnce(ctx, e.verify, body)
		if err != nil {
			return err
		}
		if (code == 401 || code == 403) && !retried {
			retried = true
			if _, err := c.token(ctx, true); err != nil {
				return err
			}
			if e, err = c.rebatch(ctx, oid); err != nil {
				return err
			}
			continue
		}
		if code < 200 || code > 299 {
			return hostStatus("verify", code)
		}
		return nil
	}
}

func (c *Client) verifyOnce(ctx context.Context, v *target, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, c.o.RequestTimeout)
	defer cancel()
	resp, err := c.send(ctx, http.MethodPost, v, v.url, bytes.NewReader(body), int64(len(body)), func(h http.Header) {
		h.Set("Accept", mediaType)
		h.Set("Content-Type", mediaType)
	})
	if err != nil {
		return 0, err
	}
	discard(resp)
	return resp.StatusCode, nil
}
