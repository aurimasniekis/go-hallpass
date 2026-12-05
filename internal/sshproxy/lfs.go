package sshproxy

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs"
	lfsupstream "github.com/aurimasniekis/go-hallpass/internal/gitproto/lfs/upstream"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
)

// LFSOptions configure Git LFS channels (R-18, ADR-0065, docs/security/git-lfs.md). The gateway serves git-lfs's pure
// SSH protocol to the agent (internal/gitproto/lfs) and is the LFS client towards the git host
// (internal/gitproto/lfs/upstream): git-lfs-authenticate runs on the host over the profile's SSH connection and the
// host's batch API and storage URLs are called by HallPass. Nothing the host issues reaches the agent.
type LFSOptions struct {
	// Guard is the public-only egress policy for LFS and storage hosts (git.lfs.allow_cidrs). Nil refuses every
	// Git LFS channel.
	Guard *egress.Guard
	// MaxObjectBytes is the gateway's object limit (git.lfs.max_object_bytes); a profile may only lower it.
	MaxObjectBytes int64
	// MaxBatchObjects bounds the objects of one batch command (git.lfs.max_batch_objects).
	MaxBatchObjects int
	// MaxBatches bounds the batch commands of one channel (git.lfs.max_batches_per_channel); a profile may only lower it.
	MaxBatches int
	// MaxBytesPerChannel bounds the bytes a channel moves in both directions, including data discarded from refused
	// uploads (git.lfs.max_bytes_per_channel); 0 is unlimited.
	MaxBytesPerChannel int64
	// RequestTimeout bounds git-lfs-authenticate and each batch and verify call; IdleTimeout ends a channel whose
	// agent makes no progress while the gateway waits for it, and a storage transfer that makes no progress.
	RequestTimeout time.Duration
	IdleTimeout    time.Duration
	// RootCAs verifies the LFS hosts' certificates (nil: the system roots). Tests only.
	RootCAs *x509.CertPool
	// DialPort overrides the TCP port dialed for https URLs (URLs must still name port 443). Tests only.
	DialPort int
}

// LFSOp is a git-lfs-transfer channel of a GitOp.
type LFSOp struct {
	// Operation is gitproto.LFSDownload (git-read) or gitproto.LFSUpload (git-write), fixed by the command.
	Operation string
	// Hosts is the git remote's lfs.hosts (empty: any public host name).
	Hosts []string
}

// lfsSlack bounds what a channel may move beyond its byte limit: protocol framing and the commands themselves.
const lfsSlack = 2 << 20

// errLFSEnded is what the protocol server reads once the channel was terminated.
var errLFSEnded = errors.New("git lfs channel ended by the gateway")

// lfsIdle tracks progress on the agent's side of a Git LFS channel. The channel is idle only while the gateway waits
// for the agent (a read of the next command or of upload data, or a write the agent does not take) and nothing
// moves; time spent waiting for the host is bounded by the host-side timeouts instead.
type lfsIdle struct {
	waiting atomic.Int32
	last    atomic.Int64
}

func (l *lfsIdle) touch() { l.last.Store(time.Now().UnixNano()) }
func (l *lfsIdle) enter() { l.touch(); l.waiting.Add(1) }
func (l *lfsIdle) exit()  { l.touch(); l.waiting.Add(-1) }

func (l *lfsIdle) watch(limit time.Duration, stop <-chan struct{}, t *terminator) {
	tick := time.NewTicker(max(min(limit/4, time.Second), 10*time.Millisecond))
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-tick.C:
			if l.waiting.Load() > 0 && now.Sub(time.Unix(0, l.last.Load())) > limit {
				t.terminate("idle_timeout")
				return
			}
		}
	}
}

type lfsReader struct {
	r    io.Reader
	idle *lfsIdle
}

func (r lfsReader) Read(p []byte) (int, error) {
	r.idle.enter()
	defer r.idle.exit()
	return r.r.Read(p)
}

type lfsWriter struct {
	w    io.Writer
	n    *atomic.Int64
	idle *lfsIdle
}

func (w lfsWriter) Write(p []byte) (int, error) {
	w.idle.enter()
	defer w.idle.exit()
	n, err := w.w.Write(p)
	w.n.Add(int64(n))
	return n, err
}

// lfsBackend applies the channel's byte limit to the upstream client before a transfer starts, so a transfer that
// would exceed it is answered with 413 (result "limit") instead of being cut off mid-stream, and records which host an
// object went to.
type lfsBackend struct {
	up    *lfsupstream.Client
	limit int64 // 0: unlimited
	used  func() int64

	// refresh, when set, runs before each batch request and refuses the batch (ADR-0067 item 12): it re-reads the
	// server's LFS host list, so a host removed from the git remote stops being used by the next batch.
	refresh func(ctx context.Context) error

	mu    sync.Mutex
	hosts map[string]string // oid -> host refused by lfs.hosts during a transfer
}

func (b *lfsBackend) budget(size int64) error {
	if b.limit > 0 && b.used()+size > b.limit {
		return lfs.NewStatusError(413, "the object would exceed this channel's Git LFS byte limit (%d bytes)", b.limit)
	}
	return nil
}

func (b *lfsBackend) note(oid string, err error) error {
	if h := lfsupstream.RefusedHost(err); h != "" {
		b.mu.Lock()
		b.hosts[oid] = h
		b.mu.Unlock()
	}
	return err
}

// host is the storage host of oid for the recorder ("" when unknown).
func (b *lfsBackend) host(oid string) string {
	b.mu.Lock()
	h := b.hosts[oid]
	b.mu.Unlock()
	if h != "" {
		return h
	}
	return b.up.StorageHost(oid)
}

func (b *lfsBackend) Batch(ctx context.Context, req lfs.BatchRequest) ([]lfs.BatchResult, error) {
	if b.refresh != nil {
		if err := b.refresh(ctx); err != nil {
			return nil, err
		}
	}
	res, err := b.up.Batch(ctx, req)
	b.mu.Lock()
	for _, r := range res {
		delete(b.hosts, r.OID)
	}
	b.mu.Unlock()
	for _, r := range res {
		_ = b.note(r.OID, r.Err)
	}
	return res, err
}

func (b *lfsBackend) Get(ctx context.Context, oid string, size int64) (io.ReadCloser, error) {
	if err := b.budget(size); err != nil {
		return nil, err
	}
	rc, err := b.up.Get(ctx, oid, size)
	return rc, b.note(oid, err)
}

func (b *lfsBackend) Put(ctx context.Context, oid string, size int64, body io.Reader) error {
	if err := b.budget(size); err != nil {
		return err
	}
	return b.note(oid, b.up.Put(ctx, oid, size, body))
}

func (b *lfsBackend) Verify(ctx context.Context, oid string, size int64) error {
	return b.note(oid, b.up.Verify(ctx, oid, size))
}

// sshRunner runs git-lfs-authenticate on the git host: a new session on the profile's existing connection.
type sshRunner struct{ c *ssh.Client }

// stopWriter ends the session when the bounded writer refuses more output.
type stopWriter struct {
	w    io.Writer
	stop func()
	err  *atomic.Pointer[error]
}

func (s stopWriter) Write(p []byte) (int, error) {
	n, err := s.w.Write(p)
	if err != nil {
		s.err.CompareAndSwap(nil, &err)
		s.stop()
	}
	return n, err
}

func (r sshRunner) Run(ctx context.Context, command string, stdout, stderr io.Writer) (int, error) {
	sess, err := r.c.NewSession()
	if err != nil {
		return -1, err
	}
	var once sync.Once
	stop := func() { once.Do(func() { _ = sess.Close() }) }
	defer stop()
	var werr atomic.Pointer[error]
	sess.Stdout, sess.Stderr = stopWriter{stdout, stop, &werr}, stopWriter{stderr, stop, &werr}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	err = sess.Run(command)
	if e := werr.Load(); e != nil {
		return -1, *e
	}
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	var ee *ssh.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee) && ee.Signal() == "":
		return ee.ExitStatus(), nil
	}
	return -1, err
}

// runLFS serves a git-lfs-transfer channel once the profile's connection to the git host is up: the protocol runs
// between the agent and the gateway; the host only sees git-lfs-authenticate and HTTPS calls made by HallPass.
func (p *Proxy) runLFS(ctx context.Context, s *Session, reg *access.ChannelReg, in access.RegisterInput, client *ssh.Client, credRef, credKind string,
	term *atomic.Pointer[terminator]) Result {
	fail := func(code int, stage string, err error) Result {
		return Result{GatewayCode: code, Reason: "failed_before_start", Detail: failureDetail(stage, err), Err: errors.Join(errors.New(stage), err)}
	}
	o, op := p.o.LFS, lfs.Operation(s.Git.LFS.Operation)
	if o.Guard == nil {
		return fail(CodeInternal, "git lfs", errors.New("git lfs egress policy not configured"))
	}
	peer, ok := upstreamAddr(client)
	if !ok { // the egress enforcement needs the peer address: fail closed
		return fail(CodeDestinationUnavailable, "destination connection", errors.New("destination peer is not a TCP address"))
	}
	lctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	t := &terminator{agent: s.Agent, client: client, notify: s.Notify, onEnd: func() {
		cancel()
		_ = pr.CloseWithError(errLFSEnded)
	}}
	term.Store(t)
	// failQ is fail for returns after the enforcer may terminate the channel: the notice goroutine must be done before
	// the caller closes the agent channel (x/crypto channels do not allow concurrent writes and close).
	failQ := func(code int, stage string, err error) Result {
		t.quiesce()
		return fail(code, stage, err)
	}
	live := &access.Live{ChannelID: reg.ChannelID, ConnectionID: s.ConnectionID, AgentID: s.AgentID, KeyID: s.KeyID, GrantID: reg.Grant.ID,
		CredentialRef: credRef, ExpiresAt: reg.Grant.ExpiresAt, Terminate: t.terminate, Upstream: peer}
	reg.FillLive(live, in)
	if p.o.Enforcer != nil {
		if err := p.o.Enforcer.Register(ctx, live); err != nil {
			return openRefusal(failQ(CodeAccessEnded, "access ended", err), live)
		}
		defer p.o.Enforcer.Unregister(reg.ChannelID)
	}
	// The profile's own limits, from the role row RegisterChannel checked (it required the LFS opt-in).
	var prof inventory.GitLFSRules
	if reg.Role.Git != nil && reg.Role.Git.LFS != nil {
		prof = *reg.Role.Git.LFS
	}
	maxObj := o.MaxObjectBytes
	if lim := prof.MaxObjectBytes; lim > 0 && (maxObj <= 0 || lim < maxObj) {
		maxObj = lim
	}
	if maxObj <= 0 {
		maxObj = lfs.DefaultMaxObjectBytes
	}
	maxBatches := o.MaxBatches
	if lim := prof.MaxBatches; lim > 0 && (maxBatches <= 0 || lim < maxBatches) {
		maxBatches = lim
	}
	if maxBatches <= 0 {
		maxBatches = lfs.DefaultMaxBatches
	}
	up, err := lfsupstream.New(lfsupstream.Options{Runner: sshRunner{client}, Path: s.Git.Forward, Operation: op, Guard: o.Guard,
		Hosts: s.Git.LFS.Hosts, RootCAs: o.RootCAs, RequestTimeout: o.RequestTimeout, IdleTimeout: o.IdleTimeout, DialPort: o.DialPort})
	if err != nil {
		return failQ(CodeInternal, "git lfs", err)
	}
	defer up.Close()

	_ = p.o.Access.AppendSessionEvent(ctx, reg, access.EvGitRequested, "", map[string]any{"service": s.Git.Service, "repo": s.Git.Repo,
		"operation": string(op)})
	data := map[string]any{"kind": s.Kind, "pty": false, "credential_kind": credKind, "segment_id": "", "git_service": s.Git.Service,
		"repo": s.Git.Repo, "operation": string(op)}
	if err := p.o.Access.ActivateChannel(ctx, reg, credRef, data); err != nil {
		return failQ(CodeAccessEnded, "activate", err)
	}
	kind := metrics.ChannelKind(s.Kind)
	p.o.Metrics.SSHChannel(kind, metrics.ChannelOpened)
	p.o.Metrics.SSHChannelOpened(kind)
	defer p.o.Metrics.SSHChannelClosed(kind)

	idle := &lfsIdle{}
	idle.touch()
	var bytesIn, bytesOut atomic.Int64
	used := func() int64 { return bytesIn.Load() + bytesOut.Load() }
	// The agent's stream goes through a pipe so that a terminated channel ends the protocol server at once, even while
	// it waits for the agent; the exit status can then still be sent on the agent's channel.
	go func() {
		hardCap := int64(0)
		if o.MaxBytesPerChannel > 0 {
			// A refused upload's data is read and discarded (up to the object limit and the server's slack): it counts
			// against the limit, and once more than one such object's worth is over the limit the channel ends.
			hardCap = o.MaxBytesPerChannel + maxObj + lfsSlack
		}
		buf := make([]byte, 32*1024)
		for {
			n, err := s.Agent.Read(buf)
			if n > 0 {
				bytesIn.Add(int64(n))
				if hardCap > 0 && used() > hardCap {
					t.end("lfs_byte_limit", "Git LFS: this channel exceeded its byte limit")
					return
				}
				if _, werr := pw.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				_ = pw.Close() // EOF: the server reports a client that left without quit
				return
			}
		}
	}()
	go func() {
		for r := range s.AgentReqs {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
		t.terminate("agent_disconnected")
	}()
	stopIdle := make(chan struct{})
	if o.IdleTimeout > 0 {
		go idle.watch(o.IdleTimeout, stopIdle, t)
	}

	be := &lfsBackend{up: up, limit: o.MaxBytesPerChannel, used: used, hosts: map[string]string{}}
	if p.o.Inventory != nil {
		be.refresh = func(ctx context.Context) error { return p.refreshLFSHosts(ctx, reg.Grant.ServerID, up) }
	}
	var objects atomic.Int64
	bg := context.WithoutCancel(ctx)
	serveErr := lfs.Serve(lctx, lfsReader{pr, idle}, lfsWriter{s.Agent, &bytesOut, idle}, lfs.Config{
		Operation: op, Backend: be, MaxObjectBytes: maxObj, MaxBatchObjects: o.MaxBatchObjects, MaxBatches: maxBatches,
		OnBatch: func(e lfs.BatchEvent) {
			_ = p.o.Access.AppendSessionEvent(bg, reg, access.EvGitLFSBatch, "", map[string]any{"repo": s.Git.Repo, "operation": string(op),
				"objects": e.Objects, "total_size": e.TotalSize, "status": e.Status, "download": e.Download, "upload": e.Upload, "noop": e.Noop})
		},
		OnObject: func(e lfs.ObjectEvent) {
			ev := map[string]any{"repo": s.Git.Repo, "operation": string(op), "command": e.Command, "oid": e.OID, "size": e.Size,
				"bytes": e.Bytes, "status": e.Status, "result": e.Result, "duration_ms": e.Duration.Milliseconds()}
			if h := be.host(e.OID); h != "" {
				ev["storage_host"] = h
			}
			_ = p.o.Access.AppendSessionEvent(bg, reg, access.EvGitLFSObject, "", ev)
			if e.Command != "verify-object" {
				objects.Add(1)
				p.o.Metrics.GitLFSObject(metrics.LFSOperation(op), metrics.LFSResult(e.Result), e.Bytes)
			}
		},
	})
	_ = pr.CloseWithError(errLFSEnded) // the reader goroutine stops at its next write
	cancel()
	close(stopIdle)
	_ = p.o.Access.AppendSessionEvent(bg, reg, access.EvGitTransferred, "", map[string]any{"service": s.Git.Service, "repo": s.Git.Repo,
		"operation": string(op), "objects": objects.Load(), "bytes_in": bytesIn.Load(), "bytes_out": bytesOut.Load()})

	if reason := t.reason(); serveErr != nil && reason != "" {
		code := CodeAccessEnded
		switch {
		case reason == "lfs_byte_limit":
			code = CodeLimitExceeded
		case strings.HasPrefix(reason, "destination_keepalive"):
			code = CodeDestinationUnavailable
		}
		t.finish(code)
		res := Result{GatewayCode: code, Reason: reason, Detail: terminationDetail(reason), Delivered: true}
		roleEnd(&res, live)
		return res
	}
	status, res := 0, Result{Reason: "exit"}
	if serveErr != nil {
		status = 1
		res.Detail = lfsEndDetail(serveErr)
		p.o.Logger.Info("git lfs session ended with an error", slog.String(obs.FieldChannelID, reg.ChannelID), obs.Err(serveErr))
	}
	res.ExitStatus = &status
	// finish waits (bounded) for a termination notice still in flight before the half-close.
	t.finish(status)
	res.Delivered = true
	return res
}

// refreshLFSHosts re-reads the git remote's LFS host list before a batch (ADR-0067 item 12) instead of using the copy
// taken when the channel opened. The batch is refused when the server is gone, disabled or no longer a git remote, or
// the list cannot be read (fail closed); otherwise the client checks the batch's URLs against the current list. A
// transfer already in progress finishes.
func (p *Proxy) refreshLFSHosts(ctx context.Context, serverID string, up *lfsupstream.Client) error {
	srv, err := p.o.Inventory.GetServer(ctx, serverID)
	switch {
	case err != nil:
		p.o.Logger.Warn("git lfs host list could not be re-read", obs.Err(err))
		return lfs.NewStatusError(503, "the gateway cannot check the Git LFS hosts right now")
	case srv.Kind != inventory.KindGit || !srv.Enabled:
		return lfs.NewStatusError(403, "this access profile's server is no longer available")
	}
	if err := up.SetHosts(srv.Git.LFSHosts()); err != nil {
		return lfs.NewStatusError(503, "the gateway cannot check the Git LFS hosts right now")
	}
	return nil
}

// lfsEndDetail classifies why a Git LFS session ended with an error (address-free, for operators).
func lfsEndDetail(err error) string {
	switch {
	case errors.Is(err, lfs.ErrClosedWithoutQuit):
		return "git lfs client closed the connection without quit"
	case errors.Is(err, lfs.ErrProtocol):
		return "git lfs protocol error from the client"
	case errors.Is(err, lfs.ErrMismatch):
		return "git lfs object did not match its size or oid"
	}
	return "git lfs session failed"
}
