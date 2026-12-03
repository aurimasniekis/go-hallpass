package sshproxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/credentials"
	"github.com/aurimasniekis/go-hallpass/internal/destssh"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
)

// ThinPushBases configures fetching the delta bases of a thin push from the git host, so the push can be proven a
// fast-forward (R-17, ADR-0064, docs/security/thin-push-bases.md). It only applies to access profiles that opt in
// (inventory.GitRules.ThinPushBases); with Enabled false no profile fetches.
type ThinPushBases struct {
	Enabled               bool
	MaxBases              int           // wants per fetch (1..256)
	MaxFetchBytes         int64         // whole upload-pack response
	Timeout               time.Duration // from the decision to fetch until the trailer decision
	MaxConcurrent         int           // simultaneous fetches gateway-wide
	MaxConcurrentPerAgent int           // simultaneous fetches per agent
}

// upstream is what a base fetch needs of the push channel's destination: the verified client the push runs on and
// what dialed it, for a fallback dial when the host refuses a second session.
type upstream struct {
	client *ssh.Client
	target destssh.Target // Signers of the push connection
	auth   *credentials.Auth
	in     access.RegisterInput
}

// fetchSlots bounds simultaneous base fetches gateway-wide and per agent (§3 row 5 and 6).
type fetchSlots struct {
	global   chan struct{}
	perAgent int

	mu     sync.Mutex
	agents map[string]*agentSlots
}

type agentSlots struct {
	ch   chan struct{}
	refs int
}

func newFetchSlots(global, perAgent int) *fetchSlots {
	return &fetchSlots{global: make(chan struct{}, max(global, 1)), perAgent: max(perAgent, 1), agents: map[string]*agentSlots{}}
}

// acquire takes the agent's slot, then a gateway slot, waiting until ctx ends. release frees both.
func (f *fetchSlots) acquire(ctx context.Context, agentID string) (release func(), err error) {
	f.mu.Lock()
	a := f.agents[agentID]
	if a == nil {
		a = &agentSlots{ch: make(chan struct{}, f.perAgent)}
		f.agents[agentID] = a
	}
	a.refs++
	f.mu.Unlock()
	unref := func() {
		f.mu.Lock()
		if a.refs--; a.refs == 0 {
			delete(f.agents, agentID)
		}
		f.mu.Unlock()
	}
	select {
	case a.ch <- struct{}{}:
	case <-ctx.Done():
		unref()
		return nil, ctx.Err()
	}
	select {
	case f.global <- struct{}{}:
	case <-ctx.Done():
		<-a.ch
		unref()
		return nil, ctx.Err()
	}
	return func() {
		<-f.global
		<-a.ch
		unref()
	}, nil
}

// SlotHeldTestHook is a test seam: when set, it runs right after a base fetch took its slots, and the slots stay held
// until it returns, so a test can keep them past a waiter's deadline (a real holder is bounded by the same timeout
// and always ends first). Never set in production.
var SlotHeldTestHook atomic.Pointer[func()]

// baseFetch is the outcome of one attempt to prove a thin push with bases fetched from the host. It is recorded as
// base_fetch on git.push or git.push_refused: object IDs and counts only, never object content or host text.
type baseFetch struct {
	result         metrics.BaseFetchResult
	bases          []string
	moreCandidates bool
	received       int
	resolved       int
	bytes          int64
	fallbackDial   bool
	deadline       time.Time // the end of the timeout: a proof reached after it is not used
	duration       time.Duration
}

func (b *baseFetch) data() map[string]any {
	d := map[string]any{"result": string(b.result), "requested": len(b.bases), "received": b.received, "resolved": b.resolved,
		"bytes": b.bytes, "duration_ms": b.duration.Milliseconds(), "fallback_dial": b.fallbackDial}
	if b.bases != nil {
		d["bases"] = b.bases
	}
	if b.moreCandidates {
		d["more_candidates"] = true
	}
	return d
}

// proveThin tries to prove the checked updates of a thin push whose ancestry is Unknown by fetching the missing delta
// bases from the host (docs/security/thin-push-bases.md §2, §4). The result is "disabled" when the feature does not
// apply (switched off, profile not opted in): the push is then refused exactly as before, and nothing is fetched. The
// graph may gain commits; the caller writes the pack checksum only if the result is "proven" (every checked update is
// then a fast-forward). Any error, limit or timeout leaves the push refused.
func (p *Proxy) proveThin(ctx context.Context, s *Session, reg *access.ChannelReg, t *terminator, up *upstream, graph *gitproto.CommitGraph,
	hashLen int, proven func() bool) *baseFetch {
	start := time.Now()
	bf := &baseFetch{}
	defer func() {
		bf.duration = time.Since(start)
		p.o.Metrics.BaseFetch(bf.result, bf.duration, bf.bytes)
	}()
	cfg := p.o.ThinPushBases
	if !cfg.Enabled || reg.Role.Git == nil || !reg.Role.Git.ThinPushBases {
		bf.result = metrics.BaseFetchDisabled
		return bf
	}
	// The timeout runs from the decision to fetch, through revalidation and the slot wait, to the trailer decision:
	// the pack checksum is withheld for at most one timeout (§3 row 10).
	fctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	bf.deadline = start.Add(cfg.Timeout)
	defer cancel()

	bases, ok := graph.ThinBases(cfg.MaxBases)
	switch {
	case !ok:
		bf.result, bf.moreCandidates = metrics.BaseFetchLimit, true
		return bf
	case len(bases) == 0:
		bf.result = metrics.BaseFetchNoCandidates
		return bf
	}
	bf.bases = bases

	// Slots first, then the revalidation: a slot wait can take up to the whole timeout, and a role edit made meanwhile
	// (git-read removed, repository patterns narrowed) must stop the fetch. The revalidation is the last check before
	// the host is asked.
	release, err := p.slots.acquire(fctx, s.AgentID)
	if err != nil {
		bf.result = metrics.BaseFetchBusy
		return bf
	}
	defer release()
	if h := SlotHeldTestHook.Load(); h != nil {
		(*h)()
	}

	role, err := p.o.Access.RevalidateGit(fctx, reg, up.in, inventory.CapGitRead)
	switch {
	case errors.Is(err, access.ErrCapability):
		bf.result = metrics.BaseFetchNoRead
		return bf
	case err != nil:
		bf.result = metrics.BaseFetchRevalidation
		if fctx.Err() != nil {
			bf.result = metrics.BaseFetchTimeout
		}
		return bf
	case role.Git == nil || !role.Git.ThinPushBases:
		bf.result = metrics.BaseFetchDisabled // the profile opted out since the push started
		return bf
	}

	pack, err := p.fetchBases(fctx, s, reg, t, up, bases, hashLen, bf)
	if err != nil {
		bf.result = fetchResult(fctx, err)
		p.o.Logger.Info("thin push base fetch failed", slog.String(obs.FieldChannelID, reg.ChannelID),
			slog.String("result", string(bf.result)), obs.Err(err))
		return bf
	}
	objs, err := gitproto.FetchedBases(pack, hashLen, bases)
	if err != nil {
		bf.result = metrics.BaseFetchError
		return bf
	}
	bf.received = len(objs)
	n, err := graph.ResolveWith(objs)
	bf.resolved = n
	switch {
	case err != nil:
		bf.result = metrics.BaseFetchError
	case fctx.Err() != nil:
		bf.result = metrics.BaseFetchTimeout
	case t.reason() != "":
		bf.result = metrics.BaseFetchError // the channel was ended meanwhile
	case proven():
		bf.result = metrics.BaseFetchProven
	default:
		bf.result = metrics.BaseFetchNotProven
	}
	return bf
}

// fetchResult classifies a failed fetch.
func fetchResult(ctx context.Context, err error) metrics.BaseFetchResult {
	switch {
	case errors.Is(err, errSessionRefused):
		return metrics.BaseFetchSessionRefused
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
		return metrics.BaseFetchTimeout
	case errors.Is(err, gitproto.ErrUnsupported):
		return metrics.BaseFetchUnsupported
	case errors.Is(err, gitproto.ErrHostRefused):
		return metrics.BaseFetchHostRefused
	case errors.Is(err, gitproto.ErrFetchTooLarge):
		return metrics.BaseFetchLimit
	default:
		return metrics.BaseFetchError
	}
}

// errSessionRefused means neither a second session on the push connection nor a fallback connection could be opened.
var errSessionRefused = errors.New("git host refused a session for the base fetch")

// fetchBases runs git-upload-pack on the host with protocol v2 and asks for exactly the given bases (gitproto.FetchCommits).
// It opens a second session on the push's verified connection; if the host refuses one (OpenSSH MaxSessions), it dials
// the same enrolled target once more through the egress guard with the same host verification, with a fresh
// per-connection certificate for certificate credentials, and closes that connection afterwards. The repository
// path is the push's validated forward path; nothing else from the agent reaches the host.
func (p *Proxy) fetchBases(ctx context.Context, s *Session, reg *access.ChannelReg, t *terminator, up *upstream,
	bases []string, hashLen int, bf *baseFetch) ([]byte, error) {
	client := up.client
	sess, err := client.NewSession()
	if err != nil {
		var oce *ssh.OpenChannelError
		if !errors.As(err, &oce) {
			return nil, err // the connection itself is gone
		}
		if t.reason() != "" {
			return nil, errors.New("channel ended") // no certificate is minted and nothing dialed for an ended channel
		}
		fb, ferr := p.fallbackDial(ctx, s, reg, up)
		if ferr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			p.o.Logger.Info("thin push base fetch: fallback dial failed", slog.String(obs.FieldChannelID, reg.ChannelID), obs.Err(ferr))
			return nil, errSessionRefused
		}
		bf.fallbackDial = true
		if !t.attach(fb) {
			return nil, errors.New("channel ended")
		}
		defer func() {
			t.detach(fb)
			_ = fb.Close()
		}()
		client = fb
		if sess, err = client.NewSession(); err != nil {
			return nil, errSessionRefused
		}
	}
	defer sess.Close()
	// Without GIT_PROTOCOL the host would answer protocol v0, which this client does not speak: a host that does not
	// accept the variable is not asked at all.
	if err := sess.Setenv("GIT_PROTOCOL", "version=2"); err != nil {
		return nil, gitproto.ErrUnsupported
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := sess.Start(gitproto.UploadPack + " " + gitproto.Quote(s.Git.Forward)); err != nil {
		return nil, err
	}
	format := "sha1"
	if hashLen == 32 {
		format = "sha256"
	}
	finished := make(chan struct{})
	rw := &fetchConn{r: stdout, w: stdin, n: &bf.bytes, abort: func() {
		// Called only when ctx ended. Closing the session normally unblocks the fetch; a host that never confirms the
		// close would leave a read blocked, so the connection goes too if the fetch has not returned shortly after.
		// The push is refused either way.
		_ = sess.Close()
		go func() {
			select {
			case <-finished:
			case <-time.After(abortGrace):
				_ = client.Close()
			}
		}()
	}}
	defer close(finished)
	return gitproto.FetchCommits(ctx, rw, format, bases, p.o.ThinPushBases.MaxFetchBytes)
}

// abortGrace bounds how long an aborted fetch may wait for the host to close its session before the connection is
// closed under it.
const abortGrace = 2 * time.Second

// fallbackDial opens a new connection to the push's target for the base fetch.
func (p *Proxy) fallbackDial(ctx context.Context, s *Session, reg *access.ChannelReg, up *upstream) (*ssh.Client, error) {
	target := up.target
	if up.auth.Kind == "certificate" {
		// Never reuse the push connection's certificate: a fresh per-connection certificate for the same grant and
		// connection (HP-KEY-004).
		auth, err := p.o.Credentials.RoleAuth(ctx, reg.Role.ID, reg.Grant.ID, s.ConnectionID)
		if err != nil {
			return nil, err
		}
		target.Signers = auth.Signers
	}
	timeout := p.o.DialTimeout
	if dl, ok := ctx.Deadline(); ok {
		timeout = min(timeout, time.Until(dl))
	}
	dialStart := time.Now()
	c, err := destssh.Dial(ctx, p.o.Guard, target, timeout)
	p.o.Metrics.Dial(dialResult(err), time.Since(dialStart))
	return c, err
}

// fetchConn is the upload-pack session as gitproto.FetchCommits sees it. Close aborts (FetchCommits calls it only
// when its context ends).
type fetchConn struct {
	r     io.Reader
	w     io.Writer
	n     *int64
	abort func()
	once  sync.Once
}

func (c *fetchConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	atomic.AddInt64(c.n, int64(n))
	return n, err
}

func (c *fetchConn) Write(p []byte) (int, error) { return c.w.Write(p) }

func (c *fetchConn) Close() error {
	c.once.Do(c.abort)
	return nil
}
