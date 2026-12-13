package sshproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"regexp"
	"slices"
	"sync/atomic"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
)

// gitProtocolRE accepts the values git sends in GIT_PROTOCOL ("version=2", optionally more ":key=value" fields).
var gitProtocolRE = regexp.MustCompile(`^[a-z0-9-]+=[a-z0-9.-]+(:[a-z0-9-]+=[a-z0-9.-]+)*$`)

// gitEnv forwards only GIT_PROTOCOL to a git host (protocol v2 negotiation); nothing else from the agent.
func gitEnv(env [][2]string) [][2]string {
	for _, kv := range env {
		if kv[0] == "GIT_PROTOCOL" && len(kv[1]) <= 256 && gitProtocolRE.MatchString(kv[1]) {
			return [][2]string{kv}
		}
	}
	return nil
}

// gitPushGate reads the push's ref-update commands from the agent before anything is sent to the git host, checks
// them against the access profile's ref rules and forwards them only when every update is allowed. A refused push
// ends the session without the host ever seeing a command, so it changes nothing there. It reports whether the
// caller should continue copying the rest of the stream, and from which reader.
//
// When force-pushes are blocked and a branch is moved, the pack that follows is read as it streams to the host and
// its final checksum is withheld until every such update is proven a fast-forward. If one is not, the session ends:
// the host gets a truncated pack, rejects it and changes no ref.
//
// A thin pack can hide the new commits behind deltas against commits only the host has. When the access profile opted
// in (ThinPushBases), the missing bases are fetched from the host and the proof is run again (proveThin, R-17).
func (p *Proxy) gitPushGate(ctx context.Context, s *Session, reg *access.ChannelReg, t *terminator, up *upstream, stdin io.WriteCloser,
	bytesIn, bytesFetched *atomic.Int64) (io.Reader, bool) {
	pc, err := gitproto.ReadPushCommands(s.Agent)
	switch {
	case errors.Is(err, io.EOF):
		_ = stdin.Close() // the client sent nothing: let the host end the exchange
		return nil, false
	case err != nil:
		msg := "malformed push"
		if errors.Is(err, gitproto.ErrSignedPush) {
			msg = err.Error()
		}
		t.say("push refused: " + msg)
		_ = p.o.Access.AppendSessionEvent(ctx, reg, access.EvGitPushRefused, "", map[string]any{"repo": s.Git.Repo, "error": msg})
		t.refuse("git_push_refused")
		return nil, false
	}
	push := reg.GitPush // compiled from the role RegisterChannel checked
	if push == nil {
		t.say("push refused: no push rules")
		_ = p.o.Access.AppendSessionEvent(ctx, reg, access.EvGitPushRefused, "", map[string]any{"repo": s.Git.Repo, "error": "no push rules"})
		t.refuse("git_push_refused")
		return nil, false
	}
	updates := make([]map[string]any, 0, len(pc.Updates))
	for _, u := range pc.Updates {
		action := "update"
		switch {
		case u.Create():
			action = "create"
		case u.Delete():
			action = "delete"
		}
		updates = append(updates, map[string]any{"ref": u.Ref, "old": u.Old, "new": u.New, "action": action})
	}
	if denied := push.CheckAll(pc.Updates); len(denied) > 0 {
		refused := make([]map[string]any, 0, len(denied))
		for _, d := range denied {
			t.say("push refused: " + d.Ref + ": " + d.Reason)
			refused = append(refused, map[string]any{"ref": d.Ref, "reason": d.Reason})
		}
		_ = p.o.Access.AppendSessionEvent(ctx, reg, access.EvGitPushRefused, "", map[string]any{"repo": s.Git.Repo, "updates": updates, "refused": refused})
		t.refuse("git_push_refused")
		return nil, false
	}
	var checks []int
	for i, u := range pc.Updates {
		if push.NeedsFastForward(u) {
			checks = append(checks, i)
		}
	}
	bytesIn.Add(int64(len(pc.Raw)))
	if _, err := stdin.Write(pc.Raw); err != nil {
		return nil, false
	}
	if len(checks) == 0 {
		_ = p.o.Access.AppendSessionEvent(ctx, reg, access.EvGitPush, "", map[string]any{"repo": s.Git.Repo, "updates": updates})
		return s.Agent, true
	}

	br := bufio.NewReaderSize(s.Agent, 64<<10)
	counted := countingWriter{w: stdin, n: bytesIn}
	if slices.Contains(pc.Capabilities, "push-options") {
		if err := gitproto.CopyPktSection(br, counted); err != nil {
			return p.refusePush(ctx, s, reg, t, updates, nil, "malformed push options", nil)
		}
	}
	hashLen := len(pc.Updates[checks[0]].Old) / 2
	graph, trailer, err := gitproto.ScanPack(br, counted, hashLen)
	if err != nil {
		return p.refusePush(ctx, s, reg, t, updates, nil, "the pushed pack could not be read", nil)
	}
	allFastForward := func() bool {
		for _, i := range checks {
			if graph.AncestryOf(pc.Updates[i].Old, pc.Updates[i].New) != gitproto.FastForward {
				return false
			}
		}
		return true
	}
	// A thin pack whose proof is Unknown: with the profile opted in, fetch the missing delta bases from the host and
	// try again. Only a "proven" result may let the push through; anything else refuses it as before.
	var bf *baseFetch
	pre := make(map[int]string, len(checks)) // the ancestry before any fetch
	for _, i := range checks {
		pre[i] = graph.AncestryOf(pc.Updates[i].Old, pc.Updates[i].New)
	}
	if graph.Thin() && !allFastForward() && !p.anyNotFastForward(graph, pc.Updates, checks) {
		bf = p.proveThin(ctx, s, reg, t, up, graph, hashLen, allFastForward)
		bytesFetched.Add(bf.bytes)
		if h := AfterBaseFetchTestHook.Load(); h != nil {
			(*h)()
		}
		// The trailer is withheld for at most one timeout: a proof that arrived after the deadline is not used. This is
		// the last deadline check before the checksum is written (only the event append follows).
		if bf.result == metrics.BaseFetchProven && !bf.deadline.IsZero() && time.Now().After(bf.deadline) {
			bf.result = metrics.BaseFetchTimeout
		}
	}
	var refused []map[string]any
	for _, i := range checks {
		u := pc.Updates[i]
		ff := graph.AncestryOf(u.Old, u.New)
		if bf != nil && bf.result != metrics.BaseFetchProven {
			// Resolved commits prove nothing unless the whole fetch was proven (an error after partial resolution):
			// report what was known before the fetch, so an update already proven is not called unprovable.
			ff = pre[i]
		}
		updates[i]["fast_forward"] = ff == gitproto.FastForward
		if ff != gitproto.FastForward {
			reason := "not a fast-forward; force-push is blocked for this access profile"
			switch {
			case ff == gitproto.Unknown && graph.Thin():
				// git reused deltas against objects the host already has (a thin pack, typical after a repack with
				// bitmaps): the new commits may be among them. A pack without such deltas can be proven.
				reason = "cannot prove a fast-forward from the pushed commits; force-push is blocked (the pack holds deltas against objects only the host has, which can hide the new commits: push again with git push --no-thin)"
			case ff == gitproto.Unknown && !graph.Has(u.New):
				// git did not send the new tip: the host already has it (it is in another ref), so the pack holds none of
				// its history and the gateway cannot read it. A merge made on top of the branch tip is provable.
				reason = "cannot prove a fast-forward: the host already has the new commit, so the push does not carry its history; force-push is blocked (merge it on top of the branch with git merge --no-ff and push that merge)"
			case ff == gitproto.Unknown:
				reason = "cannot prove a fast-forward from the pushed commits; force-push is blocked (push new commits on top of the branch)"
			}
			refused = append(refused, map[string]any{"ref": u.Ref, "reason": reason})
		}
	}
	if len(refused) > 0 {
		return p.refusePush(ctx, s, reg, t, updates, refused, "", bf)
	}
	data := map[string]any{"repo": s.Git.Repo, "updates": updates}
	if bf != nil {
		data["base_fetch"] = bf.data()
	}
	_ = p.o.Access.AppendSessionEvent(context.WithoutCancel(ctx), reg, access.EvGitPush, "", data)
	// The checksum goes out only while the channel is live (a terminated channel has closed its destination anyway).
	if t.reason() != "" {
		return nil, false
	}
	if _, err := counted.Write(trailer); err != nil {
		return nil, false
	}
	return br, true
}

// AfterBaseFetchTestHook is a test seam: when set, it runs after a base fetch returned and before the result is
// decided on, so a test can let the fetch deadline pass after the bases resolved. Never set in production.
var AfterBaseFetchTestHook atomic.Pointer[func()]

// refusePush tells the agent why, records the refusal and ends the session without letting the push complete.
func (p *Proxy) refusePush(ctx context.Context, s *Session, reg *access.ChannelReg, t *terminator, updates, refused []map[string]any, msg string,
	bf *baseFetch) (io.Reader, bool) {
	for _, r := range refused {
		t.say("push refused: " + r["ref"].(string) + ": " + r["reason"].(string))
	}
	data := map[string]any{"repo": s.Git.Repo, "updates": updates}
	if msg != "" {
		t.say("push refused: " + msg)
		data["error"] = msg
	}
	if refused != nil {
		data["refused"] = refused
	}
	if bf != nil {
		data["base_fetch"] = bf.data()
	}
	// The channel may already be ending (a base fetch can outlast the destination): record the refusal regardless.
	_ = p.o.Access.AppendSessionEvent(context.WithoutCancel(ctx), reg, access.EvGitPushRefused, "", data)
	t.refuse("git_push_refused")
	return nil, false
}

// countingWriter counts bytes written through it.
type countingWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// anyNotFastForward reports whether some checked update is already proven not to be a fast-forward: then no base
// fetch can change the refusal.
func (p *Proxy) anyNotFastForward(graph *gitproto.CommitGraph, updates []gitproto.RefUpdate, checks []int) bool {
	for _, i := range checks {
		if graph.AncestryOf(updates[i].Old, updates[i].New) == gitproto.NotFastForward {
			return true
		}
	}
	return false
}
