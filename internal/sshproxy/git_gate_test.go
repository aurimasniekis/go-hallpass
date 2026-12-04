package sshproxy

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/keyring/keyringtest"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/store/storetest"
)

// gateAgent is an agent channel that only serves reads (the push gate reads the agent's side of the push).
type gateAgent struct {
	ssh.Channel
	r *bytes.Reader
}

func (a gateAgent) Read(p []byte) (int, error) { return a.r.Read(p) }

// sinkCloser collects what the gate forwards to the host.
type sinkCloser struct{ bytes.Buffer }

func (*sinkCloser) Close() error { return nil }

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@example.test",
		"GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@example.test")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// The checksum that ends a pack goes to the host only while the channel is live: once the channel has an end reason
// (a role edit, a revocation) the gate withholds it, so the host never completes the push. The proof here succeeds
// (a self-contained fast-forward pack, no base fetch) so nothing but the end-reason check can keep the checksum back.
// In the gateway the end also closes the destination, which makes a late write fail on its own; this isolates the
// check from that.
func TestGitPushGateWithholdsChecksumAfterEnd(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "-b", "main")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "f"), []byte("one\n"), 0o600))
	gitIn(t, dir, "add", "f")
	gitIn(t, dir, "commit", "-q", "-m", "one")
	old := gitIn(t, dir, "rev-parse", "HEAD")
	must(os.WriteFile(filepath.Join(dir, "f"), []byte("two\n"), 0o600))
	gitIn(t, dir, "commit", "-q", "-am", "two")
	newer := gitIn(t, dir, "rev-parse", "HEAD")
	cmd := exec.Command("git", "pack-objects", "--revs", "--stdout")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(newer + "\n^" + old + "\n")
	pack, err := cmd.Output()
	must(err)
	pkt := func(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }
	stream := append([]byte(pkt(old+" "+newer+" refs/heads/main\x00report-status")+"0000"), pack...)
	hashLen := len(old) / 2
	trailer := pack[len(pack)-hashLen:]

	policyRules, err := gitproto.RefRules{Branches: []string{"**"}}.Compile()
	must(err)
	s := storetest.Open(t)
	kr := keyringtest.Load(t, s)
	aw := audit.NewWriter(kr)
	bus := eventbus.New()
	acc := access.New(s, kr, aw, bus, policy.NewEngine(s, 24*time.Hour, []time.Duration{time.Hour}), access.Options{})
	p := New(Options{Access: acc, Store: s, Audit: aw})

	run := func(reason string) (forwarded []byte, ok bool) {
		sink := &sinkCloser{}
		tm := &terminator{agent: gateAgent{r: bytes.NewReader(stream)}}
		tm.why = reason // an ended channel; nothing is closed, as a real end would close the destination
		sess := &Session{Agent: tm.agent, Git: &GitOp{Service: gitproto.ReceivePack, Repo: "acme/web"}}
		reg := &access.ChannelReg{ChannelID: "chn_test", SessionID: "ses_test", GitPush: policyRules}
		var in, fetched atomic.Int64
		r, ok := p.gitPushGate(context.Background(), sess, reg, tm, nil, sink, &in, &fetched)
		if ok && r == nil {
			t.Fatal("gate reported ok without a reader")
		}
		return sink.Bytes(), ok
	}

	got, ok := run("")
	if !ok || !bytes.HasSuffix(got, trailer) {
		t.Fatalf("live channel: ok=%v, forwarded %d bytes, checksum written=%v; want the proof to succeed and the checksum forwarded",
			ok, len(got), bytes.HasSuffix(got, trailer))
	}
	got, ok = run("role_changed")
	if ok || bytes.HasSuffix(got, trailer) {
		t.Fatalf("ended channel: ok=%v, checksum written=%v; want the gate to stop without writing the checksum", ok, bytes.HasSuffix(got, trailer))
	}
	if len(got) != len(stream)-hashLen {
		t.Fatalf("ended channel forwarded %d bytes, want the command list and pack without its checksum (%d)", len(got), len(stream)-hashLen)
	}
}
