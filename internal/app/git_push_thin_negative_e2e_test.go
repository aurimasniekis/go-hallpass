package app

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
)

// Negative end-to-end cases of the thin-push base fetch (docs/security/thin-push-bases.md §6.2, task T5): refusal
// paths that need a hung or hostile host, slot exhaustion, a real non-fast-forward, or access ending during the fetch.
// Waits are on channels or bounded polls of the event log; the busy test holds a slot with sshproxy.SlotHeldTestHook and
// relies on the waiter's own (short) fetch timeout.

type pushResult struct {
	out  string
	code int
}

// pushAsync runs git push in the background.
func (e *thinPushEnv) pushAsync(args ...string) <-chan pushResult {
	done := make(chan pushResult, 1)
	go func() {
		out, code := e.push(args...)
		done <- pushResult{out, code}
	}()
	return done
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func waitPush(t *testing.T, ch <-chan pushResult, within time.Duration, what string) pushResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(within):
		t.Fatalf("%s did not finish within %v", what, within)
	}
	return pushResult{}
}

// awaitEvent polls (bounded) for the newest timeline event of type typ whose data contains every fragment, and
// returns its data. Events of a channel ended by the enforcer are written after the agent's side has already seen the
// end, so a test cannot read them straight away.
func (e *thinPushEnv) awaitEvent(typ string, fragments ...string) map[string]any {
	e.t.Helper()
	query := "SELECT data_json FROM timeline_events WHERE type = ?"
	args := []any{typ}
	for _, f := range fragments {
		query += " AND data_json LIKE ?"
		args = append(args, "%"+f+"%")
	}
	query += " ORDER BY at DESC, seq DESC LIMIT 1"
	deadline := time.Now().Add(15 * time.Second)
	for {
		var raw string
		if err := e.g.a.Store.ReadDB().QueryRowContext(context.Background(), query, args...).Scan(&raw); err == nil {
			var data map[string]any
			must(e.t, json.Unmarshal([]byte(raw), &data))
			return data
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("no %s event containing %q", typ, fragments)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// refusalOf returns the base_fetch record of the git.push_refused event of the refused main update.
func (e *thinPushEnv) refusalOf() map[string]any {
	e.t.Helper()
	data := e.awaitEvent("git.push_refused", "refs/heads/main")
	bf, ok := data["base_fetch"].(map[string]any)
	if !ok {
		e.t.Fatalf("git.push_refused has no base_fetch: %v", data)
	}
	return bf
}

// hangingUpload makes the host answer the capability advertisement and then never answer the fetch. It
// ends when the gateway closes the session. started is closed when the fetch begins.
func hangingUpload(started chan struct{}) func(io.Reader, io.Writer) uint32 {
	var once sync.Once
	return func(stdin io.Reader, stdout io.Writer) uint32 {
		_, _ = io.WriteString(stdout, v2Advert)
		once.Do(func() { close(started) })
		_, _ = io.Copy(io.Discard, stdin)
		return 0
	}
}

// Access that ends while the base fetch is in flight ends the channel promptly (by the enforcer, or, for a revoked
// key, by the front closing the connection, which ends the channel as well: that case does not isolate the enforcer),
// the ref is unchanged and the refusal is recorded with the channel's end reason; nothing lands afterwards.
func TestGatewayGitPushThinPackAccessEndsDuringFetch(t *testing.T) {
	cases := []struct {
		name    string
		reasons []string // the channel's end reason: the connection can be closed first, which ends the channel as a disconnect
		end     func(t *testing.T, e *thinPushEnv)
	}{
		{"lockdown", []string{"lockdown"}, func(t *testing.T, e *thinPushEnv) {
			must(t, e.g.a.Access.SetLockdown(context.Background(), admin, true))
		}},
		{"agent key revoked", []string{"key_revoked", "agent_disconnected"}, func(t *testing.T, e *thinPushEnv) {
			ags, err := e.g.a.Agents.List(context.Background())
			must(t, err)
			keys, err := e.g.a.Agents.Keys(context.Background(), ags[0].ID)
			must(t, err)
			_, err = e.g.a.Agents.RevokeKey(context.Background(), admin, ags[0].ID, keys[0].ID, "incident")
			must(t, err)
		}},
		{"login credential revoked", []string{"credential_revoked"}, func(t *testing.T, e *thinPushEnv) {
			creds, err := e.g.a.Credentials.List(context.Background(), e.role.ID)
			must(t, err)
			_, err = e.g.a.Credentials.Revoke(context.Background(), admin, creds[0].ID, "incident")
			must(t, err)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := setupThinPush(t, thinPushOpts{optIn: true})
			started := make(chan struct{})
			e.hooks.Store(&thinPushHooks{uploadPack: hangingUpload(started)})
			done := e.pushAsync("origin", "HEAD:main")
			waitFor(t, started, "the base fetch")
			t0 := time.Now()
			tc.end(t, e)
			r := waitPush(t, done, 10*time.Second, "the push")
			if d := time.Since(t0); d > 5*time.Second {
				t.Fatalf("channel ended %v after access ended, want within 5s", d)
			}
			if r.code == 0 {
				t.Fatalf("push succeeded after access ended: %s", r.out)
			}
			if got := e.hostRef("main"); got != e.old {
				t.Fatalf("main moved on the host to %q", got)
			}
			if bf := e.refusalOf(); bf["result"] != "error" || bf["resolved"] != float64(0) {
				t.Fatalf("base_fetch = %v, want an unresolved error", bf)
			}
			ended := e.awaitEvent("channel.exited", "gateway_exit_code")
			if r, _ := ended["reason"].(string); !slices.Contains(tc.reasons, r) {
				t.Fatalf("channel.exited = %v, want a gateway-ended channel with reason in %v", ended, tc.reasons)
			}
			if tc.name == "agent key revoked" {
				e.awaitEvent("connection.closed", "\"reason\":\"key_revoked\"")
			}
			if n := e.uploadPacks(); n != 1 {
				t.Fatalf("host ran git-upload-pack %d times, want 1", n)
			}
			if got := e.hostRef("main"); got != e.old {
				t.Fatalf("main moved on the host to %q after the channel ended", got)
			}
		})
	}
}

// A failed fetch (here a host that hangs until the timeout, and one that sends too much) gives its slot back: with the
// per-agent cap at 1 and the gateway semaphore at 1, the next thin push by the same agent is proven. (The busy result
// is TestGatewayGitPushThinPackBusy.)
func TestGatewayGitPushThinPackSlotReleasedAfterFailedFetch(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) {
		c.Git.ThinPushBases.MaxConcurrent, c.Git.ThinPushBases.MaxConcurrentPerAgent = 1, 1
		c.Git.ThinPushBases.Timeout = config.Duration(time.Second)
		c.Git.ThinPushBases.MaxFetchBytes = 64 << 10
	}}})
	started := make(chan struct{})
	e.hooks.Store(&thinPushHooks{uploadPack: hangingUpload(started)})
	out, code := e.push("origin", "HEAD:main")
	e.refusedThin(out, code, "timeout")
	e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
		_, _ = io.WriteString(stdout, v2Advert)
		readRequest(stdin)
		_, _ = io.WriteString(stdout, pktLine("packfile\n"))
		_, _ = io.WriteString(stdout, pktLine("\x01"+strings.Repeat("x", 60000)))
		_, _ = io.WriteString(stdout, pktLine("\x01"+strings.Repeat("x", 60000)))
		_, _ = io.Copy(io.Discard, stdin)
		return 0
	}})
	out, code = e.push("origin", "HEAD:main")
	e.refusedThin(out, code, "limit")
	e.hooks.Store(nil)
	out, code = e.push("origin", "HEAD:main")
	e.provenThin(out, code, false)
}

// The host's pack is bigger than max_fetch_bytes: the fetch is cut off while streaming and the push is refused with the
// limit result and the hint.
func TestGatewayGitPushThinPackFetchTooLarge(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) {
		c.Git.ThinPushBases.MaxFetchBytes = 64 << 10
	}}})
	e.hooks.Store(&thinPushHooks{uploadPack: func(stdin io.Reader, stdout io.Writer) uint32 {
		_, _ = io.WriteString(stdout, v2Advert)
		readRequest(stdin)
		_, _ = io.WriteString(stdout, pktLine("packfile\n"))
		chunk := strings.Repeat("x", 60000)
		for range 8 { // 480 KB of "pack": far over the 64 KiB budget; the gateway stops reading
			if _, err := io.WriteString(stdout, pktLine("\x01"+chunk)); err != nil {
				break
			}
		}
		_, _ = io.Copy(io.Discard, stdin)
		return 0
	}})
	out, code := e.push("origin", "HEAD:main")
	bf := e.refusedThin(out, code, "limit")
	if bf["resolved"] != float64(0) {
		t.Fatalf("base_fetch = %v, want nothing resolved", bf)
	}
}

// A real non-fast-forward sent as a thin pack (rewritten history, whose new commit is stored as a delta against the
// host's commit it replaces): the bases are fetched, the update is still not provable, the push is refused and the ref
// does not move. A forced push never becomes a proven fast-forward.
func TestGatewayGitPushThinPackNonFastForward(t *testing.T) {
	e := setupThinPush(t, thinPushOpts{optIn: true})
	// Replace the host's tip with a short commit on top of its parent: git stores it as a delta against the host's longer
	// commit.
	e.run("reset", "-q", "--hard", e.old+"~1")
	must(t, writeAgentFile(e, "f", strings.Repeat("line 3\n", 4)+"rewritten\n"))
	e.run("commit", "-q", "-m", "rewritten work")
	e.run("repack", "-q", "-a", "-d", "-f", "-b")
	out, code := e.push("--force", "origin", "HEAD:main")
	if code == 0 || !strings.Contains(out, "hallpass: push refused: refs/heads/main:") {
		t.Fatalf("forced thin push: %d %s", code, out)
	}
	if got := e.hostRef("main"); got != e.old {
		t.Fatalf("a non-fast-forward moved main on the host to %q", got)
	}
	bf := e.refusalOf()
	if bf["result"] != "not_proven" || bf["resolved"].(float64) < 1 {
		t.Fatalf("base_fetch = %v, want not_proven after resolving the pushed commit", bf)
	}
	if n := e.uploadPacks(); n != 1 {
		t.Fatalf("host ran git-upload-pack %d times, want 1: %v", n, e.host.Commands())
	}
	if e.lastEvent("git.push_refused")["updates"] == nil {
		t.Fatal("refusal event has no updates")
	}
}

func writeAgentFile(e *thinPushEnv, name, content string) error {
	if err := os.WriteFile(filepath.Join(e.repo, name), []byte(content), 0o600); err != nil {
		return err
	}
	e.run("add", name)
	return nil
}

// A push that cannot get a fetch slot before its own timeout is refused with the busy result, withheld for at most that
// timeout, and the slots stay accounted for: once the holder is done, the next push by the agent is proven. The holder
// is kept past the waiter's deadline by sshproxy.SlotHeldTestHook (a real holder always ends first).
func TestGatewayGitPushThinPackBusy(t *testing.T) {
	cases := []struct {
		name             string
		global, perAgent int
	}{
		{"per-agent cap", 4, 1},
		{"gateway cap", 1, 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const timeout = time.Second
			e := setupThinPush(t, thinPushOpts{optIn: true, tweaks: []func(*config.Config){func(c *config.Config) {
				c.Git.ThinPushBases.MaxConcurrent, c.Git.ThinPushBases.MaxConcurrentPerAgent = tc.global, tc.perAgent
				c.Git.ThinPushBases.Timeout = config.Duration(timeout)
			}}})
			held, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			hook := func() {
				first := false
				once.Do(func() { first = true })
				if first {
					close(held)
					<-release
				}
			}
			sshproxy.SlotHeldTestHook.Store(&hook)
			var unhold sync.Once
			freeHolder := func() { unhold.Do(func() { close(release) }) }
			t.Cleanup(func() { sshproxy.SlotHeldTestHook.Store(nil); freeHolder() }) // a failed test must not leave the holder blocked

			first := e.pushAsync("origin", "HEAD:main")
			waitFor(t, held, "the first push to hold its slot")
			t0 := time.Now()
			out, code := e.push("origin", "HEAD:main")
			if d := time.Since(t0); d > timeout+5*time.Second {
				t.Fatalf("the busy push took %v with a %v fetch timeout", d, timeout)
			}
			if code == 0 || !strings.Contains(out, "hallpass: push refused: refs/heads/main: cannot prove a fast-forward") {
				t.Fatalf("busy push: %d %s", code, out)
			}
			if got := e.hostRef("main"); got != e.old {
				t.Fatalf("main moved on the host to %q", got)
			}
			if bf := e.awaitEvent("git.push_refused", "\"result\":\"busy\""); bf["base_fetch"].(map[string]any)["resolved"] != float64(0) {
				t.Fatalf("busy refusal = %v, want nothing resolved", bf)
			}
			if n := e.uploadPacks(); n != 0 {
				t.Fatalf("host ran git-upload-pack %d times while the slot was held: %v", n, e.host.Commands())
			}

			freeHolder()
			if r := waitPush(t, first, 15*time.Second, "the first push"); r.code == 0 {
				t.Fatalf("the holder landed after its deadline passed: %s", r.out)
			}
			// The slots are free again.
			sshproxy.SlotHeldTestHook.Store(nil)
			out, code = e.push("origin", "HEAD:main")
			e.provenThin(out, code, false)
		})
	}
}
