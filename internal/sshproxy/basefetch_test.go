package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
	"github.com/aurimasniekis/go-hallpass/internal/testutil/sshkeys"
	"github.com/aurimasniekis/go-hallpass/internal/testutil/sshtest"
)

// The per-agent cap and the gateway semaphore bound simultaneous base fetches; a slot that does not free up before the
// deadline is "busy" (ADR-0064 §3 rows 5 and 6).
func TestFetchSlots(t *testing.T) {
	f := newFetchSlots(2, 1)
	ctx := context.Background()
	relA, err := f.acquire(ctx, "agt_a")
	if err != nil {
		t.Fatal(err)
	}
	short := func() context.Context {
		c, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		t.Cleanup(cancel)
		return c
	}
	if _, err := f.acquire(short(), "agt_a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second fetch of one agent: %v, want busy", err)
	}
	relB, err := f.acquire(ctx, "agt_b")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.acquire(short(), "agt_c"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("third fetch with a gateway limit of 2: %v, want busy", err)
	}
	// A waiter gets the slot once it is released.
	got := make(chan error, 1)
	go func() {
		rel, err := f.acquire(ctx, "agt_a")
		if err == nil {
			rel()
		}
		got <- err
	}()
	time.Sleep(20 * time.Millisecond)
	relA()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	relB()
	f.mu.Lock()
	n := len(f.agents)
	f.mu.Unlock()
	if n != 0 || len(f.global) != 0 {
		t.Fatalf("slots leaked: %d agents, %d global", n, len(f.global))
	}
}

type closer struct{ n atomic.Int32 }

func (c *closer) Close() error { c.n.Add(1); return nil }

// A fallback connection attached to a channel ends with it; one attached after the end is closed at once.
func TestTerminatorAttach(t *testing.T) {
	host := sshtest.Start(t)
	key := sshkeys.Ed25519(t)
	host.Authorize(key.Public)
	addr, port := host.Addr()
	client, err := ssh.Dial("tcp", net.JoinHostPort(addr, strconv.Itoa(port)), &ssh.ClientConfig{User: "u",
		Auth: []ssh.AuthMethod{ssh.PublicKeys(key.Signer)}, HostKeyCallback: ssh.FixedHostKey(host.HostKeys[0].Public)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	agent, _, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	tm := &terminator{agent: agent, sess: sess, client: client}
	kept, dropped := &closer{}, &closer{}
	if !tm.attach(kept) || !tm.attach(dropped) {
		t.Fatal("attach to a live channel failed")
	}
	tm.detach(dropped)
	tm.terminate("revoked")
	if kept.n.Load() != 1 || dropped.n.Load() != 0 {
		t.Fatalf("closed: attached %d, detached %d; want 1, 0", kept.n.Load(), dropped.n.Load())
	}
	late := &closer{}
	if tm.attach(late) || late.n.Load() != 1 {
		t.Fatal("attach after the end must close the connection and report false")
	}
	tm.finish(CodeAccessEnded)
}

func TestFetchResult(t *testing.T) {
	live := context.Background()
	expired, cancel := context.WithDeadline(live, time.Now().Add(-time.Second))
	defer cancel()
	for _, tc := range []struct {
		ctx  context.Context
		err  error
		want metrics.BaseFetchResult
	}{
		{live, errSessionRefused, metrics.BaseFetchSessionRefused},
		{live, context.DeadlineExceeded, metrics.BaseFetchTimeout},
		{expired, errors.New("read: closed"), metrics.BaseFetchTimeout},
		{live, fmt.Errorf("%w: v0", gitproto.ErrUnsupported), metrics.BaseFetchUnsupported},
		{live, gitproto.ErrHostRefused, metrics.BaseFetchHostRefused},
		{live, gitproto.ErrFetchTooLarge, metrics.BaseFetchLimit},
		{live, gitproto.ErrProtocol, metrics.BaseFetchError},
	} {
		if got := fetchResult(tc.ctx, tc.err); got != tc.want {
			t.Errorf("fetchResult(%v) = %s, want %s", tc.err, got, tc.want)
		}
	}
}
