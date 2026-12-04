package sshproxy

import (
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// overlapChan is an agent channel that records a CloseWrite, SendRequest or Close that overlaps a WriteExtended (which
// x/crypto channels do not allow), and any write after the half-close.
type overlapChan struct {
	ssh.Channel
	writing atomic.Bool
	closed  atomic.Bool
	bad     atomic.Value // string
}

func (c *overlapChan) WriteExtended(b []byte, _ uint32) (int, error) {
	c.writing.Store(true)
	defer c.writing.Store(false)
	if c.closed.Load() {
		c.bad.Store("write after close")
	}
	time.Sleep(100 * time.Millisecond)
	return len(b), nil
}

func (c *overlapChan) enter(op string) {
	c.closed.Store(true)
	if c.writing.Load() {
		c.bad.Store(op + " overlaps a notice write")
	}
}
func (c *overlapChan) CloseWrite() error { c.enter("CloseWrite"); return nil }
func (c *overlapChan) SendRequest(string, bool, []byte) (bool, error) {
	c.enter("SendRequest")
	return false, nil
}
func (c *overlapChan) Close() error { c.enter("Close"); return nil }

func newOverlapTerminator(ch *overlapChan) *terminator {
	return &terminator{agent: ch, client: nil, notify: func(m string) { _, _ = ch.WriteExtended([]byte(m), 1) }}
}

// The end of a session (the LFS tail calls finish) must not close the agent channel while the termination notice is
// being written: the agent-requests drain terminates the channel when the agent leaves, right before the end.
func TestFinishWaitsForNotice(t *testing.T) {
	ch := &overlapChan{}
	tm := newOverlapTerminator(ch)
	tm.end("agent_disconnected", "access ended")
	time.Sleep(20 * time.Millisecond) // the notice write is in flight
	tm.finish(0)
	if v := ch.bad.Load(); v != nil {
		t.Fatal(v)
	}
}

// A termination that arrives after the channel was finished writes no notice: the agent channel is being closed.
func TestTerminateAfterQuiesceWritesNoNotice(t *testing.T) {
	var notified atomic.Int32
	tm := &terminator{client: nil, notify: func(string) { notified.Add(1) }}
	if !tm.quiesce() {
		t.Fatal("quiesce failed")
	}
	tm.terminate("agent_disconnected")
	select {
	case <-tm.notified:
	case <-time.After(time.Second):
		t.Fatal("notified never closed")
	}
	if notified.Load() != 0 {
		t.Fatal("notice written after quiesce")
	}
}

// quiesce must not return before a termination notice in flight has been written.
func TestQuiesceWaitsForNotice(t *testing.T) {
	release := make(chan struct{})
	var written atomic.Bool
	tm := &terminator{client: nil, notify: func(string) {
		<-release
		written.Store(true)
	}}
	tm.end("agent_disconnected", "access ended")
	go func() {
		time.Sleep(50 * time.Millisecond)
		close(release)
	}()
	if !tm.quiesce() {
		t.Fatal("quiesce reported failure")
	}
	if !written.Load() {
		t.Fatal("quiesce returned before the notice was written")
	}
}
