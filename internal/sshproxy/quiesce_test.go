package sshproxy

import (
	"sync/atomic"
	"testing"
	"time"
)

// quiesce must not return before a termination notice in flight has been written, or the final CloseWrite would race
// the notice write (x/crypto channels do not allow both at once).
func TestQuiesceWaitsForNotice(t *testing.T) {
	release := make(chan struct{})
	var written atomic.Bool
	tm := &terminator{client: nil, notify: func(string) {
		<-release
		written.Store(true)
	}}
	tm.mu.Lock()
	tm.why = "agent_disconnected"
	tm.notified = make(chan struct{})
	tm.mu.Unlock()
	go func() {
		defer close(tm.notified)
		tm.notify("access ended")
	}()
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
