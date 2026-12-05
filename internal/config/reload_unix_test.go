//go:build unix

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestLoadReloadReadsOnce feeds the file through a FIFO that can be read exactly once: a second read would block or
// return nothing, so the hash and the decoded configuration can only agree when LoadReload reads the file once.
func TestLoadReloadReadsOnce(t *testing.T) {
	running := reloadSetup(t, minimalProd)
	content := []byte(minimalProd + "egress:\n  allow_cidrs: [10.0.0.0/8]\n")
	path := filepath.Join(t.TempDir(), "fifo.yaml")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("no FIFO support: %v", err)
	}
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		_, _ = f.Write(content)
		_ = f.Close()
	}()
	type out struct {
		res *ReloadResult
		err error
	}
	ch := make(chan out, 1)
	go func() {
		r, err := LoadReload(path, nil, running)
		ch <- out{r, err}
	}()
	select {
	case o := <-ch:
		if o.err != nil {
			t.Fatal(o.err)
		}
		sum := sha256.Sum256(content)
		if o.res.FileSHA256 != hex.EncodeToString(sum[:]) || len(o.res.Config.Egress.AllowCIDRs) != 1 {
			t.Fatalf("hash or config disagree with the single read: %+v", o.res)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadReload read the file more than once (or hung)")
	}
}
