package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/app"
	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

type reloadFixture struct {
	t      *testing.T
	cfg    string
	data   string
	hash   string
	signal []int
	hook   func(pid int)
	// Identity seams: what this CLI sees. Statuses written by finished() carry the matching values.
	ns      string
	started time.Time
}

const (
	testNS = "pid:[4026531836]"
)

var testStart = time.Unix(1_700_000_000, 0).UTC()

func newReloadFixture(t *testing.T) *reloadFixture {
	t.Helper()
	dir := t.TempDir()
	f := &reloadFixture{ns: testNS, started: testStart, t: t, cfg: filepath.Join(dir, "hp.yaml"), data: filepath.Join(dir, "data")}
	if err := os.MkdirAll(f.data, 0o700); err != nil {
		t.Fatal(err)
	}
	f.writeConfig("")
	return f
}

func (f *reloadFixture) writeConfig(extra string) {
	f.t.Helper()
	content := "mode: development\npublic_url: http://localhost:8080\nkek:\n  file: \"\"\ndata_dir: " + f.data + "\n" + extra
	if err := os.WriteFile(f.cfg, []byte(content), 0o600); err != nil {
		f.t.Fatal(err)
	}
	res, err := config.LoadReload(f.cfg, nil, config.Default())
	if res == nil || res.Config == nil {
		f.t.Fatalf("fixture config invalid: %v", err)
	}
	f.hash = res.FileSHA256
}

// hold takes the data-directory lock as a running server would; it returns the PID written in it (this process).
func (f *reloadFixture) hold() int {
	f.t.Helper()
	l, err := store.AcquireLock(filepath.Join(f.data, store.LockFile))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = l.Release() })
	return os.Getpid()
}

func (f *reloadFixture) status(st app.ReloadStatus) {
	f.t.Helper()
	b, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(f.data, store.ReloadStatusFile), b, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *reloadFixture) finished(pid int, attempt uint64, hash, result, class string) app.ReloadStatus {
	return app.ReloadStatus{PID: pid, StartedAt: testStart, PIDNS: testNS, Attempt: attempt, State: "idle", Last: &app.ReloadLast{
		FileSHA256: hash, Result: result, ErrorClass: class, Generation: 1}}
}

func (f *reloadFixture) run(args ...string) (int, string, string) {
	f.t.Helper()
	env := reloadEnv{poll: 2 * time.Millisecond, supported: true,
		ownNS:     func() (string, error) { return f.ns, nil },
		startTime: func(int) (time.Time, error) { return f.started, nil },
		signal: func(pid int) error {
			f.signal = append(f.signal, pid)
			if f.hook != nil {
				f.hook(pid)
			}
			return nil
		}}
	var out, errb bytes.Buffer
	err := runReload(context.Background(), env, append([]string{"--config", f.cfg}, args...), &out, &errb)
	code := 0
	if err != nil {
		code = 1
		var ee *exitError
		if errors.As(err, &ee) {
			code = ee.code
		}
		errb.WriteString(err.Error())
	}
	return code, out.String(), errb.String()
}

func TestReloadExitCodes(t *testing.T) {
	for _, tc := range []struct {
		result, class string
		code          int
	}{
		{app.ReloadApplied, "", 0},
		{app.ReloadUnchanged, "", 0},
		{app.ReloadRejected, config.ReloadInvalidValue, 1},
		{app.ReloadRejected, config.ReloadRestartRequired, 3},
		{app.ReloadRefused, config.ReloadRefused, 4},
	} {
		t.Run(tc.result+"/"+tc.class, func(t *testing.T) {
			f := newReloadFixture(t)
			pid := f.hold()
			f.status(f.finished(pid, 4, "old", app.ReloadApplied, ""))
			f.hook = func(int) { f.status(f.finished(pid, 5, f.hash, tc.result, tc.class)) }
			if tc.result == app.ReloadRefused {
				f.hook = func(int) { f.status(f.finished(pid, 5, "", tc.result, tc.class)) }
			}
			code, out, errs := f.run("--timeout", "5s")
			if code != tc.code {
				t.Fatalf("exit %d, want %d: %s %s", code, tc.code, out, errs)
			}
			if len(f.signal) != 1 || f.signal[0] != pid {
				t.Fatalf("signals %v", f.signal)
			}
		})
	}
}

func TestReloadUsageAndPrecheck(t *testing.T) {
	f := newReloadFixture(t)
	if code, _, _ := f.run("--timeout", "-1s"); code != 2 {
		t.Fatalf("bad timeout: exit %d", code)
	}
	if code, _, _ := f.run("--status", "--pid", "5"); code != 2 {
		t.Fatalf("status with pid: exit %d", code)
	}
	if code, _, _ := f.run("extra"); code != 2 {
		t.Fatalf("extra arg: exit %d", code)
	}
	if err := os.WriteFile(f.cfg, []byte("bogus_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.hold()
	if code, _, _ := f.run("--pid", "1234"); code != 1 || len(f.signal) != 0 {
		t.Fatalf("invalid file: exit %d, signals %v", code, f.signal)
	}
}

func TestReloadNoServerNothingSignalled(t *testing.T) {
	f := newReloadFixture(t)
	// A stale PID in the lock file with no lock held.
	if err := os.WriteFile(filepath.Join(f.data, store.LockFile), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := f.run(); code != 4 || len(f.signal) != 0 {
		t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
	}
	if code, _, _ := f.run("--status"); code != 4 {
		t.Fatalf("status without server: exit %d", code)
	}
}

// TestReloadLockHolderMustBeServing: restore, migrate, keys and backup hold the lock but die on SIGHUP.
func TestReloadLockHolderMustBeServing(t *testing.T) {
	f := newReloadFixture(t)
	pid := f.hold()
	if code, _, errs := f.run(); code != 4 || len(f.signal) != 0 {
		t.Fatalf("no status file: exit %d signals %v: %s", code, f.signal, errs)
	}
	f.status(f.finished(pid+1, 3, f.hash, app.ReloadApplied, ""))
	if code, _, errs := f.run(); code != 4 || len(f.signal) != 0 {
		t.Fatalf("status names another pid: exit %d signals %v: %s", code, f.signal, errs)
	}
}

// TestReloadServerReadErrorWithoutHash: the server could not read the file (no hash); that newer attempt is the answer.
func TestReloadLockHolderIdentityMismatch(t *testing.T) {
	f := newReloadFixture(t)
	pid := f.hold()
	f.status(f.finished(pid, 3, f.hash, app.ReloadApplied, ""))

	t.Run("PID namespace mismatch", func(t *testing.T) {
		f.ns = "pid:[4026532999]"
		code, _, errs := f.run()
		if code != 4 || len(f.signal) != 0 || !strings.Contains(errs, "inside the server's PID namespace/container") {
			t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
		}
		f.ns = testNS
	})
	t.Run("start time mismatch", func(t *testing.T) {
		f.started = testStart.Add(time.Hour)
		if code, _, errs := f.run(); code != 4 || len(f.signal) != 0 {
			t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
		}
		f.started = testStart
	})
	t.Run("status without identity", func(t *testing.T) {
		st := f.finished(pid, 3, f.hash, app.ReloadApplied, "")
		st.PIDNS = ""
		f.status(st)
		if code, _, errs := f.run(); code != 4 || len(f.signal) != 0 {
			t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
		}
		f.status(f.finished(pid, 3, f.hash, app.ReloadApplied, ""))
	})
	t.Run("start time within tolerance signals", func(t *testing.T) {
		f.started = testStart.Add(time.Second)
		f.hook = func(int) { f.status(f.finished(pid, 4, f.hash, app.ReloadApplied, "")) }
		if code, _, errs := f.run("--timeout", "5s"); code != 0 || len(f.signal) != 1 {
			t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
		}
	})
}

func TestReloadExplicitPIDSkipsIdentity(t *testing.T) {
	f := newReloadFixture(t)
	f.ns = "pid:[1]"
	f.started = testStart.Add(time.Hour)
	f.hook = func(pid int) { f.status(f.finished(pid, 1, f.hash, app.ReloadApplied, "")) }
	if code, _, errs := f.run("--pid", "77", "--timeout", "5s"); code != 0 || len(f.signal) != 1 {
		t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
	}
}

func TestReloadServerReadErrorWithoutHash(t *testing.T) {
	f := newReloadFixture(t)
	pid := f.hold()
	f.status(f.finished(pid, 1, f.hash, app.ReloadApplied, ""))
	f.hook = func(p int) { f.status(f.finished(p, 2, "", app.ReloadRejected, config.ReloadReadError)) }
	if code, _, errs := f.run("--timeout", "5s"); code != 1 || len(f.signal) != 1 {
		t.Fatalf("exit %d signals %v: %s", code, f.signal, errs)
	}
}

func TestReloadWaitsForOurAttempt(t *testing.T) {
	f := newReloadFixture(t)
	pid := f.hold()

	t.Run("reload already running when signalled", func(t *testing.T) {
		running := app.ReloadStatus{PID: pid, StartedAt: testStart, PIDNS: testNS, Attempt: 8, State: "running", Last: f.finished(pid, 7, f.hash, app.ReloadApplied, "").Last}
		f.status(running)
		f.hook = func(int) {
			// The attempt in progress ends (it read our bytes), but it is not newer than the noted one... the
			// noted attempt is 8 (running), so only attempt 9 counts.
			f.status(f.finished(pid, 8, f.hash, app.ReloadApplied, ""))
			go func() {
				time.Sleep(20 * time.Millisecond)
				f.status(f.finished(pid, 9, f.hash, app.ReloadRejected, config.ReloadRestartRequired))
			}()
		}
		if code, _, errs := f.run("--timeout", "5s"); code != 3 {
			t.Fatalf("exit %d: %s", code, errs)
		}
	})

	t.Run("concurrent reload of different bytes times out", func(t *testing.T) {
		f.status(f.finished(pid, 1, "old", app.ReloadApplied, ""))
		f.hook = func(int) { f.status(f.finished(pid, 2, "other-bytes", app.ReloadApplied, "")) }
		start := time.Now()
		if code, _, _ := f.run("--timeout", "100ms"); code != 4 {
			t.Fatalf("exit %d", code)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("did not time out promptly")
		}
	})

	t.Run("status file names another pid", func(t *testing.T) {
		f.status(f.finished(pid, 1, "old", app.ReloadApplied, ""))
		f.hook = func(int) { f.status(f.finished(pid+1, 2, f.hash, app.ReloadApplied, "")) }
		if code, _, _ := f.run("--timeout", "100ms"); code != 4 {
			t.Fatalf("exit %d", code)
		}
	})

	t.Run("running state that never finishes", func(t *testing.T) {
		f.status(f.finished(pid, 1, "old", app.ReloadApplied, ""))
		f.hook = func(int) {
			f.status(app.ReloadStatus{PID: pid, StartedAt: testStart, PIDNS: testNS, Attempt: 2, State: "running", Last: f.finished(pid, 1, f.hash, app.ReloadApplied, "").Last})
		}
		if code, _, _ := f.run("--timeout", "100ms"); code != 4 {
			t.Fatalf("exit %d", code)
		}
	})

	t.Run("an older attempt for the same bytes does not count", func(t *testing.T) {
		f.status(f.finished(pid, 5, f.hash, app.ReloadApplied, ""))
		f.hook = nil
		if code, _, _ := f.run("--timeout", "100ms"); code != 4 {
			t.Fatalf("exit %d", code)
		}
	})

	t.Run("explicit pid skips the lock probe", func(t *testing.T) {
		g := newReloadFixture(t) // no lock held
		g.status(g.finished(77, 0, "", app.ReloadApplied, ""))
		g.hook = func(p int) { g.status(g.finished(p, 1, g.hash, app.ReloadApplied, "")) }
		if code, _, errs := g.run("--pid", "77", "--timeout", "5s"); code != 0 || len(g.signal) != 1 || g.signal[0] != 77 {
			t.Fatalf("exit %d signals %v: %s", code, g.signal, errs)
		}
	})
}

func TestReloadStatusMatchesFileAndPID(t *testing.T) {
	f := newReloadFixture(t)
	pid := f.hold()

	f.status(f.finished(pid, 3, f.hash, app.ReloadRejected, config.ReloadRestartRequired))
	if code, _, _ := f.run("--status"); code != 3 {
		t.Fatalf("current rejected-restart: exit %d", code)
	}
	f.status(f.finished(pid, 3, f.hash, app.ReloadApplied, ""))
	if code, out, _ := f.run("--status", "--verbose"); code != 0 || !strings.Contains(out, f.hash) {
		t.Fatalf("current applied: exit %d %s", code, out)
	}
	f.status(f.finished(pid, 3, f.hash, app.ReloadRejected, config.ReloadInvalidValue))
	if code, _, _ := f.run("--status"); code != 1 {
		t.Fatalf("current rejected: exit %d", code)
	}

	// A stale applied (the file changed since) and a stale 3 (left after a timeout) both exit 4.
	oldHash := f.hash
	f.status(f.finished(pid, 3, oldHash, app.ReloadApplied, ""))
	f.writeConfig("ssh:\n  dial_timeout: 7s\n")
	if code, _, errs := f.run("--status"); code != 4 {
		t.Fatalf("stale applied: exit %d %s", code, errs)
	}
	f.status(f.finished(pid, 3, oldHash, app.ReloadRejected, config.ReloadRestartRequired))
	if code, _, errs := f.run("--status"); code != 4 {
		t.Fatalf("stale 3: exit %d %s", code, errs)
	}
	// Another PID, even for the current file.
	f.status(f.finished(pid+1, 3, f.hash, app.ReloadApplied, ""))
	if code, _, _ := f.run("--status"); code != 4 {
		t.Fatalf("other pid: exit %d", code)
	}
	if len(f.signal) != 0 {
		t.Fatalf("--status signalled: %v", f.signal)
	}
	// No status file at all.
	_ = os.Remove(filepath.Join(f.data, store.ReloadStatusFile))
	if code, _, _ := f.run("--status"); code != 4 {
		t.Fatalf("no status file: exit %d", code)
	}
}

// TestReloadOutputHasNoValues: only key paths and classes are printed.
func TestReloadOutputHasNoValues(t *testing.T) {
	f := newReloadFixture(t)
	pid := f.hold()
	st := f.finished(pid, 2, f.hash, app.ReloadRejected, config.ReloadRestartRequired)
	st.Last.Keys = []string{"listen.ssh"}
	f.status(st)
	code, out, _ := f.run("--status")
	if code != 3 || !strings.Contains(out, "listen.ssh") {
		t.Fatalf("exit %d %s", code, out)
	}
}

// TestReloadDefaultsFitTheUnit pins the default timeout well below the unit's TimeoutStartSec and the ExecReload line.
func TestReloadDefaultsFitTheUnit(t *testing.T) {
	b, err := os.ReadFile("../../deploy/systemd/hallpass.service")
	if err != nil {
		t.Fatal(err)
	}
	unit := string(b)
	if !regexp.MustCompile(`(?m)^ExecReload=/usr/local/bin/hallpass reload --pid \$MAINPID$`).MatchString(unit) {
		t.Fatal("unit lacks ExecReload=hallpass reload --pid $MAINPID")
	}
	m := regexp.MustCompile(`(?m)^TimeoutStartSec=(\d+)s$`).FindStringSubmatch(unit)
	if m == nil {
		t.Fatal("unit lacks TimeoutStartSec")
	}
	secs, _ := strconv.Atoi(m[1])
	if defaultReloadTimeout*2 > time.Duration(secs)*time.Second {
		t.Fatalf("default --timeout %s is not well below TimeoutStartSec=%ds", defaultReloadTimeout, secs)
	}
}
