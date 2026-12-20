package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/app"
	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/procident"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// defaultReloadTimeout is how long "hallpass reload" waits for the server's attempt. It must stay well below the
// unit's TimeoutStartSec (120 s), which bounds ExecReload= (ADR-0069 §1).
const defaultReloadTimeout = 30 * time.Second

// Exit codes of "hallpass reload" (ADR-0069 §1). Usage errors are 2 (the CLI's convention).
const (
	reloadExitInvalid       = 1
	reloadExitRestartNeeded = 3
	reloadExitNoResult      = 4
)

// reloadEnv holds the seams the tests replace.
type reloadEnv struct {
	signal func(pid int) error
	poll   time.Duration
	// Process identity (ADR-0069 §1.2): the CLI's PID namespace and the start time of a PID in it. supported is false
	// where /proc is not available; the lock-probe check is then skipped.
	supported  bool
	ownNS      func() (string, error)
	startTicks func(pid int) (uint64, error)
	bootID     func() (string, error)
}

func defaultReloadEnv() reloadEnv {
	return reloadEnv{
		signal: func(pid int) error { return syscall.Kill(pid, syscall.SIGHUP) },
		poll:   100 * time.Millisecond,

		supported:  procident.Supported(),
		ownNS:      procident.PIDNamespace,
		startTicks: procident.StartTicks,
		bootID:     procident.BootID,
	}
}

func reloadCommand() *command {
	return &command{name: "reload", summary: "reload the egress configuration of the running gateway (SIGHUP) and report the result", run: func(ctx context.Context, args []string, stdout, stderr io.Writer) error {
		return runReload(ctx, defaultReloadEnv(), args, stdout, stderr)
	}}
}

func runReload(ctx context.Context, env reloadEnv, args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("reload", stderr)
	path := configFlag(fs)
	pidFlag := fs.Int("pid", 0, "PID of the server to signal (systemd passes $MAINPID); default: the holder of the data-directory lock")
	timeout := fs.Duration("timeout", defaultReloadTimeout, "how long to wait for the server's result")
	status := fs.Bool("status", false, "only report the last reload attempt for the current file (no signal)")
	verbose := fs.Bool("verbose", false, "also print the file hash, PID and attempt number")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *path == "" {
		return &exitError{code: 2, err: errors.New("no configuration file: pass --config or set HALLPASS_CONFIG")}
	}
	if *timeout <= 0 || *pidFlag < 0 {
		return &exitError{code: 2, err: errors.New("--timeout must be positive and --pid must not be negative")}
	}
	if *status && *pidFlag != 0 {
		return &exitError{code: 2, err: errors.New("--status takes the running server from the lock file; do not combine it with --pid")}
	}
	cfgPath, err := filepath.Abs(*path)
	if err != nil {
		cfgPath = *path
	}

	// Pre-check (advisory, ADR-0069 §1): the same code as the server, on one read of the file. A restart-only change
	// against the defaults is expected here and is not a failure; the server decides.
	res, err := config.LoadReload(cfgPath, os.Environ(), config.Default())
	var re *config.ReloadError
	if err != nil && (!errors.As(err, &re) || re.Class != config.ReloadRestartRequired) {
		if *status {
			return &exitError{code: reloadExitNoResult, err: fmt.Errorf("cannot evaluate the current configuration file: %s", describeReloadErr(err))}
		}
		return &exitError{code: reloadExitInvalid, err: fmt.Errorf("configuration rejected, nothing signalled: %s", describeReloadErr(err))}
	}
	hash, dataDir := res.FileSHA256, res.Config.DataDir

	pid := *pidFlag
	if pid == 0 {
		holder, held, err := store.LockHolder(filepath.Join(dataDir, store.LockFile))
		if err != nil {
			return &exitError{code: reloadExitNoResult, err: err}
		}
		if !held {
			return &exitError{code: reloadExitNoResult, err: errors.New("no running server: the data-directory lock is not held")}
		}
		// Restore, migrate, keys and backup hold the same lock and die on SIGHUP: signal only a process that the
		// status file (written by the serving gateway only) names as the holder (ADR-0069 §1).
		st, err := app.ReadReloadStatus(dataDir)
		if err != nil || st.PID != holder {
			return &exitError{code: reloadExitNoResult, err: errors.New("the lock holder is not a serving gateway (no reload status names its PID); nothing signalled")}
		}
		// A stale status file plus a reused PID, or a CLI in another PID namespace (the host, against a container's
		// data directory), must not reach another process (ADR-0069 §1.2).
		if err := verifyIdentity(env, st, holder); err != nil {
			// --status signals nothing, so an identity that cannot be checked (older status file, other PID namespace,
			// hidden /proc entry) only costs certainty and is reported as a warning. A proven mismatch (same boot and
			// namespace, different start time: a stale status of a dead process) still ends in exit 4.
			var ue *identityUnverifiableError
			if !*status || !errors.As(err, &ue) {
				return &exitError{code: reloadExitNoResult, err: err}
			}
			fmt.Fprintf(stderr, "warning: %v; reporting the status file's result without process identity\n", ue)
		}
		pid = holder
	}

	if *status {
		st, err := app.ReadReloadStatus(dataDir)
		if err != nil {
			return &exitError{code: reloadExitNoResult, err: fmt.Errorf("reload status not readable: %w", err)}
		}
		if !matches(st, pid, hash) {
			return &exitError{code: reloadExitNoResult, err: errors.New("no reload attempt matches the current configuration file and the running server")}
		}
		return report(stdout, st, hash, *verbose)
	}

	// Note the attempt counter of the server we are about to signal, then signal and wait for a newer finished one.
	var base uint64
	if st, err := app.ReadReloadStatus(dataDir); err == nil && st.PID == pid {
		base = st.Attempt
	}
	if err := env.signal(pid); err != nil {
		return &exitError{code: reloadExitNoResult, err: fmt.Errorf("cannot signal pid %d: %w", pid, err)}
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	tick := time.NewTicker(env.poll)
	defer tick.Stop()
	for {
		if st, err := app.ReadReloadStatus(dataDir); err == nil && st.PID == pid && st.State == "idle" && st.Attempt > base && st.Last != nil {
			// An attempt without a hash loaded nothing (refused, or a read error on the server's side); any other
			// result counts only for our file bytes.
			if st.Last.Result == app.ReloadRefused || st.Last.FileSHA256 == "" || st.Last.FileSHA256 == hash {
				return report(stdout, st, hash, *verbose)
			}
		}
		select {
		case <-ctx.Done():
			return &exitError{code: reloadExitNoResult, err: fmt.Errorf("no result for this file within %s (the server may still be starting, busy, or reading a different file)", *timeout)}
		case <-tick.C:
		}
	}
}

// verifyIdentity checks that holder, a PID read from the lock file, is the process the status file describes: same PID
// namespace as this CLI, and the same boot and start ticks the server recorded. Nothing is signalled on a mismatch. Where /proc is
// not available there is nothing to compare and the check is skipped.
func verifyIdentity(env reloadEnv, st *app.ReloadStatus, holder int) error {
	unverifiable := func(err error) error { return &identityUnverifiableError{err: err} }
	if !env.supported {
		return nil
	}
	own, err := env.ownNS()
	if err != nil || own == "" {
		return unverifiable(errors.New("cannot determine this process's PID namespace; nothing signalled"))
	}
	// The boot id is kernel-wide, so it is compared first: a status file from before a reboot is stale whatever the PID
	// namespace or the readability of the holder's start ticks.
	if st.BootID != "" {
		if boot, err := env.bootID(); err == nil && boot != "" && boot != st.BootID {
			return fmt.Errorf("pid %d is not the process the reload status describes (status file from before a reboot); nothing signalled", holder)
		}
	}
	if st.PIDNS == "" || st.StartTicks == 0 || st.BootID == "" {
		return unverifiable(errors.New("the server's status file has no process identity (it predates the identity check, or it could not read /proc); restart the server; nothing signalled"))
	}
	if st.PIDNS != own {
		return unverifiable(errors.New("run hallpass reload inside the server's PID namespace/container; nothing signalled"))
	}
	boot, err := env.bootID()
	if err != nil || boot == "" {
		return unverifiable(errors.New("cannot read the kernel boot id; nothing signalled"))
	}
	ticks, err := env.startTicks(holder)
	if err != nil {
		return unverifiable(fmt.Errorf("cannot read the start time of pid %d; nothing signalled", holder))
	}
	if boot != st.BootID || ticks != st.StartTicks {
		return fmt.Errorf("pid %d is not the process the reload status describes (stale status or reused PID); nothing signalled", holder)
	}
	return nil
}

// identityUnverifiableError marks an identity check that could not be completed, as opposed to one that found a
// different process. "hallpass reload --status" tolerates it (nothing is signalled); a signalling reload does not.
type identityUnverifiableError struct{ err error }

func (e *identityUnverifiableError) Error() string { return e.err.Error() }
func (e *identityUnverifiableError) Unwrap() error { return e.err }

// matches reports whether the status describes a finished attempt of the running server for this file.
func matches(st *app.ReloadStatus, pid int, hash string) bool {
	return st.PID == pid && st.Last != nil && st.Last.FileSHA256 == hash
}

// report prints a finished attempt and maps it to the exit code. Only key paths and error classes are printed.
func report(stdout io.Writer, st *app.ReloadStatus, hash string, verbose bool) error {
	l := st.Last
	msg := fmt.Sprintf("reload %s (generation %d)", l.Result, l.Generation)
	if l.ErrorClass != "" {
		msg += ": " + l.ErrorClass
	}
	if len(l.Keys) > 0 {
		msg += ": " + joinKeys(l.Keys)
	}
	fmt.Fprintln(stdout, msg)
	if verbose {
		fmt.Fprintf(stdout, "pid=%d attempt=%d file_sha256=%s started=%s finished=%s\n", st.PID, st.Attempt, hash,
			l.StartedAt.Format(time.RFC3339), l.FinishedAt.Format(time.RFC3339))
	}
	switch l.Result {
	case app.ReloadApplied, app.ReloadUnchanged:
		return nil
	case app.ReloadRejected:
		if l.ErrorClass == config.ReloadRestartRequired {
			return &exitError{code: reloadExitRestartNeeded, err: errors.New("restart required: the file changes restart-only keys; the old configuration stays")}
		}
		return &exitError{code: reloadExitInvalid, err: errors.New("reload rejected: the old configuration stays")}
	default:
		return &exitError{code: reloadExitNoResult, err: fmt.Errorf("reload %s", l.Result)}
	}
}

func joinKeys(keys []string) string {
	s := ""
	for i, k := range keys {
		if i > 0 {
			s += ", "
		}
		s += k
	}
	return s
}

// describeReloadErr gives the class and key path only: messages may quote configuration values.
func describeReloadErr(err error) string {
	var re *config.ReloadError
	if errors.As(err, &re) {
		if re.Key != "" {
			return re.Class + ": " + re.Key
		}
		return re.Class
	}
	return "invalid configuration"
}
