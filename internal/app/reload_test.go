package app

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics/metricstest"
)

// reloadLogBuf is a log sink safe for concurrent use.
type reloadLogBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *reloadLogBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *reloadLogBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type reloadEnv struct {
	a     *App
	path  string
	dir   string
	log   *reloadLogBuf
	audit string
}

// reloadYAML renders a configuration file; extra lines are appended verbatim.
func reloadYAML(dir string, extra string) string {
	return fmt.Sprintf("log:\n  audit_file: %s\nshutdown:\n  drain_timeout: 200ms\nmode: development\npublic_url: https://hallpass.example.com\nkek:\n  file: \"\"\ndata_dir: %s\nhttp:\n  listen: \"127.0.0.1:0\"\n%s", filepath.Join(dir, "audit.jsonl"), filepath.Join(dir, "data"), extra)
}

func newReloadEnv(t *testing.T, extra string, opts ...Option) *reloadEnv {
	t.Helper()
	dir := t.TempDir()
	e := &reloadEnv{dir: dir, path: filepath.Join(dir, "hallpass.yaml"), log: &reloadLogBuf{}, audit: filepath.Join(dir, "audit.jsonl")}
	e.write(t, extra)
	cfg, err := config.Load(e.path, nil)
	must(t, err)
	logger := slog.New(slog.NewTextHandler(e.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	opts = append([]Option{WithReloadSource(e.path, nil)}, opts...)
	e.a, err = New(context.Background(), cfg, logger, opts...)
	must(t, err)
	t.Cleanup(func() { _ = e.a.Close() })
	return e
}

func (e *reloadEnv) write(t *testing.T, extra string) {
	t.Helper()
	must(t, os.WriteFile(e.path, []byte(reloadYAML(e.dir, extra)), 0o600))
}

// observed is everything a reload may write that must not carry ranges or error text.
func (e *reloadEnv) observed(t *testing.T) string {
	t.Helper()
	au, _ := os.ReadFile(e.audit)
	st, err := os.ReadFile(filepath.Join(e.a.Cfg.DataDir, "reload-status.json"))
	must(t, err)
	return string(au) + "\n" + e.log.String() + "\n" + string(st)
}

func (e *reloadEnv) auditLines(t *testing.T, action string) []string {
	t.Helper()
	b, _ := os.ReadFile(e.audit)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.Contains(l, `"action":"`+action+`"`) {
			out = append(out, l)
		}
	}
	return out
}

func TestReloadApplies(t *testing.T) {
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n  source_addresses: [\"203.0.113.1\"]\ngit:\n  lfs:\n    allow_cidrs: [\"192.0.2.0/24\"]\n")
	if got := e.a.Guard.Snapshot().Allow; len(got) != 1 || got[0].String() != "198.51.100.0/24" {
		t.Fatalf("start egress: %v", got)
	}
	gen0 := e.a.Generation()

	e.write(t, "egress:\n  allow_cidrs: [\"198.18.0.0/15\", \"198.51.100.0/24\"]\n  allow_special_cidrs: [\"198.18.7.7/32\"]\n  source_addresses: [\"203.0.113.2\"]\ngit:\n  lfs:\n    allow_cidrs: [\"192.0.2.128/25\"]\n")
	o, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	if o.Result != ReloadApplied || o.Attempt != 1 || o.Generation != gen0+1 || o.FileSHA256 == "" {
		t.Fatalf("outcome: %+v", o)
	}
	if got := e.a.Guard.Snapshot(); len(got.Allow) != 2 || len(got.Special) != 1 || got.Special[0].String() != "198.18.7.7/32" {
		t.Fatalf("egress after: %+v", got)
	}
	if got := e.a.lfsGuard.Snapshot().Allow; len(got) != 1 || got[0].String() != "192.0.2.128/25" {
		t.Fatalf("lfs after: %v", got)
	}
	if got := e.a.Credentials.SourceAddresses(); len(got) != 1 || got[0] != "203.0.113.2" {
		t.Fatalf("source addresses: %v", got)
	}
	if e.a.Generation() != gen0+1 {
		t.Fatalf("generation %d", e.a.Generation())
	}
	m := e.a.Metrics
	if metricstest.Value(t, m, "hallpass_config_reloads_total", "result", "applied") != 1 ||
		metricstest.Value(t, m, "hallpass_config_last_reload_successful") != 1 ||
		metricstest.Value(t, m, "hallpass_config_last_reload_timestamp_seconds") == 0 ||
		metricstest.Value(t, m, "hallpass_config_last_successful_reload_timestamp_seconds") == 0 {
		t.Fatal("metrics after an applied reload")
	}
	lines := e.auditLines(t, "config.reloaded")
	if len(lines) != 1 || !strings.Contains(lines[0], `"changed":true`) || !strings.Contains(lines[0], `"file_sha256":"`+o.FileSHA256) ||
		!strings.Contains(lines[0], `"trigger":"signal"`) || !strings.Contains(lines[0], "egress.allow_cidrs") {
		t.Fatalf("audit: %v", lines)
	}
	st, err := ReadReloadStatus(e.a.Cfg.DataDir)
	must(t, err)
	if st.PID != os.Getpid() || st.Attempt != 1 || st.State != "idle" || st.Last == nil || st.Last.FileSHA256 != o.FileSHA256 ||
		st.Last.Result != ReloadApplied || st.Last.Generation != gen0+1 {
		t.Fatalf("status: %+v %+v", st, st.Last)
	}
	if fi, _ := os.Stat(filepath.Join(e.a.Cfg.DataDir, "reload-status.json")); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("status file mode: %v", fi)
	}

	// The next reload compares with what was applied, not with the start: no change.
	o, err = e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	if o.Result != ReloadUnchanged || o.Generation != gen0+1 || o.Attempt != 2 {
		t.Fatalf("second reload: %+v", o)
	}
	if lines := e.auditLines(t, "config.reloaded"); len(lines) != 2 || !strings.Contains(lines[1], `"changed":false`) {
		t.Fatalf("audit after unchanged: %v", lines)
	}
	if metricstest.Value(t, m, "hallpass_config_reloads_total", "result", "unchanged") != 1 {
		t.Fatal("unchanged metric")
	}

	// Nothing of the ranges is in the plain audit details, the log or the status file.
	all := e.observed(t)
	for _, s := range []string{"198.18.", "198.51.100", "192.0.2.", "203.0.113.", "198.18.7.7"} {
		if strings.Contains(all, s) {
			t.Errorf("%q appears in audit, log or status output", s)
		}
	}
}

// EgressState (GET /system/egress) shows the running guards and the reload state before and after reloads, and the
// error of a rejected attempt is a class and key path only.
func TestEgressStateFollowsReloads(t *testing.T) {
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	st := e.a.EgressState()
	if len(st.Egress.AllowCIDRs) != 1 || st.Egress.AllowCIDRs[0] != "198.51.100.0/24" || !st.GitLFS.Enabled || !st.APIProxy.Enabled ||
		st.Reload.Generation != 1 || st.Reload.Attempt != 0 || st.Reload.LastResult != nil || st.Reload.LoadedAt.IsZero() {
		t.Fatalf("start: %+v", st)
	}

	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\n  source_addresses: [\"203.0.113.9\"]\n")
	_, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	st = e.a.EgressState()
	if len(st.Egress.AllowCIDRs) != 1 || st.Egress.AllowCIDRs[0] != "203.0.113.0/24" || len(st.SourceAddresses) != 1 || st.SourceAddresses[0] != "203.0.113.9" ||
		st.Reload.Generation != 2 || st.Reload.Attempt != 1 || st.Reload.LastResult == nil || *st.Reload.LastResult != ReloadApplied ||
		st.Reload.LastError != nil || st.Reload.LastAppliedAt == nil || st.Reload.LastAttemptAt == nil {
		t.Fatalf("after applied: %+v", st)
	}

	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\nssh:\n  dial_timeout: 7s\n")
	if _, err := e.a.Reload(context.Background(), ReloadTriggerSignal); err == nil {
		t.Fatal("restart-only change accepted")
	}
	st = e.a.EgressState()
	if st.Reload.Generation != 2 || st.Reload.Attempt != 2 || *st.Reload.LastResult != ReloadRejected || st.Reload.LastError == nil ||
		*st.Reload.LastError != config.ReloadRestartRequired+": ssh.dial_timeout" || st.Reload.LastAppliedAt == nil ||
		len(st.Egress.AllowCIDRs) != 1 || st.Egress.AllowCIDRs[0] != "203.0.113.0/24" {
		t.Fatalf("after rejected: %+v", st)
	}

	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.77/33\"]\n")
	_, _ = e.a.Reload(context.Background(), ReloadTriggerSignal)
	st = e.a.EgressState()
	if st.Reload.LastError == nil || strings.Contains(*st.Reload.LastError, "203.0.113.77") || !strings.HasSuffix(*st.Reload.LastError, "egress.allow_cidrs") {
		t.Fatalf("last_error: %v", st.Reload.LastError)
	}
}

// git_lfs.enabled follows the configuration, and the generation served is the one published with the last_* fields.
func TestEgressStateLFSEnabledAndGenerationInvariant(t *testing.T) {
	e := newReloadEnv(t, "git:\n  lfs:\n    enabled: false\negress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	if st := e.a.EgressState(); st.GitLFS.Enabled {
		t.Fatalf("git_lfs.enabled = true with git.lfs.enabled: false")
	}
	e = newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	if st := e.a.EgressState(); !st.GitLFS.Enabled {
		t.Fatalf("git_lfs.enabled = false by default")
	}
	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\n")
	_, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	// The published view carries its own generation: advancing the live counter alone changes nothing a GET shows.
	e.a.reload.gen.Add(5)
	st := e.a.EgressState()
	if st.Reload.Generation != 2 || st.Reload.Attempt != 1 || st.Reload.LastResult == nil || *st.Reload.LastResult != ReloadApplied {
		t.Fatalf("generation not tied to the published attempt: %+v", st.Reload)
	}
}

func TestReloadRejections(t *testing.T) {
	const start = "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n"
	cases := []struct {
		name    string
		file    func(e *reloadEnv, t *testing.T)
		class   string
		key     string
		secrets []string
	}{
		{"invalid cidr", func(e *reloadEnv, t *testing.T) {
			e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.77/33\"]\n")
		}, config.ReloadInvalidValue, "egress.allow_cidrs", []string{"203.0.113.77"}},
		{"restart only", func(e *reloadEnv, t *testing.T) {
			e.write(t, start+"ssh:\n  dial_timeout: 7s\n")
		}, config.ReloadRestartRequired, "ssh.dial_timeout", nil},
		{"mixed", func(e *reloadEnv, t *testing.T) {
			e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\nssh:\n  dial_timeout: 7s\n")
		}, config.ReloadRestartRequired, "ssh.dial_timeout", []string{"203.0.113.0"}},
		{"unknown key", func(e *reloadEnv, t *testing.T) {
			e.write(t, start+"egres:\n  allow_cidrs: [\"203.0.113.9/32\"]\n")
		}, config.ReloadUnknownKey, "egres", []string{"203.0.113.9"}},
		{"parse error", func(e *reloadEnv, t *testing.T) {
			e.write(t, start+"egress: [203.0.113.5/32\n")
		}, config.ReloadParseError, "", []string{"203.0.113.5"}},
		{"unreadable", func(e *reloadEnv, t *testing.T) { must(t, os.Remove(e.path)) }, config.ReloadReadError, "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newReloadEnv(t, start)
			gen := e.a.Generation()
			c.file(e, t)
			o, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
			if err == nil || o.Result != ReloadRejected || o.ErrorClass != c.class {
				t.Fatalf("outcome %+v err %v", o, err)
			}
			if c.key != "" && !strings.Contains(strings.Join(o.ErrorKeys, ","), c.key) {
				t.Fatalf("error keys %v, want %s", o.ErrorKeys, c.key)
			}
			if got := e.a.Guard.Snapshot().Allow; len(got) != 1 || got[0].String() != "198.51.100.0/24" || e.a.Generation() != gen {
				t.Fatalf("old policy changed: %v gen %d", got, e.a.Generation())
			}
			if metricstest.Value(t, e.a.Metrics, "hallpass_config_reloads_total", "result", "rejected") != 1 ||
				metricstest.Value(t, e.a.Metrics, "hallpass_config_last_reload_successful") != 0 {
				t.Fatal("metrics after a rejection")
			}
			lines := e.auditLines(t, "config.reload_failed")
			if len(lines) != 1 || !strings.Contains(lines[0], `"error_class":"`+c.class+`"`) || !strings.Contains(lines[0], `"outcome":"failure"`) {
				t.Fatalf("audit: %v", lines)
			}
			st, err := ReadReloadStatus(e.a.Cfg.DataDir)
			must(t, err)
			if st.Last == nil || st.Last.Result != ReloadRejected || st.Last.ErrorClass != c.class {
				t.Fatalf("status: %+v", st)
			}
			if c.class != config.ReloadReadError && st.Last.FileSHA256 == "" {
				t.Fatal("the status of a rejected file has no hash")
			}
			all := e.observed(t)
			for _, s := range c.secrets {
				if strings.Contains(all, s) {
					t.Errorf("%q appears in audit, log or status output", s)
				}
			}
		})
	}
}

func TestReloadAPIProxyDisabled(t *testing.T) {
	e := newReloadEnv(t, "api_proxy:\n  enabled: false\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	if e.a.apiGuard != nil {
		t.Fatal("api guard exists with the proxy disabled")
	}
	if st := e.a.EgressState(); st.APIProxy.Enabled || len(st.APIProxy.AllowCIDRs) != 1 || st.APIProxy.AllowCIDRs[0] != "198.51.100.0/24" {
		t.Fatalf("state with the proxy disabled: %+v", st.APIProxy)
	}
	e.write(t, "api_proxy:\n  enabled: false\n  allow_cidrs: [\"198.51.100.0/24\", \"203.0.113.0/24\"]\n")
	o, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	if o.Result != ReloadApplied || len(o.Changed) == 0 || o.Changed[0] != "api_proxy.allow_cidrs" {
		t.Fatalf("outcome: %+v", o)
	}
	if st := e.a.EgressState(); st.APIProxy.Enabled || len(st.APIProxy.AllowCIDRs) != 2 {
		t.Fatalf("state after reload with the proxy disabled: %+v", st.APIProxy)
	}
}

func TestReloadAPIProxyEnabled(t *testing.T) {
	e := newReloadEnv(t, "api_proxy:\n  enabled: true\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	if e.a.apiGuard == nil {
		t.Fatal("no api guard")
	}
	e.write(t, "api_proxy:\n  enabled: true\n  allow_cidrs: [\"203.0.113.0/24\"]\n")
	_, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	if got := e.a.apiGuard.Snapshot().Allow; len(got) != 1 || got[0].String() != "203.0.113.0/24" {
		t.Fatalf("api guard: %v", got)
	}
}

func TestReloadRefusedWhileStopping(t *testing.T) {
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\n")
	e.a.reload.stopping.Store(true)
	o, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	if err == nil || o.Result != ReloadRefused || o.ErrorClass != config.ReloadRefused || o.Reason != "shutting_down" {
		t.Fatalf("outcome %+v err %v", o, err)
	}
	if got := e.a.Guard.Snapshot().Allow; got[0].String() != "198.51.100.0/24" {
		t.Fatalf("swapped during shutdown: %v", got)
	}
	if o.FileSHA256 != "" {
		t.Fatal("the file was read during shutdown")
	}
	if lines := e.auditLines(t, "config.reload_failed"); len(lines) != 1 || !strings.Contains(lines[0], `"shutting_down"`) {
		t.Fatalf("audit: %v", lines)
	}
	if metricstest.Value(t, e.a.Metrics, "hallpass_config_reloads_total", "result", "refused") != 1 {
		t.Fatal("refused metric")
	}
}

func waitReload(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (e *reloadEnv) attempts() uint64 {
	e.a.reload.mu.Lock()
	defer e.a.reload.mu.Unlock()
	return e.a.reload.attempt
}

func serveReloadEnv(t *testing.T, e *reloadEnv) (stop func() error) {
	t.Helper()
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.a.Serve(ctx, ln) }()
	var once sync.Once
	var res error
	stop = func() error {
		once.Do(func() { cancel(); res = <-done })
		return res
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func TestReloadSignalDuringStartupAppliesOnceServing(t *testing.T) {
	sig := make(chan os.Signal, 1)
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n", WithReloadSignals(sig))
	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\n")
	sig <- os.Interrupt // buffered before the gateway serves
	if e.attempts() != 0 {
		t.Fatal("reloaded before serving")
	}
	serveReloadEnv(t, e)
	waitReload(t, "the buffered signal to reload", func() bool { return e.attempts() == 1 })
	waitReload(t, "the applied policy", func() bool { return e.a.Guard.Snapshot().Allow[0].String() == "203.0.113.0/24" })
}

func TestReloadBurstOfSignalsEndsInAtMostTwoReloads(t *testing.T) {
	sig := make(chan os.Signal, 1)
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n", WithReloadSignals(sig))
	serveReloadEnv(t, e)
	// Hold the reload mutex so the first reload blocks; the channel (like signal.Notify) drops what does not fit.
	e.a.reload.mu.Lock()
	for range 50 {
		select {
		case sig <- os.Interrupt:
		default:
		}
	}
	e.a.reload.mu.Unlock()
	waitReload(t, "a reload", func() bool { return e.attempts() >= 1 })
	time.Sleep(200 * time.Millisecond)
	if n := e.attempts(); n < 1 || n > 2 {
		t.Fatalf("%d reloads for a burst", n)
	}
}

func TestReloadSignalDuringDrainIsRefused(t *testing.T) {
	sig := make(chan os.Signal, 1)
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n", WithReloadSignals(sig))
	e.a.Cfg.Shutdown.DrainTimeout = config.Duration(30 * time.Second) // long: the held connection keeps Serve draining
	ln, err := Listen(context.Background(), "127.0.0.1:0")
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.a.Serve(ctx, ln) }()
	t.Cleanup(cancel)
	conn, err := net.Dial("tcp", ln.Addr().String())
	must(t, err)
	defer conn.Close()
	waitReload(t, "serving", func() bool { return strings.Contains(e.log.String(), "hallpass serving") })
	time.Sleep(300 * time.Millisecond) // let the server register the connection
	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\n")
	cancel() // Serve stops listening and enters the drain with one open connection
	waitReload(t, "the drain", func() bool { return strings.Contains(e.log.String(), "draining") })
	sig <- os.Interrupt
	waitReload(t, "the refused attempt", func() bool { return e.attempts() == 1 })
	if got := e.a.Guard.Snapshot().Allow; got[0].String() != "198.51.100.0/24" {
		t.Fatalf("swapped during drain: %v", got)
	}
	if lines := e.auditLines(t, "config.reload_failed"); len(lines) != 1 || !strings.Contains(lines[0], "shutting_down") {
		t.Fatalf("audit: %v", lines)
	}
	_ = conn.Close()
	select {
	case err := <-done:
		_ = err
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return")
	}
}

func TestReloadGaugeStartsAtOne(t *testing.T) {
	e := newReloadEnv(t, "")
	if metricstest.Value(t, e.a.Metrics, "hallpass_config_last_reload_successful") != 1 {
		t.Fatal("the gauge must read 1 before any reload, so an alert on == 0 stays quiet at start")
	}
	e.write(t, "egress:\n  allow_cidrs: [\"not a cidr\"]\n")
	_, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	if err == nil || metricstest.Value(t, e.a.Metrics, "hallpass_config_last_reload_successful") != 0 {
		t.Fatalf("a rejected reload must drop the gauge to 0: %v", err)
	}
}

func TestReloadAuditCountsSourceAddressesAndDisabledAPIProxy(t *testing.T) {
	e := newReloadEnv(t, "egress:\n  source_addresses: [\"203.0.113.1\", \"203.0.113.2\"]\napi_proxy:\n  enabled: false\n  allow_cidrs: [\"198.51.100.0/24\"]\n")
	if e.a.apiGuard != nil {
		t.Fatal("api proxy should be disabled")
	}
	e.write(t, "egress:\n  source_addresses: [\"203.0.113.2\", \"203.0.113.3\"]\napi_proxy:\n  enabled: false\n  allow_cidrs: [\"203.0.113.0/24\", \"198.51.100.0/24\"]\n")
	o, err := e.a.Reload(context.Background(), ReloadTriggerSignal)
	must(t, err)
	if c := o.Counts["egress.source_addresses"]; c.Added != 1 || c.Removed != 1 {
		t.Fatalf("source address counts: %+v", o.Counts)
	}
	if c := o.Counts["api_proxy.allow_cidrs"]; c.Added != 1 || c.Removed != 0 {
		t.Fatalf("disabled api proxy counts: %+v", o.Counts)
	}
	lines := e.auditLines(t, "config.reloaded")
	if len(lines) != 1 || !strings.Contains(lines[0], "egress.source_addresses") || !strings.Contains(lines[0], "api_proxy.allow_cidrs") {
		t.Fatalf("audit: %v", lines)
	}
}

func TestServeWritesIdleStatusAtStart(t *testing.T) {
	e := newReloadEnv(t, "")
	must(t, os.WriteFile(filepath.Join(e.a.Cfg.DataDir, "reload-status.json"), []byte(`{"pid":1,"state":"running","attempt":9}`), 0o600))
	serveReloadEnv(t, e)
	waitReload(t, "the status file", func() bool {
		st, err := ReadReloadStatus(e.a.Cfg.DataDir)
		return err == nil && st.PID == os.Getpid() && st.State == "idle" && st.Attempt == 0
	})
}

// A read between the swap of the guards and the end of the attempt shows the old lists with the old generation; once
// the attempt is published it shows both new (ADR-0069 §3).
func TestEgressStateIsOneSnapshotAcrossAReload(t *testing.T) {
	e := newReloadEnv(t, "egress:\n  allow_cidrs: [\"198.51.100.0/24\"]\n  source_addresses: [\"203.0.113.1\"]\n")
	old := e.a.EgressState()
	if old.Reload.Generation != 1 || len(old.Egress.AllowCIDRs) != 1 || old.Egress.AllowCIDRs[0] != "198.51.100.0/24" ||
		len(old.SourceAddresses) != 1 || old.SourceAddresses[0] != "203.0.113.1" {
		t.Fatalf("startup: %+v", old)
	}

	e.write(t, "egress:\n  allow_cidrs: [\"203.0.113.0/24\"]\n  source_addresses: [\"203.0.113.2\"]\n")
	r := &e.a.reload
	r.mu.Lock()
	r.attempt++
	o := &ReloadOutcome{Attempt: r.attempt, StartedAt: e.a.Clock.Now(), Generation: r.gen.Load()}
	e.a.reloadLocked(context.Background(), o, map[string]any{})
	if o.Result != ReloadApplied || e.a.Guard.Snapshot().Allow[0].String() != "203.0.113.0/24" {
		r.mu.Unlock()
		t.Fatalf("outcome: %+v", o)
	}
	mid := e.a.EgressState() // the guards are swapped, finishReload has not run
	r.mu.Unlock()
	if mid.Reload.Generation != 1 || mid.Reload.Attempt != 0 || len(mid.Egress.AllowCIDRs) != 1 || mid.Egress.AllowCIDRs[0] != "198.51.100.0/24" ||
		len(mid.SourceAddresses) != 1 || mid.SourceAddresses[0] != "203.0.113.1" {
		t.Fatalf("between swap and publish: %+v", mid)
	}

	if _, err := e.a.finishReload(context.Background(), ReloadTriggerSignal, o, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	st := e.a.EgressState()
	if st.Reload.Generation != 2 || len(st.Egress.AllowCIDRs) != 1 || st.Egress.AllowCIDRs[0] != "203.0.113.0/24" ||
		len(st.SourceAddresses) != 1 || st.SourceAddresses[0] != "203.0.113.2" {
		t.Fatalf("after publish: %+v", st)
	}
}
