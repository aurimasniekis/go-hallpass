package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/httpapi"
	"github.com/aurimasniekis/go-hallpass/internal/procident"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// Results of a reload attempt (the result label of hallpass_config_reloads_total, ADR-0069 §4).
const (
	ReloadApplied   = "applied"
	ReloadUnchanged = "unchanged"
	ReloadRejected  = "rejected"
	ReloadRefused   = "refused"
)

// Reload trigger names (the plain audit detail "trigger").
const ReloadTriggerSignal = "signal"

// Reload status file states.
const (
	reloadStateIdle    = "idle"
	reloadStateRunning = "running"
)

// reloadState is the reload bookkeeping of an App. mu serialises reloads and guards everything but the atomics.
type reloadState struct {
	mu       sync.Mutex
	path     string
	environ  []string
	signals  <-chan os.Signal
	running  *config.Config // the configuration last applied: the next reload compares against it
	attempt  uint64
	last     *ReloadLast
	started  time.Time // when the process started (kernel view), else when the App was built
	pidNS    string    // identity of the PID namespace, empty when unknown
	ticks    uint64    // raw starttime ticks of this process (/proc/self/stat field 22), 0 when unknown
	bootID   string    // kernel boot ID, empty when unknown
	stopping atomic.Bool
	gen      atomic.Uint64
	// lastApplied is the end of the last attempt that applied a change; guarded by mu.
	lastApplied time.Time
	// pub is the view GET /system/egress serves, replaced as a whole at the end of every attempt so a read never
	// waits for a reload in progress and never sees a half-updated state.
	pub atomic.Pointer[reloadPub]
}

// reloadPub is the published reload state: key paths and error classes only (ADR-0069 §4).
type reloadPub struct {
	generation               uint64 // published together with the last_* fields, so a read never mixes two attempts
	attempt                  uint64
	lastAttempt, lastApplied *time.Time
	lastResult, lastError    *string
	apiAllow, apiSpecial     []string // the api_proxy lists of the running configuration, shown while the API proxy is off
	// The lists of the running guards and the source addresses, snapshotted with the generation so a read never
	// shows new lists with an old generation or last_* fields.
	egress, lfs, api httpapi.EgressLists
	sourceAddresses  []string
}

func (r *reloadState) init(cfg *config.Config, now time.Time) {
	r.running, r.started = cfg, now
	// Real process identity for "hallpass reload" (ADR-0069 §1.2); without /proc the CLI cannot verify either.
	if t, err := procident.StartTime(os.Getpid()); err == nil {
		r.started = t
	}
	r.pidNS, _ = procident.PIDNamespace()
	r.ticks, _ = procident.StartTicks(os.Getpid())
	r.bootID, _ = procident.BootID()
	r.gen.Store(1)
}

// publishReload replaces the view served by the API with a snapshot of the guards, the source addresses and the reload
// state. Callers hold the reload mutex (or run before serving).
func (a *App) publishReload() {
	r := &a.reload
	lists := func(g *egress.Guard) httpapi.EgressLists {
		l := listStrings(g.Snapshot().Lists)
		return httpapi.EgressLists{AllowCIDRs: l["allow_cidrs"], AllowSpecialCIDRs: l["allow_special_cidrs"]}
	}
	p := &reloadPub{attempt: r.attempt, generation: r.gen.Load()}
	p.egress, p.lfs = lists(a.Guard), lists(a.lfsGuard)
	if a.apiGuard != nil {
		p.api = lists(a.apiGuard)
	}
	p.sourceAddresses = slices.Clone(a.Credentials.SourceAddresses())
	if r.running != nil {
		p.apiAllow = slices.Clone(r.running.APIProxy.AllowCIDRs)
		p.apiSpecial = slices.Clone(r.running.APIProxy.AllowSpecialCIDRs)
	}
	if l := r.last; l != nil {
		at, res := l.FinishedAt, l.Result
		p.lastAttempt, p.lastResult = &at, &res
		if l.Result == ReloadRejected || l.Result == ReloadRefused {
			e := l.ErrorClass
			if len(l.Keys) > 0 {
				e += ": " + strings.Join(l.Keys, ", ")
			}
			p.lastError = &e
		}
	}
	if !r.lastApplied.IsZero() {
		at := r.lastApplied
		p.lastApplied = &at
	}
	r.pub.Store(p)
}

// EgressState returns what GET /api/v1/system/egress serves: the lists of the running guards (not a startup copy),
// the source addresses and the reload state. It never blocks on a reload in progress.
func (a *App) EgressState() httpapi.EgressState {
	r := &a.reload
	st := httpapi.EgressState{
		GitLFS: httpapi.EgressGuardState{Enabled: a.Cfg.Git.LFS.Enabled},
		Reload: httpapi.EgressReload{Generation: 1, LoadedAt: r.started},
	}
	pub := r.pub.Load()
	if pub == nil {
		return st
	}
	st.Egress, st.SourceAddresses = pub.egress, pub.sourceAddresses
	st.GitLFS.EgressLists = pub.lfs
	if a.apiGuard != nil {
		st.APIProxy = httpapi.EgressGuardState{Enabled: true, EgressLists: pub.api}
	} else {
		st.APIProxy.AllowCIDRs, st.APIProxy.AllowSpecialCIDRs = pub.apiAllow, pub.apiSpecial
	}
	st.Reload.Generation, st.Reload.Attempt = pub.generation, pub.attempt
	st.Reload.LastAttemptAt, st.Reload.LastResult = pub.lastAttempt, pub.lastResult
	st.Reload.LastError, st.Reload.LastAppliedAt = pub.lastError, pub.lastApplied
	return st
}

// ReloadOutcome is the result of one reload attempt. It holds key paths, error classes and counts, never ranges or
// error text (ADR-0069 §4).
type ReloadOutcome struct {
	Attempt    uint64
	Result     string
	Generation uint64
	FileSHA256 string
	// Changed lists the reloadable keys whose value differs from the running configuration; Shadowed the keys whose
	// environment override wins over the file.
	Changed, Shadowed []string
	// ErrorClass is a config.Reload* class for a rejected or refused attempt; ErrorKeys the key paths involved.
	ErrorClass string
	ErrorKeys  []string
	// Reason is set for a refused attempt: shutting_down.
	Reason string
	// Counts holds the added and removed ranges per list, for the lists that changed.
	Counts map[string]ListCount
	// ChannelsEnded is how many live SSH channels the enforcer ended because the new egress policy denies their
	// destination (reason egress_changed). ServersDenied is how many inventory servers have a stored IP address the
	// new egress policy denies (host names are not resolved for this); -1 when they could not be counted. Both are set
	// for an applied attempt only.
	ChannelsEnded int
	ServersDenied int
	StartedAt     time.Time
	FinishedAt    time.Time
}

// ListCount is how many ranges one list gained and lost.
type ListCount struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// Err returns a sanitized error (class and key path only) for a rejected or refused attempt, nil otherwise.
func (o *ReloadOutcome) Err() error {
	if o.Result != ReloadRejected && o.Result != ReloadRefused {
		return nil
	}
	if len(o.ErrorKeys) > 0 {
		return fmt.Errorf("reload %s: %s: %s", o.Result, o.ErrorClass, strings.Join(o.ErrorKeys, ", "))
	}
	return fmt.Errorf("reload %s: %s", o.Result, o.ErrorClass)
}

// ReloadLast is the last finished attempt as written to the status file: no ranges and no error text.
type ReloadLast struct {
	FileSHA256 string    `json:"file_sha256,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
	Result     string    `json:"result"`
	ErrorClass string    `json:"error_class,omitempty"`
	Keys       []string  `json:"keys,omitempty"`
	Generation uint64    `json:"generation"`
}

// ReloadStatus is the content of <data_dir>/reload-status.json, which "hallpass reload" reads (ADR-0069 §4).
type ReloadStatus struct {
	PID       int       `json:"pid"`
	StartedAt time.Time `json:"process_started_at"`
	PIDNS     string    `json:"pid_namespace,omitempty"`
	// StartTicks and BootID identify the process without the wall clock (ADR-0069 §4); omitted when unknown or by
	// servers that predate them.
	StartTicks uint64      `json:"process_start_ticks,omitempty"`
	BootID     string      `json:"boot_id,omitempty"`
	Attempt    uint64      `json:"attempt"`
	State      string      `json:"state"`
	Last       *ReloadLast `json:"last,omitempty"`
}

// ReadReloadStatus reads the reload status file of a data directory.
func ReadReloadStatus(dataDir string) (*ReloadStatus, error) {
	b, err := os.ReadFile(dataDirPath(dataDir)) //nolint:gosec // path inside the operator's data directory
	if err != nil {
		return nil, err
	}
	var st ReloadStatus
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func dataDirPath(dir string) string { return filepath.Join(dir, store.ReloadStatusFile) }

// Generation returns the policy generation: 1 at start, plus one for every reload that applied a change. It is
// published after every guard has been swapped.
func (a *App) Generation() uint64 { return a.reload.gen.Load() }

// reloadGuard is one guard a reload may swap, with the configuration lists that feed it.
type reloadGuard struct {
	name    string // list-name prefix: egress, git.lfs, api_proxy
	g       *egress.Guard
	allow   []string
	special []string
	diff    egress.PolicyDiff
	lists   egress.Lists
	before  egress.Lists
}

// Reload re-reads the configuration file and applies the reloadable keys (ADR-0069 §3): it validates everything
// first, then swaps the guards present (egress, LFS, API when enabled) and the source addresses, then publishes the
// generation. Any error keeps the running configuration. Every attempt writes one audit event, metrics, one log line
// and the status file. The returned error is sanitized (class and key path); the outcome says what happened.
func (a *App) Reload(ctx context.Context, trigger string) (*ReloadOutcome, error) {
	r := &a.reload
	r.mu.Lock()
	defer r.mu.Unlock()
	r.attempt++
	o := &ReloadOutcome{Attempt: r.attempt, StartedAt: a.Clock.Now(), Generation: r.gen.Load()}
	a.writeReloadStatus(reloadStateRunning)
	sensitive := map[string]any{}

	switch {
	case r.stopping.Load():
		o.Result, o.ErrorClass = ReloadRefused, config.ReloadRefused
		o.Reason = "shutting_down"
	default:
		a.reloadLocked(ctx, o, sensitive)
	}
	return a.finishReload(ctx, trigger, o, sensitive)
}

func (a *App) reloadLocked(ctx context.Context, o *ReloadOutcome, sensitive map[string]any) {
	r := &a.reload
	res, err := config.LoadReload(r.path, r.environ, r.running)
	if res != nil {
		o.FileSHA256 = res.FileSHA256
		o.Changed, o.Shadowed = res.Reloadable, res.Shadowed
	}
	if err != nil {
		o.Result, o.ErrorClass = ReloadRejected, config.ReloadInvalidValue
		var re *config.ReloadError
		if errors.As(err, &re) {
			o.ErrorClass, o.ErrorKeys = re.Class, slices.Clone(re.Keys)
			if len(o.ErrorKeys) == 0 && re.Key != "" {
				o.ErrorKeys = []string{re.Key}
			}
		}
		sensitive["error"] = err.Error()
		return
	}
	cfg := res.Config

	// Build every new policy before swapping anything.
	var gs []*reloadGuard
	add := func(name string, g *egress.Guard, allow, special []string) error {
		l, err := egress.ParseLists(allow, special)
		if err != nil {
			return err
		}
		snap := g.Snapshot()
		gs = append(gs, &reloadGuard{name: name, g: g, allow: allow, special: special, lists: l, before: snap.Lists,
			diff: egress.Diff(snap.Lists, l)})
		return nil
	}
	steps := []func() error{
		func() error { return add("egress", a.Guard, cfg.Egress.AllowCIDRs, cfg.Egress.AllowSpecialCIDRs) },
		func() error { return add("git.lfs", a.lfsGuard, cfg.Git.LFS.AllowCIDRs, cfg.Git.LFS.AllowSpecialCIDRs) },
	}
	if a.apiGuard != nil {
		steps = append(steps, func() error {
			return add("api_proxy", a.apiGuard, cfg.APIProxy.AllowCIDRs, cfg.APIProxy.AllowSpecialCIDRs)
		})
	}
	for _, s := range steps {
		if err := s(); err != nil {
			o.Result, o.ErrorClass = ReloadRejected, config.ReloadInvalidValue
			sensitive["error"] = err.Error()
			return
		}
	}
	oldSrc, newSrc := a.Credentials.SourceAddresses(), slices.Clone(cfg.Egress.SourceAddresses)
	srcChanged := !slices.Equal(oldSrc, newSrc)

	changed := len(res.Reloadable) > 0 || srcChanged
	o.Counts = map[string]ListCount{}
	ranges := map[string]any{}
	for _, g := range gs {
		if !g.diff.Empty() {
			changed = true
			o.Counts[g.name+".allow_cidrs"] = ListCount{len(g.diff.Allow.Added), len(g.diff.Allow.Removed)}
			o.Counts[g.name+".allow_special_cidrs"] = ListCount{len(g.diff.Special.Added), len(g.diff.Special.Removed)}
			ranges[g.name] = map[string]any{
				"before":  listStrings(g.before),
				"after":   listStrings(g.lists),
				"added":   listStrings(egress.Lists{Allow: g.diff.Allow.Added, Special: g.diff.Special.Added}),
				"removed": listStrings(egress.Lists{Allow: g.diff.Allow.Removed, Special: g.diff.Special.Removed}),
			}
		}
	}
	if srcChanged {
		ranges["source_addresses"] = map[string]any{"before": oldSrc, "after": newSrc}
		added, removed := 0, 0
		for _, s := range newSrc {
			if !slices.Contains(oldSrc, s) {
				added++
			}
		}
		for _, s := range oldSrc {
			if !slices.Contains(newSrc, s) {
				removed++
			}
		}
		o.Counts["egress.source_addresses"] = ListCount{added, removed}
	}
	if a.apiGuard == nil { // disabled: nothing to swap, but the lists are validated and their change is counted
		oldL, err1 := egress.ParseLists(r.running.APIProxy.AllowCIDRs, r.running.APIProxy.AllowSpecialCIDRs)
		newL, err2 := egress.ParseLists(cfg.APIProxy.AllowCIDRs, cfg.APIProxy.AllowSpecialCIDRs)
		if err1 == nil && err2 == nil {
			if d := egress.Diff(oldL, newL); !d.Empty() {
				o.Counts["api_proxy.allow_cidrs"] = ListCount{len(d.Allow.Added), len(d.Allow.Removed)}
				o.Counts["api_proxy.allow_special_cidrs"] = ListCount{len(d.Special.Added), len(d.Special.Removed)}
			}
		}
	}
	if len(ranges) > 0 {
		sensitive["ranges"] = ranges
	}
	if !changed {
		r.running = cfg
		o.Result = ReloadUnchanged
		return
	}

	for i, g := range gs {
		if err := g.g.Replace(g.allow, g.special); err != nil { // already validated; keep the loud path anyway
			o.Result, o.ErrorClass = ReloadRejected, config.ReloadInvalidValue
			sensitive["error"] = err.Error()
			// A partial swap is not rolled back: guards before this one are already narrowed and their own sweeps ran
			// in Replace. a.Guard is gs[0] (see steps), so i > 0 means it was swapped: live SSH channels must still be
			// checked against it, or they would outlive the narrowing. Unreachable in practice (the lists were parsed
			// above), hence untested.
			if i > 0 && gs[0].g == a.Guard {
				o.ChannelsEnded = a.Enforcer.EgressChanged(ctx, o.StartedAt)
			}
			return
		}
	}
	a.Credentials.SetSourceAddresses(newSrc)
	r.running = cfg
	o.Generation = r.gen.Add(1)
	o.Result = ReloadApplied
	a.enforceNarrowing(ctx, o, gs)
}

// enforceNarrowing applies a swapped policy to what is already connected (ADR-0069 §3, decision a). Every guard has
// been swapped, so every check from here on sees the new policy:
//   - live SSH channels (shell, exec, git, LFS through its SSH upstream) whose destination the egress policy now denies
//     end through the enforcer with reason egress_changed; their destination connections are closed only by the
//     channels' Terminate, never by the guard (a.Guard tracks no connections);
//   - the public guards sweep their tracked HTTP connections again (Replace already swept them; this is a no-op unless
//     a dial raced in, and is cheap), and the API proxy's transport drops its idle connections, so the next request
//     dials through the new policy;
//   - inventory servers whose stored IP address is now denied are counted (they stay; their dials are refused).
func (a *App) enforceNarrowing(ctx context.Context, o *ReloadOutcome, gs []*reloadGuard) {
	o.ChannelsEnded = a.Enforcer.EgressChanged(ctx, o.StartedAt)
	for _, g := range gs {
		if g.g != a.Guard {
			g.g.Sweep()
		}
	}
	if a.APIProxy != nil {
		a.APIProxy.CloseIdleConnections()
	}
	o.ServersDenied = a.serversDenied(ctx)
}

// serversDenied counts the servers whose stored address is an IP the egress policy denies; -1 when the inventory could
// not be read.
func (a *App) serversDenied(ctx context.Context) int {
	srvs, err := a.Inventory.ListServers(ctx)
	if err != nil {
		a.Log.Warn("config reload: servers not counted", slog.String("error_class", "inventory_error"))
		return -1
	}
	n := 0
	for _, s := range srvs {
		ip, err := netip.ParseAddr(strings.Trim(s.Address, "[]"))
		if err == nil && a.Guard.AllowedAddr(ip) != nil {
			n++
		}
	}
	return n
}

func listStrings(l egress.Lists) map[string][]string {
	conv := func(ps []netip.Prefix) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = p.String()
		}
		return out
	}
	return map[string][]string{"allow_cidrs": conv(l.Allow), "allow_special_cidrs": conv(l.Special)}
}

// finishReload records the attempt: audit event, metrics, log line, status file.
func (a *App) finishReload(ctx context.Context, trigger string, o *ReloadOutcome, sensitive map[string]any) (*ReloadOutcome, error) {
	r := &a.reload
	o.FinishedAt = a.Clock.Now()
	ok := o.Result == ReloadApplied || o.Result == ReloadUnchanged
	keys := o.Changed
	if len(o.ErrorKeys) > 0 {
		keys = o.ErrorKeys
	}
	if o.Result == ReloadApplied {
		r.lastApplied = o.FinishedAt
	}
	r.last = &ReloadLast{FileSHA256: o.FileSHA256, StartedAt: o.StartedAt, FinishedAt: o.FinishedAt, Result: o.Result,
		ErrorClass: o.ErrorClass, Keys: slices.Clone(keys), Generation: o.Generation}

	details := map[string]any{"attempt": o.Attempt, "generation": o.Generation, "trigger": trigger, "result": o.Result}
	if o.FileSHA256 != "" {
		details["file_sha256"] = o.FileSHA256
	}
	if len(o.Changed) > 0 {
		details["changed_keys"] = o.Changed
	}
	if len(o.Shadowed) > 0 {
		details["shadowed_keys"] = o.Shadowed
	}
	if len(o.Counts) > 0 {
		details["ranges"] = o.Counts
	}
	if o.Result == ReloadApplied {
		details["channels_ended"] = o.ChannelsEnded
		details["servers_denied"] = o.ServersDenied
	}
	action, outcome := "config.reload_failed", audit.OutcomeFailure
	if ok {
		action, outcome = "config.reloaded", audit.OutcomeSuccess
		details["changed"] = o.Result == ReloadApplied
	} else {
		details["error_class"] = o.ErrorClass
		if len(o.ErrorKeys) > 0 {
			details["error_keys"] = o.ErrorKeys
		}
	}
	if o.Reason != "" {
		details["reason"] = o.Reason
	}
	ev := audit.Event{Actor: audit.System, Action: action, Outcome: outcome, Target: audit.Target{Type: "config", ID: "egress"},
		Details: details}
	if len(sensitive) > 0 {
		ev.Sensitive = sensitive
	}
	actx := context.WithoutCancel(ctx)
	if err := a.Store.W().TxNamed(actx, "config.reload", func(tx *store.Tx) error {
		_, err := a.Audit.Append(actx, tx, ev)
		return err
	}); err != nil {
		a.Log.Error("config reload: audit event not written", slog.Uint64("attempt", o.Attempt), slog.String("error_class", "audit_error"))
	}

	a.Metrics.ConfigReload(o.Result, o.FinishedAt)
	a.publishReload()
	a.writeReloadStatus(reloadStateIdle)

	attrs := []any{slog.Uint64("attempt", o.Attempt), slog.Uint64("generation", o.Generation), slog.String("result", o.Result),
		slog.String("trigger", trigger), slog.String("changed_keys", strings.Join(o.Changed, ","))}
	for name, c := range o.Counts {
		attrs = append(attrs, slog.Int(name+".added", c.Added), slog.Int(name+".removed", c.Removed))
	}
	if o.Result == ReloadApplied {
		attrs = append(attrs, slog.Int("channels_ended", o.ChannelsEnded), slog.Int("servers_denied", o.ServersDenied))
	}
	if ok {
		a.Log.Info("config reloaded", attrs...)
	} else {
		attrs = append(attrs, slog.String("error_class", o.ErrorClass), slog.String("error_keys", strings.Join(o.ErrorKeys, ",")))
		a.Log.Error("config reload failed; the previous configuration stays in force", attrs...)
	}
	for _, k := range o.Shadowed {
		a.Log.Warn("config reload: the file changed a key that an environment variable overrides; the variable wins until a restart",
			slog.String("key", k), slog.String("env", config.EnvPrefix+strings.ToUpper(strings.ReplaceAll(k, ".", "_"))))
	}
	return o, o.Err()
}

// writeReloadStatus rewrites the status file by rename. Callers hold the reload mutex (or run before serving).
func (a *App) writeReloadStatus(state string) {
	r := &a.reload
	st := ReloadStatus{PID: os.Getpid(), StartedAt: r.started, PIDNS: r.pidNS, StartTicks: r.ticks, BootID: r.bootID, Attempt: r.attempt, State: state, Last: r.last}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	final := a.Store.Path(store.ReloadStatusFile)
	tmp := final + ".tmp"
	if err := writeSynced(tmp, b); err != nil {
		_ = os.Remove(tmp)
		a.Log.Warn("reload status file not written", slog.String("error_class", "status_write"))
		return
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		a.Log.Warn("reload status file not written", slog.String("error_class", "status_write"))
	}
}

// writeSynced writes a private file and fsyncs it, so a rename never publishes a torn status.
func writeSynced(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // path inside the data directory
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// writeReloadStatusLocked takes the reload mutex and rewrites the status file (at serve start, so a "running" state
// left by a crash does not survive a restart).
func (a *App) writeReloadStatusLocked(state string) {
	a.reload.mu.Lock()
	defer a.reload.mu.Unlock()
	a.writeReloadStatus(state)
}

// runReloads reloads on every value of the signal channel until ctx ends. A reload that arrives while the gateway
// shuts down is recorded as refused (Reload checks the flag).
func (a *App) runReloads(ctx context.Context) {
	ch := a.reload.signals
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			_, _ = a.Reload(ctx, ReloadTriggerSignal)
		}
	}
}
