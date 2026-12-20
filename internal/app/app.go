// Package app wires HallPass components together and runs the process lifecycle (PLAN §3.4).
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/access"
	"github.com/aurimasniekis/go-hallpass/internal/agents"
	"github.com/aurimasniekis/go-hallpass/internal/apiproxy"
	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/clock"
	"github.com/aurimasniekis/go-hallpass/internal/config"
	"github.com/aurimasniekis/go-hallpass/internal/credentials"
	"github.com/aurimasniekis/go-hallpass/internal/destaudit"
	"github.com/aurimasniekis/go-hallpass/internal/egress"
	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/events"
	"github.com/aurimasniekis/go-hallpass/internal/ids"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/jobs"
	"github.com/aurimasniekis/go-hallpass/internal/keyring"
	"github.com/aurimasniekis/go-hallpass/internal/notify"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/obs/fsstat"
	"github.com/aurimasniekis/go-hallpass/internal/obs/health"
	"github.com/aurimasniekis/go-hallpass/internal/obs/metrics"
	"github.com/aurimasniekis/go-hallpass/internal/oidc"
	"github.com/aurimasniekis/go-hallpass/internal/opauth"
	"github.com/aurimasniekis/go-hallpass/internal/outbox"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/recording"
	"github.com/aurimasniekis/go-hallpass/internal/remotebackup"
	"github.com/aurimasniekis/go-hallpass/internal/sshban"
	"github.com/aurimasniekis/go-hallpass/internal/sshproxy"
	"github.com/aurimasniekis/go-hallpass/internal/store"
	webui "github.com/aurimasniekis/go-hallpass/web"
)

// vacuumPagesPerRun bounds each scheduled incremental vacuum (4 KiB pages, about 8 MiB) so it never holds the single
// writer connection for long.
const vacuumPagesPerRun = 2048

// App holds every long-lived component.
type App struct {
	Cfg    *config.Config
	Log    *slog.Logger
	Clock  clock.Clock
	BootID string

	Store   *store.Store
	Keyring *keyring.Keyring
	Audit   *audit.Writer
	Bus     *eventbus.Bus
	Jobs    *jobs.Runner
	Outbox  *outbox.Outbox
	// Events records audit and session events for Pulse; nil when events.pulse is disabled (ADR-0057).
	Events      *events.Recorder
	Guard       *egress.Guard
	Agents      *agents.Service
	Inventory   *inventory.Service
	Credentials *credentials.Service
	Engine      *policy.Engine
	Policy      *policy.Service
	Access      *access.Service
	Enforcer    *access.Enforcer
	Recording   *recording.Service
	Metrics     *metrics.Metrics
	Health      *health.Checker
	Auth        *opauth.Service
	OIDC        *oidc.Service
	Notify      *notify.Service
	Destaudit   *destaudit.Service
	Bans        *sshban.Service
	Proxy       *sshproxy.Proxy
	// APIService holds API target CAs and credentials; APIProxy serves agents' tunnels (nil when disabled, ADR-0060).
	APIService *apiproxy.Service
	APIProxy   *apiproxy.Proxy
	// RemoteBackup runs scheduled backups to object storage (ADR-0054).
	RemoteBackup *remotebackup.Service

	// Recorders opens channel recordings; nil means recording is unavailable and mandatory-recording roles fail
	// closed. New sets it to Recording.
	Recorders sshproxy.RecorderFactory

	// HTTPListener overrides http.listen (tests); when nil and http.listen is empty, no HTTP API is served.
	HTTPListener net.Listener
	// UI serves the embedded web application (nil: API only).
	UI http.Handler

	notifyOpts func(*notify.Options)
	apiOpts    func(*apiproxy.Options)
	lfsOpts    func(*sshproxy.LFSOptions)
	lfsGuard   *egress.Guard
	// apiGuard is the API proxy's egress guard; nil when api_proxy.enabled is false (ADR-0069).
	apiGuard  *egress.Guard
	auditFile *os.File

	reload reloadState
}

// Option customizes New.
type Option func(*App)

// WithNotifyOptions adjusts the notification core's options (tests: fake provider API endpoints).
func WithNotifyOptions(f func(*notify.Options)) Option { return func(a *App) { a.notifyOpts = f } }

// WithAPIProxyOptions adjusts the API proxy's options (tests: a local fake API, its CA and resolver).
func WithAPIProxyOptions(f func(*apiproxy.Options)) Option { return func(a *App) { a.apiOpts = f } }

// WithLFSOptions adjusts the Git LFS options of the data plane (tests: a resolver, a test CA, a port).
func WithLFSOptions(f func(*sshproxy.LFSOptions)) Option { return func(a *App) { a.lfsOpts = f } }

// WithReloadSource sets the configuration file and the environment a reload decodes (ADR-0069 §3): the file the
// process started with and the environment it started with. Without it a reload fails with a read error.
func WithReloadSource(path string, environ []string) Option {
	return func(a *App) { a.reload.path, a.reload.environ = path, environ }
}

// WithReloadSignals sets the channel whose values trigger a reload while serving (the SIGHUP subscription of
// "hallpass serve", created before the configuration is loaded). Its buffer size of one makes signals that arrive
// during a reload collapse into one more reload.
func WithReloadSignals(ch <-chan os.Signal) Option { return func(a *App) { a.reload.signals = ch } }

// WithClock overrides the clock (tests).
func WithClock(c clock.Clock) Option { return func(a *App) { a.Clock = c } }

// New opens storage and the keyring, wires services and runs startup reconciliation (PLAN §3.4 steps 1–7).
func New(ctx context.Context, cfg *config.Config, log *slog.Logger, opts ...Option) (*App, error) {
	a := &App{Cfg: cfg, Log: log, Clock: clock.System{}, BootID: ids.New(ids.Boot), Metrics: metrics.New()}
	ui, _ := webui.Dist()
	a.UI = webui.Handler(ui)
	for _, o := range opts {
		o(a)
	}
	a.reload.init(cfg, a.Clock.Now())
	setUmask()
	kek, err := keyring.LoadKEK(keyring.Source{Kind: cfg.KEK.Source, File: cfg.KEK.File, Production: cfg.IsProduction(),
		DataDir: cfg.DataDir, Environ: os.Environ()})
	if err != nil {
		return nil, err
	}
	if !cfg.IsProduction() && cfg.KEK.File == "" {
		log.Warn("using a development KEK stored inside the data directory; never use this in production")
	}
	if a.Store, err = store.Open(ctx, store.Options{
		DataDir: cfg.DataDir, AllowNetworkFS: cfg.Storage.AllowNetworkFS, PreMigrationSnapshots: cfg.Storage.PreMigrationSnapshots,
		Logger: obs.Component(log, "store"), Clock: a.Clock, Metrics: a.Metrics,
	}); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = a.Store.Close()
		}
	}()
	if a.Keyring, err = keyring.Load(ctx, a.Store, kek); err != nil {
		return nil, err
	}
	if a.Guard, err = egress.New(cfg.Egress.AllowCIDRs, cfg.Egress.AllowSpecialCIDRs, nil, cfg.SSH.DialTimeout.D()); err != nil {
		return nil, err
	}
	a.Audit = audit.NewWriter(a.Keyring)
	if cfg.Log.AuditFile != "" {
		f, err := os.OpenFile(cfg.Log.AuditFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // operator-configured path
		if err != nil {
			return nil, fmt.Errorf("audit file: %w", err)
		}
		a.auditFile = f
		a.Audit.SetSink(audit.NewJSONSink(f))
	}
	a.Events = events.NewRecorder(cfg.Events.Pulse.Enabled)
	a.Audit.SetEvents(a.Events)
	a.Bus = eventbus.New()
	a.Jobs = jobs.NewRunner(a.Store, jobs.Options{Logger: log, Clock: a.Clock, Metrics: a.Metrics})
	a.Outbox = outbox.New(a.Store, a.Keyring, outbox.Options{Logger: log, Clock: a.Clock, Metrics: a.Metrics})
	a.Agents = agents.New(a.Store, a.Keyring, a.Audit, a.Bus, a.Clock)
	a.Inventory = inventory.New(a.Store, a.Audit, a.Bus, inventory.Options{Guard: a.Guard, MaxGrantDuration: cfg.Access.MaxGrantDuration.D(),
		Clock: a.Clock, DialTimeout: cfg.SSH.DialTimeout.D()})
	a.Credentials = credentials.New(a.Store, a.Keyring, a.Audit, a.Bus, a.Inventory, credentials.Options{
		Guard: a.Guard, SourceAddresses: cfg.Egress.SourceAddresses, DialTimeout: cfg.SSH.DialTimeout.D(), Clock: a.Clock})
	presets := make([]time.Duration, len(cfg.Access.DurationPresets))
	for i, p := range cfg.Access.DurationPresets {
		presets[i] = p.D()
	}
	a.Engine = policy.NewEngine(a.Store, cfg.Access.MaxGrantDuration.D(), presets)
	a.Policy = policy.NewService(a.Store, a.Audit, a.Bus, a.Engine)
	a.Access = access.New(a.Store, a.Keyring, a.Audit, a.Bus, a.Engine, access.Options{
		PendingExpiry: cfg.Access.PendingExpiry.D(), RequestsPerAgentHour: cfg.Access.RequestsPerAgentHour,
		MaxPendingPerAgent: cfg.Access.MaxPendingPerAgent, MinRemainingToConnect: cfg.Access.MinRemainingToConnect.D(),
		DefaultRetention: cfg.Recording.DefaultRetention.D(), BootID: a.BootID, Clock: a.Clock, Logger: log, Metrics: a.Metrics,
		StorageReserve: fsstat.ReserveCheck(cfg.DataDir, cfg.Storage.MinFreeBytes, cfg.Storage.MinFreePercent),
		Events:         a.Events,
	})
	a.Agents.OnDisable(a.Access.AgentDisabledHook)
	a.Agents.OnKeyRevoke(a.Access.KeyRevokedHook)
	a.Inventory.OnDisable(a.Access.TargetDisabledHook)
	a.Enforcer = access.NewEnforcer(a.Access, a.Bus, cfg.Access.EnforcementTick.D())
	// Register checks each SSH channel's destination address against the egress guard, and a narrowing reload ends
	// the channels it no longer allows (ADR-0069 §3).
	a.Enforcer.SetEgress(a.Guard)
	// Git LFS hosts are reached through their own public-only egress policy, like API hosts (ADR-0065 §3.2). The
	// public guards track their (pooled HTTP) connections so a narrowing reload can close them; a.Guard stays
	// untracked because SSH destination connections end only through the enforcer (ADR-0069 §3).
	if a.lfsGuard, err = egress.NewPublic(cfg.Git.LFS.AllowCIDRs, cfg.Git.LFS.AllowSpecialCIDRs, nil, cfg.SSH.DialTimeout.D(), egress.WithTracking()); err != nil {
		return nil, fmt.Errorf("git lfs egress: %w", err)
	}
	a.APIService = apiproxy.NewService(a.Store, a.Keyring, a.Audit, a.Bus, a.Inventory, a.Clock)
	if cfg.APIProxy.Enabled {
		a.apiGuard, err = egress.NewPublic(cfg.APIProxy.AllowCIDRs, cfg.APIProxy.AllowSpecialCIDRs, nil, cfg.SSH.DialTimeout.D(), egress.WithTracking())
		if err != nil {
			return nil, err
		}
		po := apiproxy.Options{Service: a.APIService, Access: a.Access, Enforcer: a.Enforcer, Engine: a.Engine,
			Inventory: a.Inventory, Guard: a.apiGuard, Log: log, Clock: a.Clock}
		if a.apiOpts != nil {
			a.apiOpts(&po)
		}
		if a.APIProxy, err = apiproxy.New(po); err != nil {
			return nil, err
		}
	}
	rc := cfg.Recording
	a.Recording = recording.New(a.Store, a.Keyring, a.Access.Sequencer(), recording.Options{
		Durability: rc.Durability, FlushInterval: rc.FlushInterval.D(), SegmentMaxBytes: rc.SegmentMaxBytes, SegmentMaxAge: rc.SegmentMaxAge.D(),
		QueueRecords: rc.QueueRecords, QueueBytes: rc.QueueBytes, BlockTimeout: rc.BlockTimeout.D(), Clock: a.Clock, Logger: log, Metrics: a.Metrics,
		Audit: a.Audit,
	})
	a.Recorders = a.Recording
	a.Auth = opauth.New(a.Store, a.Keyring, a.Audit, a.Bus, opauth.Options{PasswordMinBytes: cfg.Auth.PasswordMinBytes,
		SessionIdle: cfg.Auth.SessionIdleTimeout.D(), SessionAbsolute: cfg.Auth.SessionAbsoluteTimeout.D(), ReauthWindow: cfg.Auth.ReauthWindow.D(),
		Clock: a.Clock, Metrics: a.Metrics})
	a.OIDC = oidc.New(a.Store, a.Keyring, a.Audit, a.Bus, a.Auth, oidc.Options{PublicURL: cfg.PublicURL, DevMode: !cfg.IsProduction(),
		Clock: a.Clock, Logger: log, Metrics: a.Metrics})
	nopts := notify.Options{PublicURL: cfg.PublicURL, Clock: a.Clock, Logger: log}
	if a.notifyOpts != nil {
		a.notifyOpts(&nopts)
	}
	a.Notify = notify.New(notify.Deps{Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Access: a.Access, Engine: a.Engine, Agents: a.Agents,
		Inventory: a.Inventory, Auth: a.Auth, Outbox: a.Outbox}, nopts)
	a.Destaudit = destaudit.New(a.Store, a.Keyring, a.Audit, a.Access.Sequencer(), destaudit.Options{Clock: a.Clock, Logger: log, Bus: a.Bus})
	if a.Bans, err = sshban.New(ctx, a.Store, a.Audit, a.Clock, cfg.SSH.Ban, log); err != nil {
		return nil, fmt.Errorf("ssh bans: %w", err)
	}
	a.RemoteBackup = remotebackup.New(remotebackup.Deps{Store: a.Store, Keyring: a.Keyring, Audit: a.Audit, Metrics: a.Metrics},
		remotebackup.Options{DataDir: a.Store.Dir(), AllowInsecureHTTP: !cfg.IsProduction(), Clock: a.Clock, Logger: log})
	a.Health = health.New(health.Options{ExposeDetails: !cfg.IsProduction()})
	a.Health.MustRegister(
		health.StoreHealth("store", a.Store.Health()),
		health.StoreWritable("store.writable", a.Store.W()),
		health.DirWritable("recordings.writable", a.Store.Path(store.RecordingsDir)),
		health.DiskSpace("disk.data", cfg.DataDir, cfg.Storage.MinFreeBytes, cfg.Storage.MinFreePercent),
	)
	_ = a.Metrics.Register(a.Health.Collector())
	a.Metrics.ObserveFilesystem(metrics.VolumeData, cfg.DataDir)

	if err := a.Credentials.EnsureGatewayHostKey(ctx); err != nil {
		return nil, fmt.Errorf("gateway host key: %w", err)
	}
	res, err := a.Access.ReconcileStartup(ctx)
	if err != nil {
		return nil, fmt.Errorf("startup reconciliation: %w", err)
	}
	if res.Channels > 0 || res.Connections > 0 {
		log.Warn("reconciled activity interrupted by the previous process", slog.Int64("connections", res.Connections), slog.Int("channels", res.Channels))
	}
	if on, at, err := a.Auth.BreakGlassAlert(ctx); err == nil && on {
		log.Error("break-glass recovery was used and has not been acknowledged; review the audit log and acknowledge it in system settings",
			slog.Time("used_at", at))
	}
	rr, err := a.Recording.ReconcileStartup(ctx)
	if err != nil {
		return nil, fmt.Errorf("recording reconciliation: %w", err)
	}
	if filled := rr.SlotsFilled; filled > 0 {
		log.Info("wrote the second key slot of new recordings from the database copy", slog.Int("segments", filled))
		rr.SlotsFilled = 0
	}
	if *rr != (recording.ReconcileResult{}) {
		log.Warn("reconciled recordings after restart", slog.Int("finalized", rr.Finalized), slog.Int("interrupted", rr.Interrupted),
			slog.Int("missing", rr.Missing), slog.Int("failed", rr.Failed), slog.Int("orphans", rr.Orphans),
			slog.Int("slots_repaired", rr.SlotsRepaired), slog.Int("slot_problems", rr.SlotProblems))
	}
	ok = true
	a.publishReload() // the view GET /system/egress serves is complete from the start, before any reload
	return a, nil
}

// NewProxy builds the data plane once the recorder is known.
func (a *App) NewProxy() *sshproxy.Proxy {
	a.Proxy = sshproxy.New(sshproxy.Options{
		Access: a.Access, Inventory: a.Inventory, Credentials: a.Credentials, Guard: a.Guard, Enforcer: a.Enforcer,
		Recorders: a.Recorders, Audit: a.Audit, Store: a.Store, Logger: a.Log, DialTimeout: a.Cfg.SSH.DialTimeout.D(),
		IdleTimeout: a.Cfg.SSH.IdleTimeout.D(), KeepaliveInterval: a.Cfg.SSH.KeepaliveInterval.D(),
		KeepaliveMaxMissed: a.Cfg.SSH.KeepaliveMaxMissed, EnvAllow: a.Cfg.SSH.EnvAllow, Metrics: a.Metrics, LFS: a.lfsOptions(),
		ThinPushBases: thinPushBases(a.Cfg.Git.ThinPushBases),
	})
	return a.Proxy
}

func (a *App) lfsOptions() sshproxy.LFSOptions {
	l := a.Cfg.Git.LFS
	o := sshproxy.LFSOptions{Guard: a.lfsGuard, MaxObjectBytes: l.MaxObjectBytes, MaxBatchObjects: l.MaxBatchObjects, MaxBatches: l.MaxBatchesPerChannel,
		MaxBytesPerChannel: l.MaxBytesPerChannel, RequestTimeout: l.RequestTimeout.D(), IdleTimeout: l.IdleTimeout.D()}
	if a.lfsOpts != nil {
		a.lfsOpts(&o)
	}
	return o
}

// thinPushBases maps the git.thin_push_bases section to the proxy's options (R-17, ADR-0064).
func thinPushBases(c config.ThinPushBasesConfig) sshproxy.ThinPushBases {
	return sshproxy.ThinPushBases{Enabled: c.Enabled, MaxBases: c.MaxBases, MaxFetchBytes: c.MaxFetchBytes, Timeout: c.Timeout.D(),
		MaxConcurrent: c.MaxConcurrent, MaxConcurrentPerAgent: c.MaxConcurrentPerAgent}
}

// RunBackground starts background workers and returns a function that waits for them after ctx is canceled.
func (a *App) RunBackground(ctx context.Context) (wait func()) {
	var wg sync.WaitGroup
	log := a.Log
	wg.Go(func() { a.Jobs.Run(ctx) })
	wg.Go(func() { a.Outbox.Run(ctx, 4) })
	if a.Cfg.Events.Pulse.Enabled {
		wg.Go(func() { a.relayEvents(ctx) })
	}
	wg.Go(func() { a.Enforcer.Run(ctx) })
	wg.Go(func() { a.Access.RunBackground(ctx, time.Second) })
	wg.Go(func() {
		jobs.Periodic(ctx, log, "credentials.retire_due", time.Minute, false, func(ctx context.Context) error {
			_, err := a.Credentials.RetireDue(ctx)
			return err
		})
	})
	wg.Go(func() {
		rc := a.Cfg.Recording
		ret := recording.Retention{Default: rc.DefaultRetention.D(), Classes: rc.RetentionClasses, For: rc.RetentionFor}
		// The retention keys are restart-only, so the configured retention is applied to sessions already scheduled
		// once per process, before the job deletes anything under the previous schedule (ADR-0073).
		reschedule, run := retentionTasks(a.Recording, ret)
		if err := reschedule(ctx); err != nil && ctx.Err() == nil {
			log.Warn("recording retention: rescheduling failed; deletions wait until it succeeds", obs.Err(err))
		}
		jobs.Periodic(ctx, log, "recording.retention", 10*time.Minute, false, run)
	})
	wg.Go(func() {
		jobs.Periodic(ctx, log, "auth.purge_expired", 15*time.Minute, false, func(ctx context.Context) error {
			if err := a.Notify.Purge(ctx); err != nil {
				return err
			}
			if err := a.Bans.Purge(ctx); err != nil {
				return err
			}
			if _, err := a.OIDC.PurgeStates(ctx); err != nil {
				return err
			}
			return a.Auth.PurgeExpired(ctx)
		})
	})
	wg.Go(func() {
		// HP-CRY-002: move sealed fields to the active key version after a purpose-key rotation.
		jobs.Periodic(ctx, log, "keyring.reseal", 6*time.Hour, false, func(ctx context.Context) error {
			_, err := a.Keyring.ResealColumns(ctx, a.Store, SealedColumns(), 500)
			return err
		})
	})
	wg.Go(func() {
		// HP-CRY-002, PLAN §13.4: move recording segment DEKs (key slots) to the active recording key.
		jobs.Periodic(ctx, log, "recording.rewrap", 6*time.Hour, false, func(ctx context.Context) error {
			_, err := a.Recording.RewrapSegments(ctx, 500)
			return err
		})
	})
	wg.Go(func() {
		// HP-DB-011: return free pages in bounded steps (short writer holds), then truncate the WAL they went through.
		jobs.Periodic(ctx, log, "store.wal_checkpoint", 5*time.Minute, false, func(ctx context.Context) error {
			if err := a.Store.IncrementalVacuum(ctx, vacuumPagesPerRun); err != nil {
				return err
			}
			return a.Store.Checkpoint(ctx, "TRUNCATE")
		})
	})
	wg.Go(func() {
		// HP-DB-011: finished notifications and jobs do not accumulate forever.
		jobs.Periodic(ctx, log, "store.purge_finished", time.Hour, false, func(ctx context.Context) error {
			now := a.Clock.Now()
			if _, err := a.Outbox.Purge(ctx, now.Add(-outbox.Retention)); err != nil {
				return err
			}
			if _, err := events.Purge(ctx, a.Store, now.Add(-events.Retention)); err != nil {
				return err
			}
			_, err := a.Jobs.Purge(ctx, now.Add(-jobs.Retention))
			return err
		})
	})
	wg.Go(func() {
		jobs.Periodic(ctx, log, "store.integrity_check", 24*time.Hour, false, func(ctx context.Context) error {
			return a.Store.IntegrityCheck(ctx)
		})
	})
	wg.Go(func() {
		// ADR-0055: web terminals end within seconds when their administrator is disabled or loses the role.
		jobs.Periodic(ctx, log, "access.console_operators", 2*time.Second, false, func(ctx context.Context) error {
			_, err := a.Access.RevokeIneligibleConsoleGrants(ctx)
			return err
		})
	})
	a.RemoteBackup.Start(ctx)
	wg.Go(func() {
		jobs.Periodic(ctx, log, "backup.remote_schedule", time.Minute, true, a.RemoteBackup.Tick)
	})
	return func() {
		wg.Wait()
		a.RemoteBackup.Wait()
	}
}

// Close releases storage and the audit file.
func (a *App) Close() error {
	if a.auditFile != nil {
		_ = a.auditFile.Close()
	}
	return a.Store.Close()
}

// Listen opens a TCP listener.
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", addr, err)
	}
	return ln, nil
}

// ErrShutdown marks a clean shutdown.
var ErrShutdown = errors.New("shutdown")

// SealedColumns lists the columns re-encrypted after purpose-key rotation (HP-CRY-002). Audit details are excluded
// because the audit hash chain covers the ciphertext: field key versions used by audit rows stay decrypt-only.
// Recording segment keys are rewrapped separately (HPREC1 key slots). Short-lived OIDC PKCE verifiers expire instead.
func SealedColumns() []keyring.Column {
	return []keyring.Column{
		keyring.FieldColumn("access_requests", "id", "reason_enc", keyring.PurposeField),
		keyring.FieldColumn("approval_decisions", "id", "comment_enc", keyring.PurposeField),
		keyring.FieldColumn("agent_keys", "id", "revoke_reason_enc", keyring.PurposeField),
		keyring.FieldColumn("mfa_totp", "operator_id", "secret_enc", keyring.PurposeField),
		keyring.FieldColumn("outbox_messages", "id", "body_enc", keyring.PurposeField),
		keyring.FieldColumn("integrations", "id", "secrets_enc", keyring.PurposeCredential),
		keyring.FieldColumn("backup_target", "id", "secret_enc", keyring.PurposeCredential),
		keyring.FieldColumn("login_credentials", "id", "private_enc", keyring.PurposeCredential),
		keyring.FieldColumn("user_cas", "id", "private_enc", keyring.PurposeCredential),
		keyring.FieldColumn("gateway_host_keys", "id", "private_enc", keyring.PurposeCredential),
		keyring.FieldColumn("destaudit_records", "id", "details_enc", keyring.PurposeField),
		keyring.FieldColumn("servers", "id", "api_ca_key_enc", keyring.PurposeCredential),
		keyring.FieldColumn("api_credentials", "role_id", "secret_enc", keyring.PurposeCredential),
		{Table: "oidc_providers", IDColumn: "id", BlobColumn: "client_secret_enc", Purpose: keyring.PurposeField,
			AAD: func(id string) []byte { return []byte("hallpass/oidc-client-secret/v1|" + id) }},
	}
}

// retentionRecorder is the part of the recording service the retention job uses.
type retentionRecorder interface {
	RescheduleRetention(ctx context.Context, r recording.Retention) (*recording.RescheduleResult, error)
	ApplyRetention(ctx context.Context, retention func(class string) time.Duration) (int, error)
}

// retentionTasks returns the once-per-process reschedule step and the periodic retention run. The run applies the
// reschedule first and deletes nothing until it has succeeded (ADR-0073).
func retentionTasks(rec retentionRecorder, ret recording.Retention) (reschedule, run func(context.Context) error) {
	rescheduled := false
	reschedule = func(ctx context.Context) error {
		if rescheduled {
			return nil
		}
		if _, err := rec.RescheduleRetention(ctx, ret); err != nil {
			return fmt.Errorf("apply the retention to scheduled sessions: %w", err)
		}
		rescheduled = true
		return nil
	}
	run = func(ctx context.Context) error {
		if err := reschedule(ctx); err != nil {
			return err
		}
		_, err := rec.ApplyRetention(ctx, ret.For)
		return err
	}
	return reschedule, run
}
