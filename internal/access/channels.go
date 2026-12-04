package access

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/apperr"
	"github.com/aurimasniekis/go-hallpass/internal/eventbus"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/ids"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/store"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

// ConnectionInfo describes an authenticated inbound SSH connection.
type ConnectionInfo struct {
	AgentID       string
	KeyID         string
	ClientUser    string // untrusted; recorded only (HP-SSH-002)
	ClientVersion string
	SourceIP      string
	// OperatorID names the administrator of a web terminal connection (AgentID is ConsoleAgentID).
	OperatorID string
}

// OpenConnection records an authenticated agent connection.
func (svc *Service) OpenConnection(ctx context.Context, in ConnectionInfo) (string, error) {
	id := ids.New(ids.Connection)
	err := svc.s.W().TxNamed(ctx, "access.open_connection", func(tx *store.Tx) error {
		return tx.Q.InsertConnection(ctx, db.InsertConnectionParams{
			ID: id, AgentID: in.AgentID, AgentKeyID: in.KeyID, ClientUser: truncate(in.ClientUser, 256), ClientVersion: truncate(in.ClientVersion, 256),
			SourceIp: in.SourceIP, OpenedAt: tx.NowMicros(), BootID: svc.opts.BootID,
			OperatorID: sql.NullString{String: in.OperatorID, Valid: in.OperatorID != ""},
		})
	})
	return id, err
}

// NoteConnectionSession records the first agent session a connection names (for the activity views and audit).
// Failures are ignored: the session is bookkeeping here, enforced on requests and grants.
func (svc *Service) NoteConnectionSession(ctx context.Context, connID, agentSession string) {
	if agentSession == "" {
		return
	}
	_ = svc.s.W().TxNamed(ctx, "access.connection_session", func(tx *store.Tx) error {
		return tx.Q.SetConnectionAgentSession(ctx, db.SetConnectionAgentSessionParams{AgentSession: agentSession, ID: connID})
	})
}

// CloseConnection records the end of a connection and adds connection.closed to every session it touched.
func (svc *Service) CloseConnection(ctx context.Context, connID, reason string) error {
	sessions, err := svc.s.R().SessionsForConnection(ctx, connID)
	if err != nil {
		return err
	}
	seqs := map[string]int64{}
	for _, sid := range sessions {
		if seqs[sid], err = svc.seq.Next(ctx, sid, 1); err != nil {
			return err
		}
	}
	return svc.s.W().TxNamed(ctx, "access.close_connection", func(tx *store.Tx) error {
		n, err := tx.Q.CloseConnection(ctx, db.CloseConnectionParams{ClosedAt: sql.NullInt64{Int64: tx.NowMicros(), Valid: true},
			CloseReason: sql.NullString{String: reason, Valid: true}, ID: connID})
		if err != nil || n == 0 {
			return err
		}
		for _, sid := range sessions {
			if err := svc.appendTimeline(ctx, tx, TimelineEvent{SessionID: sid, Seq: seqs[sid], Type: EvConnClosed, ConnectionID: connID,
				Data: map[string]any{"reason": reason}}); err != nil {
				return err
			}
		}
		return nil
	})
}

// Channel kinds.
const (
	KindShell = "shell"
	KindExec  = "exec"
)

// RegisterInput asks to start destination activity under a grant.
type RegisterInput struct {
	ConnectionID string
	AgentID      string
	KeyID        string
	GrantID      string
	Kind         string // shell | exec
	PTY          bool
	// GitService and GitRepo describe a git operation on a git remote (an exec of the git service). The role must
	// grant git-write for git-receive-pack and git-read otherwise, instead of exec.
	GitService string
	GitRepo    string
	// GitLFSOperation is "download" (git-read) or "upload" (git-write) for GitService git-lfs-transfer; the role's
	// git rules must also opt into Git LFS (ADR-0065).
	GitLFSOperation string
	// Subsystem is "sftp" for a file transfer; the role must grant file-transfer instead of exec.
	Subsystem string
	// APIHost is the API host of a tunnel through the API proxy; the role must grant api instead of exec.
	APIHost string
	// OperatorID is the administrator of a web terminal (ADR-0055); it must match the grant's.
	OperatorID string
	// AgentSession is the connection's agent session; it must match the grant's.
	AgentSession string
}

// ChannelReg is a registered (opening) channel.
type ChannelReg struct {
	ChannelID string
	SessionID string
	Grant     *Grant
	// Role is the role row read in the registering transaction. A git channel runs under its rules (the push rules in
	// GitPush and the Git LFS limits in Role.Git.LFS), never under a copy read before the approval wait (ADR-0067 §1).
	Role *inventory.Role
	// GitPush is the push policy compiled from Role for a git-receive-pack channel (nil otherwise).
	GitPush *gitproto.RefPolicy
	// Settings is the fingerprint of the role settings the channel runs under (ADR-0067 item 2), computed from Role
	// for the channel's kind. FillLive copies it into the enforcer's Live.
	Settings string
}

// ErrCapability is returned when the role does not grant the requested channel type.
var ErrCapability = apperr.New(apperr.CodeForbidden, "this role does not permit the requested session type")

// RegisterChannel revalidates everything needed to start a new destination channel and reserves a concurrency slot,
// atomically in one writer transaction (HP-SSH-025, HP-GRT-006). It checks the grant (active, not expiring within
// MinRemainingToConnect), lockdown, the current policy for agent/server/role (which also covers disabled objects),
// the authenticating key, the role capability and concurrency limits.
func (svc *Service) RegisterChannel(ctx context.Context, in RegisterInput) (*ChannelReg, error) {
	if in.Kind != KindShell && in.Kind != KindExec {
		return nil, apperr.New(apperr.CodeInvalid, "invalid channel kind")
	}
	sessID, err := svc.channelSession(ctx, in)
	if err != nil {
		return nil, err
	}
	seq, err := svc.seq.Next(ctx, sessID, 1)
	if err != nil {
		return nil, err
	}
	var reg *ChannelReg
	err = svc.withPolicy(ctx, "access.register_channel", func(tx *store.Tx, snap *policy.Snapshot) error {
		reg = nil
		g, role, push, err := svc.checkChannel(ctx, tx.Q, tx.Now, snap, in, sessID)
		if err != nil {
			return err
		}
		settings, err := role.SettingsFingerprint(SettingsKindOf(in))
		if err != nil {
			return err
		}
		total, err := tx.Q.CountLiveChannelsForRole(ctx, g.RoleID)
		if err != nil {
			return err
		}
		if total >= int64(role.MaxConcurrent) {
			return ErrConcurrencyLimit
		}
		if g.Console() {
			// All web terminals share one agent; limit them per operator instead.
			mine, err := tx.Q.CountLiveChannelsForOperator(ctx, sql.NullString{String: g.OperatorID, Valid: true})
			if err != nil {
				return err
			}
			if mine >= MaxConsoleChannelsPerOperator {
				return ErrConcurrencyLimit
			}
		} else {
			mine, err := tx.Q.CountLiveChannelsForAgentRole(ctx, db.CountLiveChannelsForAgentRoleParams{AgentID: g.AgentID, RoleID: g.RoleID})
			if err != nil {
				return err
			}
			if mine >= int64(role.MaxConcurrentPerAgent) {
				return ErrConcurrencyLimit
			}
		}
		firstOnConn, err := tx.Q.CountChannelsForConnectionInSession(ctx, db.CountChannelsForConnectionInSessionParams{ConnectionID: in.ConnectionID, AccessSessionID: sessID})
		if err != nil {
			return err
		}
		chID := ids.New(ids.Channel)
		if err := tx.Q.InsertChannel(ctx, db.InsertChannelParams{
			ID: chID, ConnectionID: in.ConnectionID, AccessSessionID: sessID, GrantID: g.ID, AgentID: g.AgentID, RoleID: g.RoleID,
			Kind: in.Kind, Pty: b2i(in.PTY), OpenedAt: tx.NowMicros(), BootID: svc.opts.BootID,
			GitService: optString(in.GitService), GitRepo: optString(in.GitRepo), Subsystem: optString(in.Subsystem),
			ApiHost: optString(in.APIHost), GitLfsOperation: optString(in.GitLFSOperation),
		}); err != nil {
			return err
		}
		if firstOnConn == 0 {
			if err := svc.appendTimeline(ctx, tx, TimelineEvent{SessionID: sessID, Seq: seq, Type: EvConnOpened, ConnectionID: in.ConnectionID,
				Data: map[string]any{"key_id": in.KeyID}}); err != nil {
				return err
			}
		}
		g.SessionID = sessID
		reg = &ChannelReg{ChannelID: chID, SessionID: sessID, Grant: g, Role: role, GitPush: push, Settings: settings}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reg, nil
}

// channelSession runs the checks RegisterChannel and RevalidateGit make before their transaction: the storage reserve
// and the access session of the grant. It returns that session's ID.
func (svc *Service) channelSession(ctx context.Context, in RegisterInput) (string, error) {
	if svc.opts.StorageReserve != nil {
		if err := svc.opts.StorageReserve(); err != nil {
			// Fail closed below the free-space reserve (HP-OPS-006, PLAN §4.5): no new activity that must be recorded.
			svc.log.Warn("channel refused: storage below reserve", obs.Err(err))
			return "", ErrStorageUnavailable
		}
	}
	sess, err := svc.s.R().GetSessionByGrant(ctx, in.GrantID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrAccessEnded
	} else if err != nil {
		return "", err
	}
	return sess.ID, nil
}

// checkChannel makes every check of RegisterChannel except the concurrency limits, inside the caller's policy
// transaction: the grant belongs to the agent (or operator) and agent session, no lockdown, the grant is active and
// not expiring within MinRemainingToConnect, the current policy still allows agent/server/role, the authenticating key
// is still active and the agent's, the access session is open, the grant's snapshotted capabilities and the
// current role both hold the capability the channel needs, and for a git channel the current role's repository patterns
// still cover the repository. RevalidateGit runs the same checks (ADR-0064), and RecheckLive runs them for live
// channels after a role change (ADR-0067 item 1).
//
// For git-receive-pack it also returns the push policy compiled from the same role row: the role may have changed
// since sshfront chose it (for example while the request waited for approval), and the channel must run under the
// rules that were checked here (HP-SSH-025, ADR-0067 §1).
func (svc *Service) checkChannel(ctx context.Context, q *db.Queries, now time.Time, snap *policy.Snapshot, in RegisterInput, sessID string) (*Grant, *inventory.Role, *gitproto.RefPolicy, error) {
	g, err := svc.checkGrant(ctx, q, now.Add(svc.opts.MinRemainingToConnect), snap, in, sessID)
	if err != nil {
		return nil, nil, nil, err
	}
	roleRow, err := q.GetRole(ctx, g.RoleID)
	if err != nil {
		return nil, nil, nil, err
	}
	role := inventory.RoleFromRow(roleRow)
	push, _, err := newAdmitRole(role).check(g, in)
	if err != nil {
		return nil, nil, nil, err
	}
	return g, role, push, nil
}

// checkGrant is the part of checkChannel that does not depend on the role row: the grant (owner, agent session,
// active at activeAt), lockdown, the policy decision, the key or operator, and the open access session.
func (svc *Service) checkGrant(ctx context.Context, q *db.Queries, activeAt time.Time, snap *policy.Snapshot, in RegisterInput, sessID string) (*Grant, error) {
	gr, err := q.GetGrant(ctx, in.GrantID)
	if err != nil {
		return nil, err
	}
	g := grantFromRow(gr)
	if g.AgentID != in.AgentID || g.OperatorID != in.OperatorID || g.AgentSession != in.AgentSession {
		return nil, ErrNotFoundOrForbidden
	}
	if snap.Lockdown {
		return nil, ErrLockdown
	}
	if !g.ActiveAt(activeAt) {
		return nil, ErrAccessEnded
	}
	if g.Console() {
		// A web terminal: no agent key or agent rules; the server and role must still be live and the operator
		// still an enabled administrator (ADR-0055).
		if !snap.EvaluateConsole(g.ServerID, g.RoleID).Requestable() {
			return nil, ErrAccessEnded
		}
		if err := consoleOperator(ctx, q, policy.OperatorInfo{ID: g.OperatorID}); err != nil {
			return nil, ErrAccessEnded
		}
	} else {
		if !snap.Evaluate(g.AgentID, g.ServerID, g.RoleID).Requestable() {
			return nil, ErrAccessEnded
		}
		key, err := q.GetAgentKey(ctx, in.KeyID)
		if err != nil || key.State != "active" || key.AgentID != in.AgentID {
			return nil, ErrAccessEnded
		}
	}
	s, err := q.GetSession(ctx, sessID)
	if err != nil {
		return nil, err
	}
	if s.State != "open" {
		return nil, ErrAccessEnded
	}
	return g, nil
}

// admitRole is a role row with its git rules compiled once, so a re-check pass over many channels compiles them once.
type admitRole struct {
	role  *inventory.Role
	repos gitproto.PatternSet
	push  *gitproto.RefPolicy
	err   error // the git rules do not compile
}

func newAdmitRole(role *inventory.Role) *admitRole {
	a := &admitRole{role: role}
	if role.Git != nil {
		a.repos, a.push, a.err = role.Git.Compile()
	}
	return a
}

// check is the role part of checkChannel: the capability the channel needs in the grant's snapshot and in the role,
// and for a git channel the repository patterns. On failure it also returns the classified detail a live channel
// ends with (ADR-0067 item 11).
func (a *admitRole) check(g *Grant, in RegisterInput) (*gitproto.RefPolicy, string, error) {
	role := a.role
	need := inventory.CapExec
	switch {
	case in.GitService == gitproto.LFSTransfer:
		switch {
		case !role.Git.LFSEnabled():
			return nil, DetailLFSDisabled, ErrCapability
		case in.GitLFSOperation == gitproto.LFSUpload:
			need = inventory.CapGitWrite
		case in.GitLFSOperation == gitproto.LFSDownload:
			need = inventory.CapGitRead
		default:
			return nil, DetailCapabilityRemoved, ErrCapability
		}
	case in.GitLFSOperation != "":
		return nil, DetailCapabilityRemoved, ErrCapability
	case in.GitService == gitproto.ReceivePack:
		need = inventory.CapGitWrite
	case in.GitService != "":
		need = inventory.CapGitRead
	case in.Subsystem == "sftp":
		need = inventory.CapFileTransfer
	case in.APIHost != "":
		need = inventory.CapAPI
	case in.Kind == KindShell:
		need = inventory.CapShell
	}
	if (in.GitService != "" || in.Subsystem != "" || in.APIHost != "") && (in.Kind != KindExec || in.PTY) {
		return nil, DetailCapabilityRemoved, ErrCapability
	}
	if !slices.Contains(g.Capabilities, need) || !role.Has(need) || (in.PTY && (!role.Has(inventory.CapPTY) || !slices.Contains(g.Capabilities, inventory.CapPTY))) {
		return nil, DetailCapabilityRemoved, ErrCapability
	}
	var push *gitproto.RefPolicy
	if in.GitService != "" {
		// The same answer as a repository no profile covers when the git command was opened (exit 82).
		switch {
		case role.Git == nil:
			return nil, DetailRepositoryNotCovered, ErrNotFoundOrForbidden
		case a.err != nil:
			return nil, DetailCheckFailed, ErrNotFoundOrForbidden
		case !a.repos.Match(in.GitRepo):
			return nil, DetailRepositoryNotCovered, ErrNotFoundOrForbidden
		}
		if in.GitService == gitproto.ReceivePack {
			push = a.push
		}
	}
	return push, "", nil
}

// RevalidateGit checks, without registering anything, that the git channel reg (registered with in) may still read
// from its repository: every check of RegisterChannel except the concurrency limits (checkChannel, with the storage
// reserve and the access session; it also re-matches the repository patterns of the current role row against
// in.GitRepo), then capability in both the grant's snapshotted capabilities and the current role. A thin push fetches
// its delta bases from the host only after this passed (R-17, ADR-0064, docs/security/thin-push-bases.md §4.1). It
// returns the current role.
//
// Errors: ErrCapability when the grant or the role lacks capability; ErrNotFoundOrForbidden when the repository is no
// longer covered; ErrAccessEnded, ErrLockdown or ErrStorageUnavailable when access no longer holds (a channel that lost
// its own capability counts as ended).
func (svc *Service) RevalidateGit(ctx context.Context, reg *ChannelReg, in RegisterInput, capability string) (*inventory.Role, error) {
	if in.GitService == "" || in.GitService == gitproto.LFSTransfer || in.GitLFSOperation != "" || in.GitRepo == "" || reg == nil || in.GrantID != reg.Grant.ID {
		return nil, ErrNotFoundOrForbidden
	}
	sessID, err := svc.channelSession(ctx, in)
	if err != nil {
		return nil, err
	}
	if sessID != reg.SessionID {
		return nil, ErrAccessEnded
	}
	var role *inventory.Role
	err = svc.withPolicy(ctx, "access.revalidate_git", func(tx *store.Tx, snap *policy.Snapshot) error {
		role = nil
		g, r, _, err := svc.checkChannel(ctx, tx.Q, tx.Now, snap, in, sessID)
		if errors.Is(err, ErrCapability) {
			return ErrAccessEnded
		}
		if err != nil {
			return err
		}
		if !slices.Contains(g.Capabilities, capability) || !r.Has(capability) {
			return ErrCapability
		}
		role = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return role, nil
}

// ActivateChannel marks a registered channel active once the destination channel is open and recording is
// established, recording which credential was used.
func (svc *Service) ActivateChannel(ctx context.Context, reg *ChannelReg, credentialRef string, data map[string]any) error {
	seq, err := svc.seq.Next(ctx, reg.SessionID, 1)
	if err != nil {
		return err
	}
	return svc.s.W().TxNamed(ctx, "access.activate_channel", func(tx *store.Tx) error {
		n, err := tx.Q.ActivateChannel(ctx, db.ActivateChannelParams{CredentialRef: sql.NullString{String: credentialRef, Valid: credentialRef != ""}, ID: reg.ChannelID})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrAccessEnded
		}
		svc.publish(tx, eventbus.TopicActivityStarted, reg.ChannelID, reg.SessionID)
		return svc.appendTimeline(ctx, tx, TimelineEvent{SessionID: reg.SessionID, Seq: seq, Type: EvChannelOpened, ChannelID: reg.ChannelID, Data: data})
	})
}

// CloseInfo describes how a channel ended.
type CloseInfo struct {
	Failed bool // never became active
	Reason string
	// Detail is a classified, address-free explanation of a failure or gateway termination (never raw error text).
	Detail string
	// GatewayCode is the 80-90 exit code the gateway sent to the agent (0: the destination's own status).
	GatewayCode int
	ExitStatus  *int
	ExitSignal  string
	Data        map[string]any
}

// CloseChannel records the end of a channel and frees its concurrency slot.
func (svc *Service) CloseChannel(ctx context.Context, reg *ChannelReg, ci CloseInfo) error {
	seq, err := svc.seq.Next(ctx, reg.SessionID, 1)
	if err != nil {
		return err
	}
	ctx = context.WithoutCancel(ctx)
	return svc.s.W().TxNamed(ctx, "access.close_channel", func(tx *store.Tx) error {
		state, evType := "closed", EvChannelExited
		if ci.Failed {
			state, evType = "failed", EvChannelFailed
		}
		st := sql.NullInt64{}
		if ci.ExitStatus != nil {
			st = sql.NullInt64{Int64: int64(*ci.ExitStatus), Valid: true}
		}
		n, err := tx.Q.EndChannel(ctx, db.EndChannelParams{State: state, ExitStatus: st, ExitSignal: sql.NullString{String: ci.ExitSignal, Valid: ci.ExitSignal != ""},
			Now: sql.NullInt64{Int64: tx.NowMicros(), Valid: true}, CloseReason: sql.NullString{String: ci.Reason, Valid: true},
			CloseDetail: sql.NullString{String: ci.Detail, Valid: ci.Detail != ""}, GatewayExitCode: sql.NullInt64{Int64: int64(ci.GatewayCode), Valid: ci.GatewayCode != 0},
			ID: reg.ChannelID})
		if err != nil || n == 0 {
			return err
		}
		data := map[string]any{"reason": ci.Reason}
		if ci.Detail != "" {
			data["detail"] = ci.Detail
		}
		if ci.GatewayCode != 0 {
			data["gateway_exit_code"] = ci.GatewayCode
		}
		for k, v := range ci.Data {
			data[k] = v
		}
		if ci.ExitStatus != nil {
			data["exit_status"] = *ci.ExitStatus
		}
		if ci.ExitSignal != "" {
			data["exit_signal"] = ci.ExitSignal
		}
		svc.publish(tx, eventbus.TopicActivityEnded, reg.ChannelID, reg.SessionID)
		return svc.appendTimeline(ctx, tx, TimelineEvent{SessionID: reg.SessionID, Seq: seq, Type: evType, ChannelID: reg.ChannelID, Data: data})
	})
}

// AppendSessionEvent records a lifecycle event (e.g. exec.requested metadata, recording.failed) on a channel.
func (svc *Service) AppendSessionEvent(ctx context.Context, reg *ChannelReg, typ, segmentID string, data map[string]any) error {
	seq, err := svc.seq.Next(ctx, reg.SessionID, 1)
	if err != nil {
		return err
	}
	return svc.s.W().TxNamed(ctx, "access.session_event", func(tx *store.Tx) error {
		return svc.appendTimeline(ctx, tx, TimelineEvent{SessionID: reg.SessionID, Seq: seq, Type: typ, ChannelID: reg.ChannelID, SegmentID: segmentID, Data: data})
	})
}

// LiveChannels lists opening/active channels (operator activity view, HP-SES-005).
func (svc *Service) LiveChannels(ctx context.Context) ([]db.SshChannel, error) {
	return svc.s.R().LiveChannels(ctx)
}

// TimelineEntry is a stored timeline event.
type TimelineEntry struct {
	ID           string         `json:"id"`
	Seq          int64          `json:"seq,omitempty"`
	Type         string         `json:"type"`
	At           time.Time      `json:"at"`
	ConnectionID string         `json:"connection_id,omitempty"`
	ChannelID    string         `json:"channel_id,omitempty"`
	SegmentID    string         `json:"segment_id,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// optString maps "" to NULL.
func optString(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
