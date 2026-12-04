package access

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/apperr"
	"github.com/aurimasniekis/go-hallpass/internal/gitproto"
	"github.com/aurimasniekis/go-hallpass/internal/inventory"
	"github.com/aurimasniekis/go-hallpass/internal/policy"
	"github.com/aurimasniekis/go-hallpass/internal/store/db"
)

// Details of a role_changed end (ADR-0067 item 11): a fixed, address-free set recorded with ReasonRoleChanged. The
// agent sees only the reason.
const (
	DetailCapabilityRemoved    = "capability_removed"     // the grant or role no longer holds the channel's capability
	DetailRepositoryNotCovered = "repository_not_covered" // the role's repository patterns no longer cover the repository
	DetailLFSDisabled          = "lfs_disabled"           // the profile no longer opts into Git LFS
	DetailSettingsChanged      = "settings_changed"       // a setting the running channel uses changed (fingerprint)
	DetailAccessEnded          = "access_ended"           // another part of the channel check failed
	DetailCheckFailed          = "check_failed"           // the check could not be completed (fail closed)
)

// RecheckBatch is the most channels one read transaction of a re-check pass checks (ADR-0067 item 7, HP-DB-004).
const RecheckBatch = 64

// maxRecheckRestarts bounds how often RecheckLive starts over because the policy or the role moved; a caller without
// a deadline still gets an answer (an error, so it fails closed).
const maxRecheckRestarts = 16

// LiveCheck is what RecheckLive needs of one live channel: a copy taken under the enforcer mutex.
type LiveCheck struct {
	ChannelID string
	// Input is the RegisterInput the channel was registered with.
	Input RegisterInput
	// Settings is the fingerprint of the settings the channel runs under (ChannelReg.Settings).
	Settings string
}

// RecheckResult is the outcome of RecheckLive.
type RecheckResult struct {
	// RoleVersion is the role version read in step 1: channels that passed are up to date with it, not with any later
	// version (ADR-0067 item 7). RoleUpdatedAt is that row's updated_at (the start of the enforcement latency).
	RoleVersion   int64
	RoleUpdatedAt time.Time
	// Passed lists the channels that may keep running.
	Passed []string
	// Ended maps each channel that must end to its detail (Detail*).
	Ended map[string]string
}

var errRoleMoved = errors.New("access: role changed during the re-check")

// SettingsKindOf returns the settings kind of a channel opened with in (ADR-0067 item 2).
func SettingsKindOf(in RegisterInput) inventory.SettingsKind {
	switch {
	case in.GitService == gitproto.LFSTransfer:
		return inventory.SettingsGitLFS
	case in.GitService == gitproto.ReceivePack:
		return inventory.SettingsGitPush
	case in.GitService != "":
		return inventory.SettingsGitRead
	case in.Subsystem == "sftp":
		return inventory.SettingsFileTransfer
	case in.APIHost != "":
		return inventory.SettingsAPI
	default:
		return inventory.SettingsShell
	}
}

// FillLive sets the role fields of l from this registration (ADR-0067 item 2): the role, the role version read when
// the channel was registered, the input it was registered with and its settings fingerprint.
func (reg *ChannelReg) FillLive(l *Live, in RegisterInput) {
	if reg.Role != nil {
		l.RoleID, l.RoleVersion = reg.Role.ID, reg.Role.Version
	}
	l.Input, l.Settings = in, reg.Settings
}

// RecheckLive re-runs the channel check of RegisterChannel (checkChannel, without the concurrency limits and the
// storage reserve) for live channels of one role after the role changed, and compares each channel's settings
// fingerprint with the current role's (ADR-0067 items 1, 2 and 7). It never uses the writer: step 1 reads the policy
// state and the role in one short read transaction; step 2 checks the channels in batches of at most RecheckBatch per
// read transaction, each of which first verifies that neither the policy nor the role version moved since step 1, and
// otherwise starts over from step 1. A grant that is active is enough (MinRemainingToConnect is for new channels).
//
// On error the result holds what was decided before the error; the caller ends every channel not in Passed with
// DetailCheckFailed (fail closed). ctx bounds the whole call.
func (svc *Service) RecheckLive(ctx context.Context, roleID string, chans []LiveCheck) (*RecheckResult, error) {
	res := &RecheckResult{Ended: map[string]string{}}
	for range maxRecheckRestarts {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		var err error
		res, err = svc.recheckOnce(ctx, roleID, chans)
		if !errors.Is(err, errPolicyMoved) && !errors.Is(err, errRoleMoved) {
			return res, err
		}
	}
	return &RecheckResult{Ended: map[string]string{}}, apperr.New(apperr.CodeConflict, "policy is changing rapidly")
}

func (svc *Service) recheckOnce(ctx context.Context, roleID string, chans []LiveCheck) (*RecheckResult, error) {
	res := &RecheckResult{Ended: map[string]string{}}
	snap, err := svc.engine.Current(ctx)
	if err != nil {
		return res, err
	}
	// Step 1: the policy snapshot and the role row.
	var role *inventory.Role
	err = svc.s.ReadTxNamed(ctx, "access.recheck_role", func(q *db.Queries) error {
		if err := samePolicy(ctx, q, snap); err != nil {
			return err
		}
		row, err := q.GetRole(ctx, roleID)
		if err != nil {
			return err
		}
		role = inventory.RoleFromRow(row)
		return nil
	})
	if err != nil {
		return res, err
	}
	res.RoleVersion, res.RoleUpdatedAt = role.Version, role.UpdatedAt
	if svc.recheckStep != nil {
		svc.recheckStep(0)
	}
	admit := newAdmitRole(role)
	fps := map[inventory.SettingsKind]string{} // "": cannot be computed
	for _, c := range chans {
		k := SettingsKindOf(c.Input)
		if _, ok := fps[k]; !ok {
			fp, err := role.SettingsFingerprint(k)
			if err != nil {
				fp = ""
			}
			fps[k] = fp
		}
	}
	// Step 2: the channels, in batches.
	for start := 0; start < len(chans); start += RecheckBatch {
		batch := chans[start:min(start+RecheckBatch, len(chans))]
		var passed []string
		var ended map[string]string
		err := svc.s.ReadTxNamed(ctx, "access.recheck_channels", func(q *db.Queries) error {
			passed, ended = nil, map[string]string{}
			if err := samePolicy(ctx, q, snap); err != nil {
				return err
			}
			row, err := q.GetRole(ctx, roleID)
			if err != nil {
				return err
			}
			if row.Version != role.Version {
				return errRoleMoved
			}
			now := svc.opts.Clock.Now()
			for _, c := range batch {
				detail, err := svc.recheckOne(ctx, q, now, snap, admit, roleID, c, fps)
				if err != nil {
					return err
				}
				if detail == "" {
					passed = append(passed, c.ChannelID)
				} else {
					ended[c.ChannelID] = detail
				}
			}
			return nil
		})
		if err != nil {
			return res, err
		}
		res.Passed = append(res.Passed, passed...)
		maps.Copy(res.Ended, ended)
		if svc.recheckStep != nil {
			svc.recheckStep(start/RecheckBatch + 1)
		}
	}
	return res, nil
}

// recheckOne checks one live channel in the batch transaction q; it returns "" when the channel may keep running and
// its end detail otherwise. An error is a failure to check (the batch fails).
func (svc *Service) recheckOne(ctx context.Context, q *db.Queries, now time.Time, snap *policy.Snapshot, admit *admitRole, roleID string,
	c LiveCheck, fps map[inventory.SettingsKind]string) (string, error) {
	in := c.Input
	sess, err := q.GetSessionByGrant(ctx, in.GrantID)
	if errors.Is(err, sql.ErrNoRows) {
		return DetailAccessEnded, nil
	} else if err != nil {
		return "", err
	}
	g, err := svc.checkGrant(ctx, q, now, snap, in, sess.ID)
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, ErrAccessEnded), errors.Is(err, ErrLockdown), errors.Is(err, ErrNotFoundOrForbidden):
		return DetailAccessEnded, nil
	case err != nil:
		return "", err
	}
	if g.RoleID != roleID {
		return DetailAccessEnded, nil
	}
	// check returns a detail exactly when the admission fails; its error is the answer for a new channel.
	if _, detail, _ := admit.check(g, in); detail != "" {
		return detail, nil
	}
	switch fp := fps[SettingsKindOf(in)]; {
	case fp == "":
		return DetailCheckFailed, nil
	case fp != c.Settings:
		return DetailSettingsChanged, nil
	}
	return "", nil
}

// samePolicy fails with errPolicyMoved when the stored policy state is no longer snap's.
func samePolicy(ctx context.Context, q *db.Queries, snap *policy.Snapshot) error {
	ps, err := q.GetPolicyState(ctx)
	if err != nil {
		return err
	}
	if ps.Version != snap.Version || (ps.Lockdown == 1) != snap.Lockdown {
		return errPolicyMoved
	}
	return nil
}
