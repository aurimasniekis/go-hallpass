package access

import (
	"context"
	"log/slog"
	"time"

	"github.com/aurimasniekis/go-hallpass/internal/audit"
	"github.com/aurimasniekis/go-hallpass/internal/obs"
	"github.com/aurimasniekis/go-hallpass/internal/store"
)

// EgressChanged ends every live channel whose Upstream the current egress policy denies, with ReasonEgressChanged
// (ADR-0069 §3), and returns how many it ended. A reload calls it after it swapped the egress guard's policy; changedAt
// is when the reload started, the start of the enforcement latency. A widening ends nothing.
//
// The sweep reads the live set under the enforcer mutex, which Register's upstream check also holds, so a channel
// registering concurrently is either in the set read here or was checked against the new policy. The destination
// connections are closed only through the channels' Terminate, never directly. Each ended channel gets an
// activity.terminated audit event (actor system), written after the mutex is released; a failed audit write is logged,
// never retried into the enforcement path.
func (e *Enforcer) EgressChanged(ctx context.Context, changedAt time.Time) int {
	e.at(stageSweepStart)
	if e.egress == nil {
		return 0
	}
	e.mu.Lock()
	e.at(stageSweepLocked)
	now := e.svc.opts.Clock.Now()
	if changedAt.IsZero() || changedAt.After(now) {
		changedAt = now
	}
	var ended []string
	for _, l := range e.byID {
		if e.egressDeniedLocked(l) {
			e.endLocked(l, ReasonEgressChanged, nil, now.Sub(changedAt))
			ended = append(ended, l.ChannelID)
		}
	}
	e.mu.Unlock()
	if len(ended) > 0 {
		e.log.Info("terminated channels: their destination is no longer allowed by the egress policy",
			slog.String("end_reason", ReasonEgressChanged), slog.Int("channels", len(ended)))
		e.auditEgressEnds(ctx, ended)
	}
	return len(ended)
}

// auditEgressEnds records activity.terminated for each channel EgressChanged ended, in short write transactions of at
// most RecheckBatch events. The details name the reason only: no address values (ADR-0069 §4).
func (e *Enforcer) auditEgressEnds(ctx context.Context, ids []string) {
	ctx = context.WithoutCancel(ctx)
	for len(ids) > 0 {
		n := min(len(ids), RecheckBatch)
		batch := ids[:n]
		ids = ids[n:]
		err := e.svc.s.W().TxNamed(ctx, "access.egress_end_audit", func(tx *store.Tx) error {
			for _, id := range batch {
				if _, err := e.svc.audit.Append(ctx, tx, audit.Event{Actor: audit.System, Action: "activity.terminated",
					Target: audit.Target{Type: "channel", ID: id}, Details: map[string]any{"reason": ReasonEgressChanged}}); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			e.log.Error("recording egress_changed terminations failed", slog.Int("channels", len(batch)), obs.Err(err))
		}
	}
}
