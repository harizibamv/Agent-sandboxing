package hostd

import (
	"context"
	"errors"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/hostops"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/repository"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

const (
	deadlineScan = time.Second
	// deadlineGrace gives hostd the first chance to end a run in the normal way.
	deadlineGrace = 2 * time.Second
	// aliveFor is how old hostd's sign of life may be.
	aliveFor   = 10 * time.Second
	reapBatch  = 100
	quickSweep = 5 * time.Second
)

// Reaper removes what hostd left behind. It is a separate process and shares only code with hostd.
type Reaper struct {
	Cfg     *config.Config
	Host    *hostops.Host
	Repo    *repository.Host
	Metrics *telemetry.Metrics
	Log     *zerolog.Logger
}

// Run loops until ctx ends.
func (r *Reaper) Run(ctx context.Context) {
	deadlines, sweep, quick := time.NewTicker(deadlineScan), time.NewTicker(r.Cfg.Host.ReapInterval), time.NewTicker(quickSweep)
	defer deadlines.Stop()
	defer sweep.Stop()
	defer quick.Stop()
	r.sweep(ctx, true)
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadlines.C:
			r.Metrics.Heartbeat.WithLabelValues("reaper").SetToCurrentTime()
			r.enforceDeadlines(ctx)
		case <-quick.C:
			r.sweep(ctx, false)
		case <-sweep.C:
			r.sweep(ctx, true)
		}
	}
}

// enforceDeadlines needs neither hostd nor PostgreSQL: the deadline is in a file on the host.
func (r *Reaper) enforceDeadlines(ctx context.Context) {
	now := time.Now()
	for _, id := range r.Host.StateIDs() {
		meta, err := r.Host.ReadMeta(id)
		if err != nil || meta.Deadline.IsZero() || now.Before(meta.Deadline.Add(deadlineGrace)) {
			continue
		}
		if r.Host.Dead(id) {
			continue
		}
		r.Log.Warn().Str("sandbox_id", id.String()).Msg("deadline passed; the reaper ends the sandbox")
		if _, err := r.Host.Proxy.Detach(ctx, id.String()); err != nil {
			r.Log.Warn().Err(err).Msg("proxy did not confirm; the link goes down and the lease ends its access")
		}
		if err := errors.Join(hostops.SetLink(id, false), r.Host.Kill(ctx, id)); err != nil {
			r.Log.Error().Err(err).Str("sandbox_id", id.String()).Msg("cannot end the sandbox")
			continue
		}
		r.Metrics.DeadlineLateSec.Observe(time.Since(meta.Deadline).Seconds())
	}
}

// sweep removes sandboxes whose owner is gone. The quick sweep looks only at the host and needs a dead or replaced
// owner; the full sweep also compares leases in PostgreSQL.
func (r *Reaper) sweep(ctx context.Context, full bool) {
	ids, err := r.Host.All(ctx)
	if err != nil {
		r.Log.Error().Err(err).Msg("cannot scan the host")
		return
	}
	alive, fresh := r.Host.Alive(aliveFor)
	var orphans, unsure []uuid.UUID
	for _, id := range ids {
		meta, err := r.Host.ReadMeta(id)
		switch {
		case err == nil && fresh && meta.Owner == alive:
			// Its hostd is running and looks after it, also while PostgreSQL is down.
		case err == nil && fresh:
			orphans = append(orphans, id) // left by an earlier hostd, or handed over after a failed teardown
		default:
			unsure = append(unsure, id)
		}
	}
	if full {
		orphans = append(orphans, r.expired(ctx, unsure, ids)...)
		if n, err := r.Repo.RequeueLost(ctx, r.Cfg.Host.ID, r.Cfg.Host.Lease+createTimeout); err != nil {
			r.Log.Error().Err(err).Msg("cannot requeue lost runs")
		} else if n > 0 {
			r.Log.Warn().Int("runs", n).Msg("runs of a lost hostd went back to the queue")
		}
	}
	for _, id := range orphans {
		r.reap(ctx, id)
	}
}

// expired returns sandboxes without a valid lease: those on the host, and those only in the database, which happens
// when the whole host container was restarted.
func (r *Reaper) expired(ctx context.Context, unsure, onHost []uuid.UUID) []uuid.UUID {
	leased, err := r.Repo.Leased(ctx, unsure)
	if err != nil {
		r.Log.Error().Err(err).Msg("cannot read leases")
		return nil
	}
	seen := map[uuid.UUID]bool{}
	for _, id := range onHost {
		seen[id] = true
	}
	var out []uuid.UUID
	for _, id := range unsure {
		if !leased[id] {
			out = append(out, id)
		}
	}
	rows, err := r.Repo.Expired(ctx, r.Cfg.Host.ID, reapBatch)
	if err != nil {
		r.Log.Error().Err(err).Msg("cannot list expired leases")
		return out
	}
	for _, s := range rows {
		if !seen[s.ID] {
			out = append(out, s.ID)
		}
	}
	return out
}

func (r *Reaper) reap(ctx context.Context, id uuid.UUID) {
	ctx, cancel := context.WithTimeout(ctx, teardownTimeout)
	defer cancel()
	log := r.Log.With().Str("sandbox_id", id.String()).Logger()
	if err := r.Repo.BeginTeardown(ctx, id); err != nil {
		log.Error().Err(err).Msg("cannot record the teardown; cleaning the host anyway")
	}
	err := r.Host.Destroy(ctx, id, hostops.Hooks{Step: func(s model.TeardownStep) error {
		if err := r.Repo.RecordStep(ctx, id, s); err != nil {
			log.Error().Err(err).Msg("cannot record a teardown step")
		}
		return nil
	}})
	if err == nil {
		err = r.Repo.ConfirmDestroyed(ctx, id)
	}
	if err != nil {
		r.Metrics.TeardownRetries.WithLabelValues("reaper").Inc()
		log.Error().Err(err).Msg("cleanup incomplete; it will be tried again")
		return
	}
	r.Metrics.Orphans.Inc()
	log.Warn().Msg("orphan removed")
}
