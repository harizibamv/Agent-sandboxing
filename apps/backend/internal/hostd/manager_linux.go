// Package hostd runs sandboxes on one host: the warm pool, the run itself, deadlines and teardown.
package hostd

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/hostops"
	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"
	"agent-sandboxing/backend/internal/repository"
	"agent-sandboxing/backend/internal/sandbox"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
)

const (
	beatEvery     = time.Second
	renewEvery    = 5 * time.Second
	poolEvery     = 250 * time.Millisecond
	createTimeout = 20 * time.Second
	// teardownTimeout is separate from the run's own time, so a cancelled run is still cleaned up.
	teardownTimeout = 30 * time.Second
	dbTimeout       = 10 * time.Second

	poolProfile   = "node"
	poolVCPU      = 1
	poolMemoryMiB = sandbox.MinMemoryMiB
)

// Manager owns every sandbox that this process created.
type Manager struct {
	Cfg      *config.Config
	Host     *hostops.Host
	Repo     *repository.Host
	Blobs    blob.Store
	Live     *output.Live
	Profiles map[string]policy.Profile
	Policies map[string]policy.Egress
	Metrics  *telemetry.Metrics
	Log      *zerolog.Logger
	Caps     sandbox.Capabilities
	Clock    clock.Clock

	mu   sync.Mutex
	pool []*pooled
	live map[uuid.UUID]*active
	wg   sync.WaitGroup
	// draining stops pool refills during a shutdown.
	draining bool
}

type pooled struct {
	inst    *hostops.Instance
	created time.Time
}

// active is what the loops need to know about a sandbox. run is nil while it waits in the pool.
type active struct {
	run      *model.Run
	attached bool
	cancel   context.CancelCauseFunc
}

var (
	errCancelled = errors.New("cancelled by the user")
	errShutdown  = errors.New("the host is shutting down")
	errNetwork   = errors.New("the proxy is not available")
)

// Loop keeps leases and proxy access alive and the pool full, until ctx ends.
func (m *Manager) Loop(ctx context.Context) {
	m.mu.Lock()
	if m.live == nil {
		m.live = map[uuid.UUID]*active{}
	}
	m.mu.Unlock()
	var wg sync.WaitGroup
	every := func(d time.Duration, fn func(context.Context)) {
		wg.Go(func() {
			t := time.NewTicker(d)
			defer t.Stop()
			for {
				fn(ctx)
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
	}
	every(beatEvery, m.beat)
	every(renewEvery, m.renew)
	every(poolEvery, m.fillPool)
	wg.Wait()
}

// Drain stops pool refills and waits until no run is active or ctx ends.
func (m *Manager) Drain(ctx context.Context) {
	m.mu.Lock()
	m.draining = true
	m.mu.Unlock()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for {
		m.mu.Lock()
		busy := false
		for _, a := range m.live {
			busy = busy || a.run != nil
		}
		m.mu.Unlock()
		if !busy {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// SelfTest builds and removes one real sandbox. A host that cannot do that must not take work (R7).
func (m *Manager) SelfTest(ctx context.Context) error {
	inst, err := m.create(ctx, poolProfile, poolVCPU, poolMemoryMiB, m.Clock.Now().Add(time.Minute))
	if err != nil {
		return err
	}
	m.discard(inst)
	if left, err := m.Host.Leftovers(ctx, inst.ID); err != nil || len(left) > 0 {
		return errors.Join(fmt.Errorf("self test left something behind: %v", left), err)
	}
	return nil
}

// Shutdown ends runs that are still active, empties the pool and waits for every teardown.
func (m *Manager) Shutdown() {
	m.mu.Lock()
	for _, a := range m.live {
		if a.cancel != nil {
			a.cancel(errShutdown)
		}
	}
	pool := m.pool
	m.pool = nil
	m.mu.Unlock()
	for _, p := range pool {
		m.wg.Go(func() { m.discard(p.inst) })
	}
	m.wg.Wait()
}

func (m *Manager) beat(ctx context.Context) {
	m.Metrics.Heartbeat.WithLabelValues("hostd").SetToCurrentTime()
	if err := m.Host.TouchAlive(); err != nil {
		m.Log.Error().Err(err).Msg("cannot write the alive file")
	}
	m.mu.Lock()
	ids := make([]uuid.UUID, 0, len(m.live))
	byRun := map[uuid.UUID]*active{}
	bound := 0
	for id, a := range m.live {
		ids = append(ids, id)
		if a.run != nil {
			byRun[a.run.ID] = a
			bound++
		}
	}
	m.Metrics.WarmReady.Set(float64(len(m.pool)))
	m.mu.Unlock()
	m.Metrics.SandboxesLive.WithLabelValues("bound").Set(float64(bound))
	m.Metrics.SandboxesLive.WithLabelValues("unbound").Set(float64(len(ids) - bound))

	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	cancels, err := m.Repo.Beat(ctx, m.Cfg.Host.ID, ids, m.Cfg.Host.Lease)
	if err != nil {
		if ctx.Err() == nil {
			m.Log.Error().Err(err).Msg("heartbeat failed")
		}
		return
	}
	for _, id := range cancels {
		if a := byRun[id]; a != nil && a.cancel != nil {
			a.cancel(errCancelled)
		}
	}
}

func (m *Manager) renew(ctx context.Context) {
	m.mu.Lock()
	attached := map[uuid.UUID]*active{}
	for id, a := range m.live {
		if a.attached {
			attached[id] = a
		}
	}
	m.mu.Unlock()
	for id, a := range attached {
		events, err := m.Host.Proxy.Renew(ctx, id.String())
		if err != nil && ctx.Err() == nil {
			m.mu.Lock()
			still := a.attached
			m.mu.Unlock()
			if still {
				a.cancel(errNetwork)
			}
			continue
		}
		m.security(id, a.run, events)
	}
}

// track registers a sandbox with the loops.
func (m *Manager) track(id uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.live == nil {
		m.live = map[uuid.UUID]*active{}
	}
	m.live[id] = &active{}
}

func (m *Manager) untrack(id uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.live, id)
}

func (m *Manager) setAttached(id uuid.UUID, v bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a := m.live[id]; a != nil {
		a.attached = v
	}
}

// create records the sandbox, builds it and checks it. On any failure it is torn down again.
func (m *Manager) create(ctx context.Context, profile string, vcpu, memory int, deadline time.Time) (*hostops.Instance, error) {
	prof, ok := m.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("profile %q is not on this host", profile)
	}
	ctx, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()
	id := clock.NewID()
	if err := m.Repo.CreateSandbox(ctx, id, m.Cfg.Host.ID, m.Caps.Driver, m.Cfg.Host.Lease); err != nil {
		return nil, err
	}
	m.track(id)
	inst, err := m.Host.Create(ctx, id, profile, prof.Rootfs, sandbox.LimitsFor(vcpu, memory), deadline)
	if err == nil {
		if err = m.Repo.MarkReady(ctx, id); err != nil {
			inst.Close()
		}
	}
	if err != nil {
		m.teardown(id, nil, nil)
		return nil, err
	}
	return inst, nil
}

func (m *Manager) fillPool(ctx context.Context) {
	m.mu.Lock()
	var old []*pooled
	keep := m.pool[:0]
	for _, p := range m.pool {
		if m.Clock.Now().Sub(p.created) > m.Cfg.Host.PoolMaxAge {
			old = append(old, p)
		} else {
			keep = append(keep, p)
		}
	}
	m.pool = keep
	missing := m.Cfg.Host.WarmPool - len(m.pool)
	if m.draining {
		missing = 0
	}
	m.mu.Unlock()
	for _, p := range old {
		m.discard(p.inst)
	}
	if missing <= 0 || ctx.Err() != nil {
		return
	}
	// One at a time: a refill must not take the CPU from runs that are starting.
	now := m.Clock.Now()
	inst, err := m.create(ctx, poolProfile, poolVCPU, poolMemoryMiB, now.Add(m.Cfg.Host.PoolMaxAge+time.Minute))
	if err != nil {
		if ctx.Err() == nil {
			m.Log.Error().Err(err).Msg("cannot create a pool sandbox")
		}
		return
	}
	m.mu.Lock()
	stopping := ctx.Err() != nil || m.draining
	if !stopping {
		m.pool = append(m.pool, &pooled{inst: inst, created: now})
	}
	m.mu.Unlock()
	if stopping {
		m.discard(inst)
	}
}

// take returns a clean sandbox. One that leaves the pool never goes back (R3).
func (m *Manager) take(ctx context.Context, run *model.Run) (*hostops.Instance, bool, error) {
	if run.Profile == poolProfile && run.VCPU == poolVCPU && run.MemoryMiB == poolMemoryMiB {
		m.mu.Lock()
		if n := len(m.pool); n > 0 {
			p := m.pool[0]
			m.pool = m.pool[1:]
			m.mu.Unlock()
			return p.inst, true, nil
		}
		m.mu.Unlock()
	}
	inst, err := m.create(ctx, run.Profile, run.VCPU, run.MemoryMiB, m.Clock.Now().Add(time.Hour))
	return inst, false, err
}

func (m *Manager) discard(inst *hostops.Instance) {
	inst.Close()
	m.teardown(inst.ID, nil, nil)
}

// teardown runs the seven steps. If a step fails, the row stays and the reaper finishes the job; the quota stays held.
func (m *Manager) teardown(id uuid.UUID, run *model.Run, export func(ctx context.Context, frozen bool)) {
	ctx, cancel := context.WithTimeout(context.Background(), teardownTimeout)
	defer cancel()
	start := time.Now()
	err := m.Repo.BeginTeardown(ctx, id)
	if err != nil {
		m.Log.Error().Err(err).Str("sandbox_id", id.String()).Msg("cannot record the teardown; cleaning the host anyway")
	}
	hooks := hostops.Hooks{
		Step: func(s model.TeardownStep) error {
			// A database that is down must not stop the cleanup. ConfirmDestroyed below still needs it.
			if err := m.Repo.RecordStep(ctx, id, s); err != nil {
				m.Log.Error().Err(err).Str("sandbox_id", id.String()).Msg("cannot record a teardown step")
			}
			return nil
		},
		Events:   func(ev []model.SecurityEvent) { m.security(id, run, ev) },
		Observed: func(e hostops.LimitEvents) { m.observed(id, run, e) },
	}
	if export != nil {
		hooks.Export = func(frozen bool) { export(ctx, frozen) }
	}
	err = m.Host.Destroy(ctx, id, hooks)
	if err == nil {
		err = m.Repo.ConfirmDestroyed(ctx, id)
	}
	m.untrack(id) // no more lease renewals: from here the reaper may take over
	if err != nil {
		step := "database"
		var se *hostops.StepError
		if errors.As(err, &se) {
			step = string(se.Step)
		}
		m.Metrics.TeardownRetries.WithLabelValues(step).Inc()
		m.Log.Error().Err(err).Str("sandbox_id", id.String()).Msg("teardown incomplete; the reaper will retry")
		m.Host.Abandon(id)
		return
	}
	m.Metrics.TeardownSeconds.Observe(time.Since(start).Seconds())
}

func (m *Manager) observed(id uuid.UUID, run *model.Run, e hostops.LimitEvents) {
	var ev []model.SecurityEvent
	add := func(src model.SecuritySource, typ string, n int64) {
		if n > 0 {
			ev = append(ev, model.SecurityEvent{Source: src, Type: typ, Detail: map[string]any{"count": n}})
			m.Metrics.LimitHits.WithLabelValues(typ).Inc()
		}
	}
	add(model.SourceCgroup, "memory_limit_kill", e.OOMKills)
	add(model.SourceCgroup, "host_thread_limit", e.PidsMax)
	add(model.SourceNetwork, "packets_dropped", e.NetDropped)
	m.security(id, run, ev)
}

func (m *Manager) security(id uuid.UUID, run *model.Run, ev []model.SecurityEvent) {
	if run == nil || len(ev) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	if err := m.Repo.AddSecurityEvents(ctx, id, run.ID, run.TenantID, ev); err != nil {
		m.Log.Error().Err(err).Str("sandbox_id", id.String()).Int("events", len(ev)).Msg("cannot store security events")
	}
}
