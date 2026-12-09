package hostd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"agent-sandboxing/backend/internal/gate"
	"agent-sandboxing/backend/internal/hostops"
	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/queue"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/logger"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/proxy"
	"agent-sandboxing/backend/internal/repository"
	"agent-sandboxing/backend/internal/rpc"

	"github.com/google/uuid"
	"github.com/hibiken/asynq"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

const (
	// overhead is the time a run may use on top of its commands.
	overhead     = 30 * time.Second
	maxBadFrames = 3
	capKeySize   = 32
	guestProxy   = "http://127.0.0.1:3128"
)

// outcome is how a run ended.
type outcome struct {
	state  model.RunState
	reason string
	export bool
}

// HandleStart is the Asynq handler for run:start. A repeated message finds nothing to claim and does nothing.
func (m *Manager) HandleStart(ctx context.Context, t *asynq.Task) error {
	var p queue.RunStart
	if err := json.Unmarshal(t.Payload(), &p); err != nil {
		return fmt.Errorf("bad payload: %w: %w", err, asynq.SkipRetry)
	}
	id, err := uuid.Parse(p.RunID)
	if err != nil {
		return fmt.Errorf("bad run id: %w: %w", err, asynq.SkipRetry)
	}
	m.wg.Add(1)
	defer m.wg.Done()
	claimed := time.Now()
	run, err := m.Repo.Claim(ctx, id, m.Cfg.Host.ID)
	if errors.Is(err, repository.ErrNotClaimable) {
		return nil
	}
	if err != nil {
		return err
	}
	return m.execute(telemetry.WithTraceParent(ctx, run.TraceParent), run, claimed)
}

type session struct {
	*Manager
	run     *model.Run
	inst    *hostops.Instance
	log     zerolog.Logger
	frames  chan rpc.Frame
	broken  chan string
	out     *recorder
	bad     int
	claimed time.Time
	started bool
	warm    bool
}

func (m *Manager) execute(ctx context.Context, run *model.Run, claimed time.Time) error {
	ctx, span := telemetry.Tracer().Start(ctx, "run", trace.WithAttributes(attribute.String("run.id", run.ID.String()), attribute.String("sandbox.driver", m.Caps.Driver)))
	defer span.End()
	log := logger.WithTrace(ctx, m.Log.With().Str("run_id", run.ID.String()).Str("tenant_id", run.TenantID).Logger())

	inst, warm, err := m.take(ctx, run)
	if err != nil {
		// Nothing hostile has run, so another try is safe.
		log.Error().Err(err).Msg("no sandbox; the run goes back to the queue")
		return errors.Join(err, m.bg(func(ctx context.Context) error { return m.Repo.Unclaim(ctx, run.ID, false) }))
	}
	log = log.With().Str("sandbox_id", inst.ID.String()).Logger()

	budget := overhead
	for _, c := range run.Commands {
		budget += time.Duration(c.TimeoutSeconds) * time.Second
	}
	deadline := m.Clock.Now().Add(budget)
	key := make([]byte, capKeySize)
	_, _ = rand.Read(key)
	sum := sha256.Sum256(key)
	err = m.Host.SetDeadline(inst.ID, deadline)
	if err == nil {
		err = m.Repo.Bind(ctx, repository.Binding{RunID: run.ID, SandboxID: inst.ID, TenantID: run.TenantID, Policy: run.EgressPolicy, KeyHash: hex.EncodeToString(sum[:]),
			Deadline: deadline, Driver: m.Caps.Driver, Tier: string(m.Caps.Tier), Unsafe: m.Caps.Unsafe, Warm: warm})
	}
	if err != nil {
		m.discard(inst)
		return errors.Join(err, m.bg(func(ctx context.Context) error { return m.Repo.Unclaim(ctx, run.ID, false) }))
	}

	runCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	defer cancel(nil)
	m.mu.Lock()
	m.live[inst.ID].run, m.live[inst.ID].cancel = run, cancel
	m.mu.Unlock()
	s := &session{Manager: m, run: run, inst: inst, log: log, frames: make(chan rpc.Frame, 16), broken: make(chan string, 1), out: newRecorder(m.Live, run.ID.String(), &log), claimed: claimed, warm: warm}
	go s.receive()
	timed, stop := context.WithDeadline(runCtx, deadline)
	res := s.work(timed, key)
	stop()
	s.finish(ctx, res)
	return nil // the run has a result; it is never repeated
}

// bg runs a database call that must happen even if the task's context is gone.
func (m *Manager) bg(fn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	return fn(ctx)
}

func (m *Manager) must(log *zerolog.Logger, what string, fn func(context.Context) error) {
	if err := m.bg(fn); err != nil {
		log.Error().Err(err).Msg(what)
	}
}

// receive reads the guest's frames. Three bad frames end the run.
func (s *session) receive() {
	defer close(s.frames)
	for {
		f, err := s.inst.Conn.Recv()
		if errors.Is(err, rpc.ErrBadFrame) {
			if s.bad++; s.bad < maxBadFrames {
				continue
			}
			s.broken <- "protocol_violation"
			return
		}
		if err != nil {
			return
		}
		s.frames <- f
	}
}

func (s *session) work(ctx context.Context, key []byte) outcome {
	if o := s.unpack(ctx); o != nil {
		return *o
	}
	for _, c := range s.run.Commands {
		online := c.Name == "install" && len(s.Policies[s.run.EgressPolicy].Rules) > 0
		if online {
			if err := s.attach(ctx, key); err != nil {
				s.log.Error().Err(err).Msg("cannot attach the network")
				return outcome{model.RunInfraError, "network_unavailable", false}
			}
		}
		o := s.command(ctx, c)
		if online {
			if err := s.detach(); err != nil {
				s.log.Error().Err(err).Msg("cannot detach the network")
				return outcome{model.RunInfraError, "network_not_detached", false}
			}
		}
		if o != nil {
			return *o
		}
	}
	return outcome{model.RunSucceeded, "", true}
}

func (s *session) unpack(ctx context.Context) *outcome {
	ctx, span := telemetry.Tracer().Start(ctx, "unpack")
	defer span.End()
	r, _, err := s.Blobs.Open(ctx, "input/"+s.run.InputID.String())
	if errors.Is(err, blob.ErrNotFound) {
		return &outcome{model.RunFailed, "input_expired", false}
	}
	if err != nil {
		s.log.Error().Err(err).Msg("cannot open the input")
		return &outcome{model.RunInfraError, "input_unavailable", false}
	}
	defer func() { _ = r.Close() }()
	err = s.Host.Unpack(ctx, s.inst.ID, r)
	var bad *hostops.BadInputError
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		o := s.interrupted(ctx)
		return &o
	case errors.As(err, &bad):
		s.security(s.inst.ID, s.run, []model.SecurityEvent{{Source: model.SourceGate, Type: "input_rejected", Detail: map[string]any{"message": bad.Message}}})
		return &outcome{model.RunFailed, "input_rejected", false}
	case errors.Is(err, hostops.ErrNoSpace):
		return &outcome{model.RunFailed, "input_does_not_fit", false}
	default:
		if o := s.lost(); o.reason == "out_of_memory" {
			return o
		}
		s.log.Error().Err(err).Msg("unpack failed")
		return &outcome{model.RunInfraError, "unpack_failed", false}
	}
}

// attach opens the sandbox's only way out: the link goes up and the proxy starts its listener.
func (s *session) attach(ctx context.Context, key []byte) error {
	id := s.inst.ID
	if err := hostops.SetLink(id, true); err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	if err := s.Host.Proxy.Attach(ctx, proxy.Attach{SandboxID: id.String(), Interface: hostops.LinkName(id), Address: hostops.Gateway(s.inst.Slot), Key: key, Policy: s.run.EgressPolicy, Deadline: deadline}); err != nil {
		return err
	}
	s.setAttached(id, true)
	return s.inst.Conn.Send(rpc.Configure, rpc.ConfigureBody{Gateway: hostops.Gateway(s.inst.Slot), Key: key})
}

func (s *session) detach() error {
	id := s.inst.ID
	s.setAttached(id, false)
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	events, err := s.Host.Proxy.Detach(ctx, id.String())
	s.security(id, s.run, events)
	return errors.Join(err, hostops.SetLink(id, false))
}

// command runs one step. nil means go on with the next one.
func (s *session) command(ctx context.Context, c model.Command) *outcome {
	ctx, span := telemetry.Tracer().Start(ctx, "command "+c.Name)
	defer span.End()
	limit := time.Duration(c.TimeoutSeconds) * time.Second
	env := append([]string{"CI=true", "http_proxy=" + guestProxy, "HTTP_PROXY=" + guestProxy, "npm_config_proxy=" + guestProxy}, s.Profiles[s.run.Profile].Env...)
	if err := s.inst.Conn.Send(rpc.RunCmd, rpc.RunCmdBody{ID: c.Seq, Argv: c.Argv, Env: env}); err != nil {
		return s.lost()
	}
	s.must(&s.log, "cannot store the command start", func(ctx context.Context) error { return s.Repo.CommandStarted(ctx, s.run.ID, c.Seq) })
	timer := time.NewTimer(limit) // the host's clock, not the guest's (R5)
	defer timer.Stop()
	due := time.Now().Add(limit)
	for {
		select {
		case <-timer.C:
			s.Metrics.DeadlineLateSec.Observe(time.Since(due).Seconds())
			s.security(s.inst.ID, s.run, []model.SecurityEvent{{Source: model.SourceTimer, Type: "command_timeout", Detail: map[string]any{"command": c.Name, "limit_seconds": c.TimeoutSeconds}}})
			return &outcome{model.RunTimedOut, c.Name + "_timeout", false}
		case <-ctx.Done():
			o := s.interrupted(ctx)
			return &o
		case reason := <-s.broken:
			return s.violation(reason)
		case f, ok := <-s.frames:
			if !ok {
				return s.lost()
			}
			done, err := s.frame(f, c)
			if err != nil {
				return s.violation("protocol_violation")
			}
			if done != nil {
				s.must(&s.log, "cannot store the command result", func(ctx context.Context) error { return s.Repo.CommandFinished(ctx, s.run.ID, c.Seq, done.Code) })
				if done.Code != 0 {
					return &outcome{model.RunFailed, c.Name + "_failed", true}
				}
				return nil
			}
		}
	}
}

func (s *session) frame(f rpc.Frame, c model.Command) (*rpc.ExitedBody, error) {
	switch f.Type { //nolint:exhaustive // Recv accepts only guest messages
	case rpc.Started:
		if !s.started {
			s.started = true
			took := time.Since(s.claimed)
			mode := "cold"
			if s.warm {
				mode = "warm"
			}
			s.Metrics.StartSeconds.WithLabelValues(s.Caps.Driver, mode).Observe(took.Seconds())
			s.must(&s.log, "cannot store the start", func(ctx context.Context) error {
				return errors.Join(s.Repo.RunStarted(ctx, s.run.ID, took), s.Repo.SetRunState(ctx, s.run.ID, s.run.TenantID, model.RunRunning, ""))
			})
		}
	case rpc.Output:
		o, err := rpc.Decode[rpc.OutputBody](f)
		if err != nil || (o.Stream != "stdout" && o.Stream != "stderr") {
			return nil, rpc.ErrBadFrame
		}
		if o.ID == c.Seq {
			s.out.write(c.Name, o.Stream, o.Data)
		}
	case rpc.Exited:
		e, err := rpc.Decode[rpc.ExitedBody](f)
		if err != nil {
			return nil, err
		}
		if e.ID == c.Seq {
			if e.Error != "" {
				s.out.write(c.Name, "stderr", []byte("sandbox: "+e.Error+"\n"))
			}
			return &e, nil
		}
	}
	return nil, nil //nolint:nilnil // no result yet
}

func (s *session) violation(reason string) *outcome {
	s.security(s.inst.ID, s.run, []model.SecurityEvent{{Source: model.SourceRPC, Type: reason}})
	return &outcome{model.RunFailed, reason, false}
}

// lost explains why the channel ended, from host evidence only.
func (s *session) lost() *outcome {
	select {
	case reason := <-s.broken:
		return s.violation(reason)
	default:
	}
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	if s.Host.Observe(ctx, s.inst.ID).OOMKills > 0 {
		return &outcome{model.RunFailed, "out_of_memory", false}
	}
	return &outcome{model.RunFailed, "sandbox_exited", false}
}

func (s *session) interrupted(ctx context.Context) outcome {
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errCancelled):
		return outcome{model.RunCancelled, "cancelled_by_user", false}
	case errors.Is(cause, errShutdown):
		return outcome{model.RunInfraError, "host_shutdown", false}
	case errors.Is(cause, errNetwork):
		return outcome{model.RunInfraError, "network_unavailable", false}
	default:
		s.security(s.inst.ID, s.run, []model.SecurityEvent{{Source: model.SourceTimer, Type: "run_deadline"}})
		return outcome{model.RunTimedOut, "run_deadline", false}
	}
}

// finish tears the sandbox down, exports between revocation and termination, and stores the result.
func (s *session) finish(ctx context.Context, o outcome) {
	_, span := telemetry.Tracer().Start(ctx, "teardown")
	defer span.End()
	s.setAttached(s.inst.ID, false)
	s.must(&s.log, "cannot store the state", func(ctx context.Context) error {
		return s.Repo.SetRunState(ctx, s.run.ID, s.run.TenantID, model.RunFinalizing, "")
	})
	var export func(context.Context, bool)
	if o.export && len(s.run.Exports) > 0 {
		export = func(ctx context.Context, frozen bool) {
			if !frozen {
				o = outcome{state: model.RunFailed, reason: "export_unavailable"}
				return
			}
			if err := s.exportAll(ctx); err != nil {
				s.log.Error().Err(err).Msg("export failed")
				o = outcome{state: model.RunFailed, reason: "export_unavailable"}
			}
		}
	}
	// The result is stored before the quota comes back, so a client never sees free quota and an open run.
	stored := false
	store := func() {
		if stored {
			return
		}
		stored = true
		s.storeLog()
		s.must(&s.log, "cannot store the result", func(ctx context.Context) error {
			return s.Repo.SetRunState(ctx, s.run.ID, s.run.TenantID, o.state, o.reason)
		})
		s.Metrics.Runs.WithLabelValues(string(o.state), o.reason).Inc()
		s.log.Info().Str("state", string(o.state)).Str("reason", o.reason).Bool("warm", s.warm).Msg("run finished")
	}
	s.teardown(s.inst.ID, s.run, func(ctx context.Context, frozen bool) {
		if export != nil {
			export(ctx, frozen)
		}
		store()
	})
	store() // teardown failed before the export step
	s.inst.Close()
	for range s.frames {
	}
}

func (s *session) storeLog() {
	s.out.close()
	s.must(&s.log, "cannot store the output", func(ctx context.Context) error {
		_, _, err := s.Blobs.Put(ctx, "log/"+s.run.ID.String(), bytes.NewReader(s.out.final.Bytes()), maxLogBlob)
		if s.out.truncated {
			err = errors.Join(err, s.Repo.OutputTruncated(ctx, s.run.ID))
		}
		return err
	})
}

func (s *session) exportAll(ctx context.Context) error {
	w, err := gate.OpenWorkspace(s.Host.Workspace(s.inst.ID))
	if err != nil {
		return err
	}
	defer func() { _ = w.Close() }()
	var hostErr error
	for _, path := range s.run.Exports {
		a := model.Artifact{ID: clock.NewID(), RunID: s.run.ID, TenantID: s.run.TenantID, Path: path, Status: "rejected"}
		raw, err := w.Read(path)
		var rejected *gate.RejectionError
		switch {
		case errors.As(err, &rejected):
			a.Reason = rejected.Reason
			s.Metrics.Denials.WithLabelValues(string(model.SourceGate), rejected.Reason).Inc()
			s.security(s.inst.ID, s.run, []model.SecurityEvent{{Source: model.SourceGate, Type: "export_rejected", Detail: map[string]any{"path": path, "reason": rejected.Reason}}})
		case err != nil:
			hostErr = errors.Join(hostErr, err)
			a.Reason = "host_error"
		default:
			a.SHA256, a.SizeBytes, err = s.Blobs.Put(ctx, "artifact/"+a.ID.String(), bytes.NewReader(raw), gate.MaxArtifact)
			if err != nil {
				hostErr = errors.Join(hostErr, err)
				a.Reason, a.SHA256, a.SizeBytes = "host_error", "", 0
			} else {
				a.Status = "accepted"
			}
		}
		if err := s.Repo.AddArtifact(ctx, &a); err != nil {
			hostErr = errors.Join(hostErr, err)
		}
	}
	return hostErr
}
