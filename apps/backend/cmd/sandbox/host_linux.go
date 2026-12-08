package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/hostd"
	"agent-sandboxing/backend/internal/hostops"
	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/lib/queue"
	"agent-sandboxing/backend/internal/logger"
	"agent-sandboxing/backend/internal/policy"
	"agent-sandboxing/backend/internal/proxy"
	"agent-sandboxing/backend/internal/repository"
	"agent-sandboxing/backend/internal/server"
	"agent-sandboxing/backend/internal/supervisor"

	"github.com/hibiken/asynq"
	"github.com/rs/zerolog"
)

const (
	drainTime   = 25 * time.Second
	proxyWait   = 15 * time.Second
	selfTestMax = 40 * time.Second
	taskCheck   = 100 * time.Millisecond
)

func init() {
	commands["host"], commands["hostd"], commands["proxy"], commands["reaper"] = hostRole, hostdRole, proxyRole, reaperRole
	commands["check"], commands["unpack"] = checkRole, unpackRole
}

func newHost(cfg *config.Config, instance string) (*hostops.Host, error) {
	drv, err := hostops.NewDriver(cfg)
	if err != nil {
		return nil, err
	}
	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("find own binary: %w", err)
	}
	return hostops.New(hostops.Options{RunDir: cfg.Host.RunDir, RootfsDir: cfg.Host.RootfsDir, CgroupRoot: cfg.Host.CgroupRoot, Instance: instance, Helper: self}, drv, proxy.NewClient(cfg.Proxy.Socket)), nil
}

// hostRole is the supervisor.
func hostRole(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	h, err := newHost(cfg, "")
	if err != nil {
		return err
	}
	return supervisor.Run(ctx, cfg, h, logger.New(cfg, "supervisor"))
}

func checkRole(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	h, err := newHost(cfg, "")
	if err != nil {
		return err
	}
	caps, err := h.Check(ctx)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(caps)
}

func unpackRole(_ context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sandbox unpack DIR")
	}
	return exitError(hostops.UnpackMain(args[0]))
}

func hostdRole(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	b, flush, err := start(ctx, cfg, "hostd")
	if err != nil {
		return err
	}
	defer flush()
	pol, err := policy.Load(cfg.Policy.File)
	if err != nil {
		return err
	}
	h, err := newHost(cfg, clock.NewID().String())
	if err != nil {
		return err
	}
	caps, err := h.Check(ctx)
	if err != nil {
		return err
	}
	if err := waitProxy(ctx, h.Proxy); err != nil {
		return fmt.Errorf("%w: %w", hostops.ErrProtectionMissing, err)
	}
	db, err := database.New(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	blobs, err := blob.NewDisk(cfg.Blob.Dir)
	if err != nil {
		return err
	}
	rdb := server.NewRedis(cfg.Redis.Address)
	defer func() { _ = rdb.Close() }()

	m := &hostd.Manager{Cfg: cfg, Host: h, Repo: repository.NewHost(db), Blobs: blobs, Live: output.NewLive(rdb), Profiles: pol.Profiles, Policies: pol.Policies,
		Metrics: b.metrics, Log: b.log, Caps: caps, Clock: clock.Real{}}
	if err := h.TouchAlive(); err != nil {
		return err
	}
	tctx, cancel := context.WithTimeout(ctx, selfTestMax)
	err = m.SelfTest(tctx)
	cancel()
	if err != nil {
		return fmt.Errorf("self test: %w", err)
	}
	if err := m.Repo.Register(ctx, cfg.Host.ID, caps.Driver, cfg.Host.Slots, caps); err != nil {
		return err
	}
	return serveRuns(ctx, m, b)
}

func serveRuns(ctx context.Context, m *hostd.Manager, b *base) error {
	loopCtx, stopLoop := context.WithCancel(context.WithoutCancel(ctx))
	loopDone := make(chan struct{})
	go func() { defer close(loopDone); m.Loop(loopCtx) }()
	defer func() { stopLoop(); <-loopDone }()

	srv := asynq.NewServer(asynq.RedisClientOpt{Addr: m.Cfg.Redis.Address}, asynq.Config{
		Concurrency: m.Cfg.Host.Slots, Queues: map[string]int{queue.QueueRuns: 1}, TaskCheckInterval: taskCheck, DelayedTaskCheckInterval: time.Second,
		RetryDelayFunc:  func(n int, _ error, _ *asynq.Task) time.Duration { return min(time.Second<<min(n, 5), 30*time.Second) },
		ShutdownTimeout: 5 * time.Second, Logger: asynqLog{b.log}, LogLevel: asynq.WarnLevel,
	})
	mux := asynq.NewServeMux()
	mux.HandleFunc(queue.TaskRunStart, m.HandleStart)
	if err := srv.Start(mux); err != nil {
		return fmt.Errorf("start queue server: %w", err)
	}
	b.metrics.Ready.Store(true)
	b.log.Info().Str("driver", m.Caps.Driver).Str("isolation_tier", string(m.Caps.Tier)).Bool("unsafe_for_hostile_code", m.Caps.Unsafe).Int("slots", m.Cfg.Host.Slots).Msg("sandbox host is ready")
	<-ctx.Done()
	b.metrics.Ready.Store(false)
	b.log.Info().Msg("draining")
	srv.Stop() // take no new work
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTime)
	defer cancel()
	m.Drain(dctx)
	m.Shutdown()
	srv.Shutdown()
	return nil
}

func waitProxy(ctx context.Context, c *proxy.Client) error {
	ctx, cancel := context.WithTimeout(ctx, proxyWait)
	defer cancel()
	for {
		_, err := c.List(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("proxy does not answer: %w", err)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func reaperRole(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	b, flush, err := start(ctx, cfg, "reaper")
	if err != nil {
		return err
	}
	defer flush()
	h, err := newHost(cfg, "")
	if err != nil {
		return err
	}
	pool, err := database.New(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer pool.Close()
	b.log.Info().Msg("reaper started")
	(&hostd.Reaper{Cfg: cfg, Host: h, Repo: repository.NewHost(pool), Metrics: b.metrics, Log: b.log}).Run(ctx)
	return nil
}

func proxyRole(ctx context.Context, _ []string) error {
	cfg, err := config.LoadProxy()
	if err != nil {
		return err
	}
	b, flush, err := start(ctx, cfg, "proxy")
	if err != nil {
		return err
	}
	defer flush()
	pol, err := policy.Load(cfg.Policy.File)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(cfg.Proxy.CredentialFile)
	if err != nil {
		return fmt.Errorf("read credentials: %w", err)
	}
	creds := proxy.StaticCredentials{}
	if err := json.Unmarshal(raw, &creds); err != nil {
		return errors.New("the credential file is not a JSON object of strings") // the error could repeat a secret
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return fmt.Errorf("system certificates: %w", err)
	}
	if cfg.Proxy.ExtraCAFile != "" {
		pem, err := os.ReadFile(cfg.Proxy.ExtraCAFile)
		if err != nil {
			return fmt.Errorf("read extra CA: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("the extra CA file has no certificate")
		}
	}
	p := proxy.New(proxy.Options{Policies: pol.Policies, Credentials: creds, Resolver: net.DefaultResolver, RootCAs: roots, Listen: proxy.ListenOnInterface, Clock: clock.Real{}, Log: b.log, Metrics: b.metrics})
	go p.RunExpiry(ctx)
	return serveControl(ctx, cfg.Proxy.Socket, p, b.log, b)
}

func serveControl(ctx context.Context, socket string, p *proxy.Proxy, log *zerolog.Logger, b *base) error {
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove old socket: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", socket)
	if err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	srv := &http.Server{Handler: p.ControlHandler(), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			b.metrics.Heartbeat.WithLabelValues("proxy").SetToCurrentTime()
			select {
			case <-ctx.Done():
				_ = srv.Close()
				return
			case <-t.C:
			}
		}
	}()
	log.Info().Msg("proxy started with no attachments")
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("control socket: %w", err)
	}
	return nil
}

// asynqLog sends the library's messages to our logger.
type asynqLog struct{ l *zerolog.Logger }

func (a asynqLog) Debug(v ...any) { a.l.Debug().Msg(fmt.Sprint(v...)) }
func (a asynqLog) Info(v ...any)  { a.l.Info().Msg(fmt.Sprint(v...)) }
func (a asynqLog) Warn(v ...any)  { a.l.Warn().Msg(fmt.Sprint(v...)) }
func (a asynqLog) Error(v ...any) { a.l.Error().Msg(fmt.Sprint(v...)) }
func (a asynqLog) Fatal(v ...any) { a.l.Error().Msg(fmt.Sprint(v...)) }
