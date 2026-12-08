// Command sandbox holds every role of the service. The first argument chooses one.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/handler"
	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/lib/queue"
	"agent-sandboxing/backend/internal/lib/ratelimit"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/logger"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"
	"agent-sandboxing/backend/internal/repository"
	"agent-sandboxing/backend/internal/router"
	"agent-sandboxing/backend/internal/server"
	"agent-sandboxing/backend/internal/service"
	"agent-sandboxing/backend/internal/worker"

	"github.com/rs/zerolog"
)

type command func(ctx context.Context, args []string) error

var commands = map[string]command{"api": api, "worker": work, "migrate": migrate, "token": token, "health": health}

func main() {
	// Both signals, because containers are stopped with SIGTERM.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string) int {
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	slices.Sort(names)
	if len(args) == 0 || commands[args[0]] == nil {
		fmt.Fprintln(os.Stderr, "usage: sandbox", strings.Join(names, "|"))
		return 2
	}
	err := commands[args[0]](ctx, args[1:])
	var code exitError
	switch {
	case errors.As(err, &code):
		return int(code)
	case err != nil:
		fmt.Fprintf(os.Stderr, "sandbox %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit code %d", int(e)) }

// base is what every long-running role starts with.
type base struct {
	cfg     *config.Config
	log     *zerolog.Logger
	metrics *telemetry.Metrics
}

// start sets up logs, traces and the metrics listener. The returned function flushes traces.
func start(ctx context.Context, cfg *config.Config, name string) (*base, func(), error) {
	b := &base{cfg: cfg, log: logger.New(cfg, name), metrics: telemetry.NewMetrics()}
	flush, err := telemetry.SetupTracing(ctx, cfg, name)
	if err != nil {
		return nil, nil, err
	}
	go func() {
		if err := telemetry.ServeMetrics(ctx, ":"+cfg.Server.MetricsPort, b.metrics); err != nil {
			b.log.Error().Err(err).Msg("metrics are not available")
		}
	}()
	return b, func() {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = flush(fctx)
	}, nil
}

func api(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	b, flush, err := start(ctx, cfg, "api")
	if err != nil {
		return err
	}
	defer flush()
	pol, err := policy.Load(cfg.Policy.File)
	if err != nil {
		return err
	}
	verifier, err := auth.New(cfg, clock.Real{})
	if err != nil {
		return err
	}
	blobs, err := blob.NewDisk(cfg.Blob.Dir)
	if err != nil {
		return err
	}
	s, err := server.New(ctx, cfg, b.log, b.metrics)
	if err != nil {
		return err
	}
	svc := service.NewRuns(repository.NewRuns(s.DB), blobs, pol, model.Quota{MaxRuns: cfg.Quota.MaxRuns, MaxVCPU: cfg.Quota.MaxVCPU, MaxMemoryMiB: cfg.Quota.MaxMemoryMiB})
	limiter := ratelimit.New(s.Redis, cfg.Server.RatePerSecond, cfg.Server.RateBurst, clock.Real{}, func(error) { b.metrics.RateFallback.Inc() })
	h := router.Handlers{System: handler.NewSystem(s), Runs: handler.NewRuns(svc, output.NewLive(s.Redis))}
	return s.Run(ctx, router.New(s, h, verifier, limiter))
}

func work(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	b, flush, err := start(ctx, cfg, "worker")
	if err != nil {
		return err
	}
	defer flush()
	db, err := database.New(ctx, cfg.Database)
	if err != nil {
		return err
	}
	defer db.Close()
	blobs, err := blob.NewDisk(cfg.Blob.Dir)
	if err != nil {
		return err
	}
	q := queue.NewPublisher(cfg.Redis.Address)
	defer func() { _ = q.Close() }()
	b.log.Info().Msg("worker started")
	(&worker.Worker{Repo: repository.NewWorker(db), Queue: q, Blobs: blobs, Metrics: b.metrics, Log: b.log}).Run(ctx)
	return nil
}

func migrate(ctx context.Context, _ []string) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	from, to, err := database.Migrate(ctx, cfg.Database)
	if err == nil {
		logger.New(cfg, "migrate").Info().Int32("from", from).Int32("to", to).Msg("schema is up to date")
	}
	return err
}

// token issues a development token. The local issuer refuses to work in production.
func token(_ context.Context, args []string) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	tenant, user := fs.String("tenant", "demo", "tenant ID"), fs.String("user", "developer", "user ID")
	ttl := fs.Duration("ttl", time.Hour, "lifetime")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	local, err := auth.NewLocal(cfg, clock.Real{})
	if err != nil {
		return err
	}
	t, err := local.Issue(auth.Identity{TenantID: *tenant, UserID: *user}, *ttl)
	if err == nil {
		fmt.Println(t)
	}
	return err
}

// health is for container health checks: the images have no curl.
func health(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sandbox health URL")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, args[0], nil) //nolint:gosec // the operator gives the address
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req) //nolint:gosec // the operator gives the address
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	return nil
}
