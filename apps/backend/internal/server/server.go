// Package server owns the shared dependencies and the HTTP listener of the API process.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/lib/telemetry"

	"github.com/redis/go-redis/v9"
	"github.com/rs/zerolog"
)

// Server holds what handlers and middleware share. It starts no job worker: each role is its own command.
type Server struct {
	Config  *config.Config
	Logger  *zerolog.Logger
	DB      *database.Database
	Redis   *redis.Client
	Metrics *telemetry.Metrics

	httpServer *http.Server
}

// NewRedis builds a client with a timeout on every operation.
func NewRedis(address string) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr: address, DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		PoolSize: 50, ContextTimeoutEnabled: true, MaxRetries: 1,
	})
}

// New connects to PostgreSQL. Redis may be down: the API then works with reduced features.
func New(ctx context.Context, cfg *config.Config, log *zerolog.Logger, m *telemetry.Metrics) (*Server, error) {
	db, err := database.New(ctx, cfg.Database)
	if err != nil {
		return nil, err
	}
	return &Server{Config: cfg, Logger: log, DB: db, Redis: NewRedis(cfg.Redis.Address), Metrics: m}, nil
}

// Run serves until ctx ends. Then it stops taking requests, lets running ones finish, and only after
// that closes the stores.
func (s *Server) Run(ctx context.Context, h http.Handler) error {
	s.httpServer = &http.Server{
		Addr: ":" + s.Config.Server.Port, Handler: h, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: s.Config.Server.ReadTimeout, WriteTimeout: s.Config.Server.WriteTimeout,
		IdleTimeout: s.Config.Server.IdleTimeout, MaxHeaderBytes: 32 << 10,
	}
	streams, stopStreams := context.WithCancel(context.WithoutCancel(ctx))
	defer stopStreams()
	s.httpServer.RegisterOnShutdown(stopStreams)
	s.httpServer.Handler = withStop(h, streams)

	failed := make(chan error, 1)
	go func() { failed <- s.httpServer.ListenAndServe() }()
	s.Logger.Info().Str("port", s.Config.Server.Port).Str("env", s.Config.Primary.Env).Msg("api started")

	var err error
	select {
	case err = <-failed:
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.Config.Server.ShutdownTimeout)
		defer cancel()
		err = s.httpServer.Shutdown(stop)
	}
	s.Close()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("http server: %w", err)
	}
	return nil
}

// Close closes the stores.
func (s *Server) Close() {
	_ = s.Redis.Close()
	s.DB.Close()
}

type stopKey struct{}

// withStop lets long streams end early on shutdown instead of using up the drain time.
func withStop(h http.Handler, stop context.Context) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), stopKey{}, stop.Done())))
	})
}

// Stopping is closed when the server begins to shut down. It is nil in tests without a server.
func Stopping(ctx context.Context) <-chan struct{} {
	ch, _ := ctx.Value(stopKey{}).(<-chan struct{}) //nolint:errcheck // nil blocks for ever, which is right
	return ch
}
