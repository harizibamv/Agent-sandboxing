//go:build integration

// Package integration tests the schema, the repositories and the API against real PostgreSQL and Redis.
package integration

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/handler"
	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/lib/output"
	"agent-sandboxing/backend/internal/lib/ratelimit"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/policy"
	"agent-sandboxing/backend/internal/repository"
	"agent-sandboxing/backend/internal/router"
	"agent-sandboxing/backend/internal/server"
	"agent-sandboxing/backend/internal/service"
	"agent-sandboxing/backend/internal/testing/client"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/labstack/echo/v4"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"
)

const (
	password = "p w'd/+%&" // characters that broke the boilerplate's connection URL
	hostID   = "h1"
)

var (
	dbConf                    config.DatabaseConfig
	redisAddr                 string
	owner, apiDB, workDB, hDB *database.Database
	runs                      *repository.Runs
	hosts                     *repository.Host
	workers                   *repository.Worker
	quota                     = model.Quota{MaxRuns: 1000, MaxVCPU: 1000, MaxMemoryMiB: 1 << 20}
)

func TestMain(m *testing.M) { os.Exit(setup(m)) }

func setup(m *testing.M) int {
	// On Windows the library would mount the named pipe into its Linux clean-up container.
	const override = "TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE"
	if runtime.GOOS == "windows" && os.Getenv(override) == "" {
		_ = os.Setenv(override, "/var/run/docker.sock")
	}
	ctx := context.Background()
	pg, err := postgres.Run(ctx, "postgres:17-alpine", postgres.WithUsername("admin"), postgres.WithPassword("admin"), postgres.WithDatabase("sandbox"), postgres.BasicWaitStrategies())
	defer func() {
		if pg != nil {
			_ = pg.Terminate(ctx)
		}
	}()
	check(err)
	rd, err := tcredis.Run(ctx, "redis:8-alpine")
	defer func() {
		if rd != nil {
			_ = rd.Terminate(ctx)
		}
	}()
	check(err)
	redisAddr, err = rd.Endpoint(ctx, "")
	check(err)

	// The owner is not a superuser, as in production. Otherwise row-level security would never apply to it.
	conn, err := pgx.Connect(ctx, pg.MustConnectionString(ctx, "sslmode=disable"))
	check(err)
	for _, q := range []string{`CREATE ROLE sandbox_owner LOGIN CREATEROLE PASSWORD 'p w''d/+%&'`, `ALTER DATABASE sandbox OWNER TO sandbox_owner`, `ALTER SCHEMA public OWNER TO sandbox_owner`} {
		_, err = conn.Exec(ctx, q)
		check(err)
	}
	_ = conn.Close(ctx)

	host, err := pg.Host(ctx)
	check(err)
	port, err := pg.MappedPort(ctx, "5432/tcp")
	check(err)
	n, err := strconv.Atoi(port.Port())
	check(err)
	dbConf = config.DatabaseConfig{Host: host, Port: n, Name: "sandbox", User: "sandbox_owner", Password: password, SSLMode: "disable", MaxOpenConns: 20, MinIdleConns: 1,
		ConnMaxLifetime: time.Hour, ConnMaxIdleTime: time.Hour, APIPassword: password, WorkerPassword: password, HostPassword: password}
	from, to, err := database.Migrate(ctx, dbConf)
	check(err)
	if from != 0 || to != 1 {
		panic(fmt.Sprint("migration versions ", from, to))
	}
	owner, apiDB, workDB, hDB = connect("sandbox_owner"), connect("sandbox_api"), connect("sandbox_worker"), connect("sandbox_host")
	defer owner.Close()
	defer apiDB.Close()
	defer workDB.Close()
	defer hDB.Close()
	runs, hosts, workers = repository.NewRuns(apiDB), repository.NewHost(hDB), repository.NewWorker(workDB)
	return m.Run()
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func connect(user string) *database.Database {
	c := dbConf
	c.User = user
	db, err := database.New(context.Background(), c)
	check(err)
	return db
}

// tenant gives every test its own tenant, so that tests can run in parallel.
func tenant() string { return "t-" + uuid.NewString() }

func newInput(t *testing.T, tenantID string) uuid.UUID {
	t.Helper()
	in := &model.Input{ID: clock.NewID(), TenantID: tenantID, UserID: "u", SHA256: "x", SizeBytes: 1}
	require.NoError(t, runs.CreateInput(t.Context(), in))
	return in.ID
}

func newRun(tenantID string, input uuid.UUID, key string) *model.Run {
	return &model.Run{ID: clock.NewID(), TenantID: tenantID, UserID: "u", InputID: input, Profile: "node", EgressPolicy: "none", VCPU: 1, MemoryMiB: 256,
		Exports: []string{}, IdempotencyKey: key, RequestHash: "h", Commands: []model.Command{{Seq: 1, Name: "test", Argv: []string{"npm", "test"}, TimeoutSeconds: 5}}}
}

func queued(t *testing.T, tenantID string) *model.Run {
	t.Helper()
	r, created, err := runs.Create(t.Context(), newRun(tenantID, newInput(t, tenantID), uuid.NewString()), quota)
	require.NoError(t, err)
	require.True(t, created)
	return r
}

// bound returns a claimed run in a sandbox of its own.
func bound(t *testing.T, tenantID, hostID string) (*model.Run, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	r := queued(t, tenantID)
	_, err := hosts.Claim(ctx, r.ID, hostID)
	require.NoError(t, err)
	sb := ready(t, hostID)
	require.NoError(t, hosts.Bind(ctx, binding(r, sb)))
	return r, sb
}

func ready(t *testing.T, hostID string) uuid.UUID {
	t.Helper()
	id := clock.NewID()
	require.NoError(t, hosts.CreateSandbox(t.Context(), id, hostID, "gvisor", time.Minute))
	require.NoError(t, hosts.MarkReady(t.Context(), id))
	return id
}

func binding(r *model.Run, sb uuid.UUID) repository.Binding {
	return repository.Binding{RunID: r.ID, SandboxID: sb, TenantID: r.TenantID, Policy: "none", KeyHash: "k", Deadline: time.Now().Add(time.Minute), Driver: "gvisor", Tier: "user_kernel"}
}

type api struct {
	*client.Client
	cfg  *config.Config
	e    *echo.Echo
	s    *server.Server
	stop context.CancelFunc
	done chan error
	live *output.Live
	blob *blob.Disk
}

// newAPI starts the real server on a free port.
func newAPI(t *testing.T, tenantID string, change func(*config.Config), extra func(*echo.Echo)) *api {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // test
	require.NoError(t, err)
	_, port, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	require.NoError(t, ln.Close())
	c := dbConf
	c.User = "sandbox_api"
	cfg := &config.Config{Primary: config.Primary{Env: "test"}, Database: c, Redis: config.RedisConfig{Address: redisAddr}, Auth: config.AuthConfig{Provider: "local", LocalSecret: "0123456789abcdef0123456789abcdef"},
		Server: config.ServerConfig{Port: port, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second, ShutdownTimeout: 5 * time.Second, RatePerSecond: 1000, RateBurst: 1000}}
	if change != nil {
		change(cfg)
	}
	log := zerolog.Nop()
	metrics := telemetry.NewMetrics()
	s, err := server.New(t.Context(), cfg, &log, metrics)
	require.NoError(t, err)
	pol, err := policy.Load("../../../../deploy/policies.json")
	require.NoError(t, err)
	disk, err := blob.NewDisk(t.TempDir())
	require.NoError(t, err)
	v, err := auth.NewLocal(cfg, clock.Real{})
	require.NoError(t, err)
	live := output.NewLive(s.Redis)
	lim := ratelimit.New(s.Redis, cfg.Server.RatePerSecond, cfg.Server.RateBurst, clock.Real{}, func(error) { metrics.RateFallback.Inc() })
	svc := service.NewRuns(repository.NewRuns(s.DB), disk, pol, quota)
	e := router.New(s, router.Handlers{System: handler.NewSystem(s), Runs: handler.NewRuns(svc, live)}, v, lim)
	if extra != nil {
		extra(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a := &api{cfg: cfg, e: e, s: s, stop: cancel, done: make(chan error, 1), live: live, blob: disk}
	go func() { a.done <- s.Run(ctx, e) }()
	token, err := v.Issue(auth.Identity{TenantID: tenantID, UserID: "u"}, time.Hour)
	require.NoError(t, err)
	a.Client = client.New("http://127.0.0.1:"+port, token)
	require.Eventually(t, func() bool {
		resp, err := http.Get(a.Base + "/livez") //nolint:noctx // test
		if err == nil {
			_ = resp.Body.Close()
		}
		return err == nil
	}, 5*time.Second, 10*time.Millisecond)
	t.Cleanup(func() { cancel(); a.HTTP.CloseIdleConnections() })
	return a
}

func (a *api) as(t *testing.T, tenantID string) *client.Client {
	t.Helper()
	v, err := auth.NewLocal(a.cfg, clock.Real{})
	require.NoError(t, err)
	token, err := v.Issue(auth.Identity{TenantID: tenantID, UserID: "u"}, time.Hour)
	require.NoError(t, err)
	return client.New(a.Base, token)
}
