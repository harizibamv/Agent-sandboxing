//go:build e2e

// Package e2e tests the running Compose stack. `task test:e2e` starts the stack and builds the probe first.
package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/auth"
	"agent-sandboxing/backend/internal/config"
	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/testing/client"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

const (
	apiURL    = "http://127.0.0.1:18700"
	devSecret = "local-development-secret-0123456789abcdef"
	hostName  = "agent-sandboxing-host-1"
	warmPool  = 2
	cleanMax  = 60 * time.Second
)

var (
	db     *database.Database
	probe  []byte
	secret string
)

func TestMain(m *testing.M) {
	var err error
	db, err = database.New(context.Background(), config.DatabaseConfig{Host: "127.0.0.1", Port: 18702, User: "sandbox_owner", Password: "dev-owner", Name: "sandbox", SSLMode: "disable", MaxOpenConns: 5, ConnMaxLifetime: time.Hour, ConnMaxIdleTime: time.Hour})
	must(err)
	probe, err = os.ReadFile("../../../../tmp/sandbox-probe")
	must(err)
	raw, err := os.ReadFile("../../../../deploy/dev/credentials.json")
	must(err)
	var creds map[string]string
	must(json.Unmarshal(raw, &creds))
	secret = creds["registry-token"]
	os.Exit(m.Run())
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		os.Exit(1)
	}
}

type tenant struct {
	*client.Client
	t     *testing.T
	input uuid.UUID
}

func newTenant(t *testing.T, files ...client.File) *tenant {
	t.Helper()
	v, err := auth.NewLocal(&config.Config{Primary: config.Primary{Env: "test"}, Auth: config.AuthConfig{LocalSecret: devSecret}}, clock.Real{})
	require.NoError(t, err)
	token, err := v.Issue(auth.Identity{TenantID: "e2e-" + uuid.NewString(), UserID: "u"}, time.Hour)
	require.NoError(t, err)
	c := client.New(apiURL, token)
	raw, err := client.Archive(append(files, client.File{Name: "p", Mode: 0o755, Body: probe})...)
	require.NoError(t, err)
	in, err := c.Upload(t.Context(), raw)
	require.NoError(t, err)
	return &tenant{Client: c, t: t, input: in}
}

func sh(script string, seconds int) client.Command {
	return client.Command{Argv: []string{"/bin/sh", "-c", script}, TimeoutSeconds: seconds}
}

// start queues a run. An empty install means that the run has only the test command.
func (n *tenant) start(install, test string, change func(*client.Request)) uuid.UUID {
	n.t.Helper()
	req := client.Request{InputID: n.input, Profile: "node", EgressPolicy: "package-mirror", Test: sh(test, 20)}
	if install != "" {
		c := sh(install, 20)
		req.Install = &c
	}
	if change != nil {
		change(&req)
	}
	r, err := n.Create(n.t.Context(), "", req)
	require.NoError(n.t, err)
	return r.ID
}

// finish waits for the result and for confirmed cleanup, and checks both in the database.
func (n *tenant) finish(id uuid.UUID) *model.Run {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(n.t.Context(), cleanMax)
	defer cancel()
	r, err := n.Wait(ctx, id, client.Finished)
	require.NoError(n.t, err)
	_, err = n.WaitEvent(ctx, id, "sandbox_destroyed")
	require.NoError(n.t, err, "state %s %s", r.State, r.Reason)
	var state string
	var open int
	require.NoError(n.t, db.Pool.QueryRow(ctx, `SELECT s.state, (SELECT count(*) FROM quota_reservations q WHERE q.run_id=$1 AND released_at IS NULL) FROM sandboxes s WHERE s.run_id=$1`, id).Scan(&state, &open))
	require.Equal(n.t, "destroyed", state)
	require.Zero(n.t, open)
	return r
}

func (n *tenant) waitState(id uuid.UUID, states ...model.RunState) {
	n.t.Helper()
	ctx, cancel := context.WithTimeout(n.t.Context(), cleanMax)
	defer cancel()
	_, err := n.Wait(ctx, id, func(r *model.Run) bool { return slices.Contains(states, r.State) || r.State.Terminal() })
	require.NoError(n.t, err)
}

func (n *tenant) hostEvents(id uuid.UUID) []string {
	n.t.Helper()
	ev, err := n.Events(n.t.Context(), id)
	require.NoError(n.t, err)
	var out []string
	for _, e := range ev {
		if e.Category == "security" {
			out = append(out, e.Source+"/"+e.Type)
		}
	}
	return out
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput()
	require.NoError(t, err, "docker %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

func onHost(t *testing.T, script string) string {
	t.Helper()
	return docker(t, "exec", hostName, "sh", "-c", script)
}

func signal(t *testing.T, sig, process string) {
	t.Helper()
	onHost(t, "kill -"+sig+" $(cat /run/sandbox/"+process+".pid)")
}

// requireNothingLeft waits until only the warm pool is on the host, and all kinds of traces agree about that.
func requireNothingLeft(t *testing.T) {
	t.Helper()
	const script = `echo state $(ls /run/sandbox/s | wc -l); echo slots $(ls /run/sandbox/slots | wc -l); echo mounts $(grep -c /run/sandbox/s/.*/workspace /proc/mounts);
echo links $(ls /sys/class/net | grep -c ^vh); echo cgroups $(ls -d /sys/fs/cgroup/sandboxes/*-* 2>/dev/null | wc -l); echo runtime $(runsc --root=/run/sandbox/runtime list | grep -c /run/sandbox/s/)`
	want := strings.ReplaceAll("state N\nslots N\nmounts N\nlinks N\ncgroups N\nruntime N", "N", fmt.Sprint(warmPool))
	last := ""
	for end := time.Now().Add(cleanMax); last != want && time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		last = onHost(t, script)
	}
	require.Equal(t, want, last)
	var live int
	require.Eventually(t, func() bool {
		require.NoError(t, db.Pool.QueryRow(context.Background(), `SELECT count(*) FROM sandboxes WHERE state <> 'destroyed'`).Scan(&live))
		return live == warmPool
	}, cleanMax, 500*time.Millisecond, "database rows")
	t.Log(strings.ReplaceAll(last, "\n", ", "))
}

func hostHealthy(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "docker", "exec", hostName, "sandbox", "health", "http://127.0.0.1:9090/ready").Run() == nil
	}, cleanMax, 500*time.Millisecond)
}
