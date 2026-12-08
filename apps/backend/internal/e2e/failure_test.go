//go:build e2e

package e2e

import (
	"testing"
	"time"

	"agent-sandboxing/backend/internal/model"

	"github.com/stretchr/testify/require"
)

// TestR6_KillEachProcessAtEachStage: whatever dies, the run gets a result, its quota comes back only after cleanup,
// nothing stays on the host, and the next run works.
func TestR6_KillEachProcessAtEachStage(t *testing.T) {
	const install, test = "./p sleep 4", "./p sleep 4"
	kill := func(p ...string) func(*testing.T) {
		return func(t *testing.T) {
			for _, name := range p {
				signal(t, "KILL", name)
			}
		}
	}
	restart := func(service string) func(*testing.T) {
		return func(t *testing.T) { docker(t, "restart", "-t", "0", "agent-sandboxing-"+service+"-1") }
	}
	for _, c := range []struct {
		name  string
		stage func(n *tenant, step string) bool // reports that the stage was reached
		hit   func(*testing.T)
		want  []model.RunState
	}{
		{"hostd while starting", inState(model.RunStarting), kill("hostd"), []model.RunState{model.RunInfraError, model.RunSucceeded}},
		{"hostd during install", inCommand(0), kill("hostd"), []model.RunState{model.RunInfraError}},
		{"hostd during test", inCommand(1), kill("hostd"), []model.RunState{model.RunInfraError}},
		{"hostd while finalizing", inState(model.RunFinalizing), kill("hostd"), []model.RunState{model.RunInfraError, model.RunSucceeded}},
		{"proxy during install", inCommand(0), kill("proxy"), []model.RunState{model.RunInfraError}},
		{"proxy during test", inCommand(1), kill("proxy"), []model.RunState{model.RunSucceeded}},
		{"reaper during test", inCommand(1), kill("reaper"), []model.RunState{model.RunSucceeded}},
		{"hostd, proxy and reaper", inCommand(0), kill("hostd", "proxy", "reaper"), []model.RunState{model.RunInfraError}},
		{"api and worker during test", inCommand(1), func(t *testing.T) { restart("api")(t); restart("worker")(t) }, []model.RunState{model.RunSucceeded}},
		{"the whole host", inCommand(0), restart("host"), []model.RunState{model.RunInfraError}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newTenant(t)
			id := n.start(install, test, nil)
			reached := false
			for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !reached; {
				reached = c.stage(n, id.String())
			}
			require.True(t, reached, "stage")
			start := time.Now()
			c.hit(t)
			if c.name == "api and worker during test" {
				require.Eventually(t, func() bool { _, err := n.Get(t.Context(), id); return err == nil }, 30*time.Second, 200*time.Millisecond)
			}
			r := n.finish(id)
			require.Contains(t, c.want, r.State, r.Reason)
			t.Logf("%s %s; clean %.1f s after the kill", r.State, r.Reason, time.Since(start).Seconds())
			hostHealthy(t)
			requireNothingLeft(t)
			require.Equal(t, model.RunSucceeded, n.finish(n.start("", "true", nil)).State, "the next run works")
		})
	}
}

func inState(s model.RunState) func(*tenant, string) bool {
	return func(n *tenant, id string) bool {
		var got model.RunState
		require.NoError(n.t, db.Pool.QueryRow(n.t.Context(), `SELECT state FROM runs WHERE id=$1`, id).Scan(&got))
		require.False(n.t, got.Terminal(), "missed the stage")
		return got == s
	}
}

func inCommand(i int) func(*tenant, string) bool {
	return func(n *tenant, id string) bool {
		var ok bool
		require.NoError(n.t, db.Pool.QueryRow(n.t.Context(), `SELECT started_at IS NOT NULL FROM run_commands WHERE run_id=$1 AND seq=$2`, id, i+1).Scan(&ok))
		time.Sleep(20 * time.Millisecond)
		return ok
	}
}

// TestR5_ReaperEnforcesTheDeadlineAlone stops hostd without ending it, so no timer in hostd can fire.
func TestR5_ReaperEnforcesTheDeadlineAlone(t *testing.T) {
	n := newTenant(t)
	id := n.start("", "./p stubborn", nil)
	n.waitState(id, model.RunRunning)
	signal(t, "STOP", "hostd")
	defer signal(t, "CONT", "hostd")
	// Do not wait for the real deadline: move it. This also shows that the reaper reads it from the host, not from hostd.
	var sb string
	require.NoError(t, db.Pool.QueryRow(t.Context(), `SELECT id FROM sandboxes WHERE run_id=$1`, id).Scan(&sb))
	onHost(t, `cd /run/sandbox/s/`+sb+` && sed -i 's/"deadline":"[^"]*"/"deadline":"2020-01-01T00:00:00Z"/' meta.json`)
	require.Eventually(t, func() bool {
		return onHost(t, "grep -c 'populated 0' /sys/fs/cgroup/sandboxes/"+sb+"/cgroup.events || true") == "1"
	}, 15*time.Second, 300*time.Millisecond, "every process is gone while hostd is stopped")
	signal(t, "CONT", "hostd")
	require.NotEqual(t, model.RunSucceeded, n.finish(id).State)
	requireNothingLeft(t)
}

func TestR7_HostRefusesToWorkWithoutItsFirewall(t *testing.T) {
	requireNothingLeft(t)
	onHost(t, "nft flush chain inet sandbox guest")
	signal(t, "KILL", "hostd")
	time.Sleep(3 * time.Second)
	n := newTenant(t)
	id := n.start("", "true", nil)
	time.Sleep(5 * time.Second)
	r, err := n.Get(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, model.RunQueued, r.State, "no host takes the run")
	docker(t, "restart", "-t", "5", hostName)
	hostHealthy(t)
	require.Equal(t, model.RunSucceeded, n.finish(id).State)
	requireNothingLeft(t)
}
