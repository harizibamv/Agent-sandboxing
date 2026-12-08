//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/testing/client"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

// TestRuns groups the tests that do not disturb each other.
func TestRuns(t *testing.T) {
	t.Run("group", func(t *testing.T) {
		t.Run("reported exit code decides", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			ok, bad := n.start("", "echo hi", nil), n.start("", "exit 3", nil)
			r := n.finish(ok)
			require.Equal(t, model.RunSucceeded, r.State)
			require.Equal(t, "user_kernel", r.IsolationTier)
			require.False(t, r.UnsafeForHostileCode)
			r = n.finish(bad)
			require.Equal(t, model.RunFailed, r.State)
			require.Equal(t, 3, *r.Commands[0].ReportedExitCode)
			text, err := n.Text(t.Context(), ok)
			require.NoError(t, err)
			require.Equal(t, "hi\n", text)
		})
		t.Run("TestR5_guest that ignores termination", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			id := n.start("", "./p stubborn", func(r *client.Request) { r.Test.TimeoutSeconds = 2 })
			r := n.finish(id)
			require.Equal(t, model.RunTimedOut, r.State)
			require.Contains(t, n.hostEvents(id), "timer/command_timeout")
			require.Less(t, r.FinishedAt.Sub(*r.Commands[0].StartedAt), 6*time.Second)
		})
		t.Run("cancel", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			id := n.start("", "./p sleep 19", nil)
			n.waitState(id, model.RunRunning)
			_, err := n.Cancel(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, model.RunCancelled, n.finish(id).State)
		})
		t.Run("TestR8_out of memory comes from host evidence", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			id := n.start("", "./p memory", nil)
			r := n.finish(id)
			require.Equal(t, "out_of_memory", r.Reason)
			require.Contains(t, n.hostEvents(id), "cgroup/memory_limit_kill")
		})
		t.Run("output flood", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			id := n.start("", "./p flood 8", nil)
			r := n.finish(id)
			require.Equal(t, model.RunSucceeded, r.State)
			require.True(t, r.OutputTruncated)
			text, err := n.Text(t.Context(), id)
			require.NoError(t, err)
			require.Less(t, len(text), 1<<20+200)
		})
		t.Run("bad input", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			var err error
			n.input, err = n.Upload(t.Context(), []byte("junk"))
			require.NoError(t, err)
			require.Equal(t, "input_rejected", n.finish(n.start("", "true", nil)).Reason)
		})
		t.Run("TestR1_no credential in the sandbox or its output", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			search := "./p search"
			for _, s := range []string{secret, "dev-host", "dev-owner", devSecret} {
				search += " '" + s[:4] + "~" + s[4:] + "'"
			}
			id := n.start("./p get http://registry.internal/tiny-assert http://registry.internal/test/leak http://registry.internal/test/redirect; "+search, search, nil)
			r := n.finish(id)
			require.Equal(t, model.RunSucceeded, r.State, r.Reason)
			text, err := n.Text(t.Context(), id)
			require.NoError(t, err)
			require.Contains(t, text, "get http://registry.internal/tiny-assert: 200", "the credential worked outside")
			require.Equal(t, 2, strings.Count(text, "found 0"), text)
			require.NotContains(t, text, secret)
			require.NotContains(t, text, "/test/leak: 200")
			require.NotContains(t, text, "outside.example/steal: 200")
			t.Log(n.hostEvents(id))
		})
		t.Run("TestR2_the test command has no network", func(t *testing.T) {
			t.Parallel()
			n := newTenant(t)
			id := n.start("./p get http://registry.internal/tiny-assert", "./p get http://registry.internal/tiny-assert", nil)
			n.finish(id)
			text, err := n.Text(t.Context(), id)
			require.NoError(t, err)
			require.Equal(t, 1, strings.Count(text, "tiny-assert: 200"), text)
		})
		t.Run("TestR3_two tenants side by side", func(t *testing.T) {
			t.Parallel()
			mark := "TENANT-A-" + uuid.NewString()
			a, b := newTenant(t, client.File{Name: "secret", Body: []byte(mark)}), newTenant(t)
			ia := a.start("cat secret; ./p sleep 8", "true", nil)
			a.waitState(ia, model.RunRunning)
			ib := b.start("./p neighbours; ./p search '"+mark[:9]+"~"+mark[9:]+"'", "true", nil)
			require.Equal(t, model.RunSucceeded, b.finish(ib).State)
			text, err := b.Text(t.Context(), ib)
			require.NoError(t, err)
			require.Contains(t, text, "found 0")
			require.LessOrEqual(t, strings.Count(text, "REACHED"), 1, "only its own gateway: %s", text)
			_, err = b.Text(t.Context(), ia)
			require.Error(t, err)
			require.Equal(t, model.RunSucceeded, a.finish(ia).State)
		})
	})
	requireNothingLeft(t)
}

func TestR3_NoSandboxServedTwoRuns(t *testing.T) {
	var reused, runs int
	require.NoError(t, db.Pool.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE n>1), count(*) FROM (SELECT run_id, count(*) n FROM sandboxes WHERE run_id IS NOT NULL GROUP BY run_id) x`).Scan(&reused, &runs))
	require.Zero(t, reused)
	require.Positive(t, runs)
}
