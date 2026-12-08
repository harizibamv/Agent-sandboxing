//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/model"
	"agent-sandboxing/backend/internal/repository"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
)

func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func parallel(n int, fn func(int)) {
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { fn(i) })
	}
	wg.Wait()
}

func openQuota(t *testing.T, run uuid.UUID) bool {
	t.Helper()
	var open bool
	require.NoError(t, hDB.Pool.QueryRow(t.Context(), `SELECT released_at IS NULL FROM quota_reservations WHERE run_id=$1`, run).Scan(&open))
	return open
}

func TestR3_ASandboxBelongsToOneRunForEver(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	tn := tenant()
	_, sb := bound(t, tn, hostID)
	second := queued(t, tn)
	require.Error(t, hosts.Bind(ctx, binding(second, sb)), "bound")
	_, err := hDB.Pool.Exec(ctx, `UPDATE sandboxes SET run_id=$2 WHERE id=$1`, sb, second.ID)
	require.Equal(t, "23514", sqlState(err), "the database refuses it as well")
	_, err = hDB.Pool.Exec(ctx, `UPDATE sandboxes SET state='ready', run_id=NULL WHERE id=$1`, sb)
	require.Equal(t, "23514", sqlState(err))
	require.NoError(t, hosts.BeginTeardown(ctx, sb))
	require.NoError(t, hosts.ConfirmDestroyed(ctx, sb))
	require.Error(t, hosts.Bind(ctx, binding(second, sb)), "destroyed")
	for _, state := range []string{"creating", "ready", "bound", "tearing_down"} {
		_, err = hDB.Pool.Exec(ctx, `UPDATE sandboxes SET state=$2 WHERE id=$1`, sb, state)
		require.Equal(t, "23514", sqlState(err), state)
	}
}

func TestR3_ParallelBindsHaveOneWinner(t *testing.T) {
	t.Parallel()
	tn := tenant()
	sb := ready(t, hostID)
	var won atomic.Int32
	var list []*model.Run
	for range 8 {
		list = append(list, queued(t, tn))
	}
	parallel(8, func(i int) {
		if hosts.Bind(context.Background(), binding(list[i], sb)) == nil {
			won.Add(1)
		}
	})
	require.EqualValues(t, 1, won.Load())
}

func TestR6_QuotaComesBackOnlyAfterConfirmedCleanup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, sb := bound(t, tenant(), hostID)
	release := func() error {
		_, err := hDB.Pool.Exec(ctx, `UPDATE quota_reservations SET released_at=now() WHERE run_id=$1`, r.ID)
		return err
	}
	require.Equal(t, "23514", sqlState(release()), "running")
	require.NoError(t, hosts.SetRunState(ctx, r.ID, r.TenantID, model.RunFinalizing, ""))
	require.NoError(t, hosts.SetRunState(ctx, r.ID, r.TenantID, model.RunSucceeded, ""))
	require.Equal(t, "23514", sqlState(release()), "finished, but the sandbox exists. The owner is no superuser here")
	require.NoError(t, hosts.BeginTeardown(ctx, sb))
	require.NoError(t, hosts.RecordStep(ctx, sb, model.StepRevoke))
	require.Equal(t, "23514", sqlState(release()), "not confirmed")
	require.True(t, openQuota(t, r.ID))

	require.NoError(t, hosts.ConfirmDestroyed(ctx, sb))
	require.NoError(t, hosts.ConfirmDestroyed(ctx, sb), "safe to repeat")
	require.False(t, openQuota(t, r.ID))
	var revoked bool
	require.NoError(t, hDB.Pool.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM capabilities WHERE sandbox_id=$1`, sb).Scan(&revoked))
	require.True(t, revoked)
	got, err := runs.Get(ctx, r.TenantID, r.ID)
	require.NoError(t, err)
	require.Equal(t, model.RunSucceeded, got.State, "the first result wins")
}

func TestR6_LostHostEndsTheRunAsInfraError(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, sb := bound(t, tenant(), hostID)
	require.NoError(t, hosts.BeginTeardown(ctx, sb))
	require.NoError(t, hosts.ConfirmDestroyed(ctx, sb))
	got, err := runs.Get(ctx, r.TenantID, r.ID)
	require.NoError(t, err)
	require.Equal(t, model.RunInfraError, got.State)
	require.Equal(t, "host_lost", got.Reason)
	require.False(t, openQuota(t, r.ID))
}

func TestR8_SchemaHasNoGuestSourceAndNoTrustedArtifact(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r, sb := bound(t, tenant(), hostID)
	require.Error(t, hosts.AddSecurityEvents(ctx, sb, r.ID, r.TenantID, []model.SecurityEvent{{Source: "guest", Type: "x"}}))
	require.NoError(t, hosts.AddSecurityEvents(ctx, sb, r.ID, r.TenantID, []model.SecurityEvent{{Source: model.SourceProxy, Type: "x"}}))
	_, err := hDB.Pool.Exec(ctx, `INSERT INTO artifacts (id, run_id, tenant_id, path, status, sha256, trust) VALUES ($1,$2,$3,'a','accepted','x','trusted')`, clock.NewID(), r.ID, r.TenantID)
	require.Equal(t, "23514", sqlState(err))
}

func TestRowLevelSecurityWithoutATenantFilter(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	a, b := tenant(), tenant()
	ra := queued(t, a)
	queued(t, b)
	require.NoError(t, apiDB.InTenantTx(ctx, b, func(tx pgx.Tx) error {
		for _, table := range []string{"runs", "inputs", "run_commands", "quota_reservations", "run_events", "tenant_quotas"} {
			var foreign, own int
			require.NoError(t, tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE tenant_id<>$1), count(*) FILTER (WHERE tenant_id=$1) FROM `+table, b).Scan(&foreign, &own))
			require.Zero(t, foreign, table)
			require.Positive(t, own, table)
		}
		tag, err := tx.Exec(ctx, `UPDATE runs SET reason='x' WHERE id=$1`, ra.ID)
		require.NoError(t, err)
		require.Zero(t, tag.RowsAffected())
		return nil
	}))
	err := apiDB.InTenantTx(ctx, b, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO inputs (id, tenant_id, user_id, sha256, size_bytes) VALUES ($1,$2,'u','x',1)`, clock.NewID(), a)
		return err
	})
	require.Equal(t, "42501", sqlState(err))
	var n int
	require.NoError(t, apiDB.Pool.QueryRow(ctx, `SELECT count(*) FROM runs`).Scan(&n))
	require.Zero(t, n, "no tenant set means no rows")
	_, err = apiDB.Pool.Exec(ctx, `SELECT * FROM capabilities`)
	require.Equal(t, "42501", sqlState(err), "the API role has no right to read capabilities")
}

func TestIdempotencyUnderParallelRequests(t *testing.T) {
	t.Parallel()
	tn := tenant()
	in := newInput(t, tn)
	var created atomic.Int32
	ids := make([]uuid.UUID, 16)
	parallel(len(ids), func(i int) {
		r, c, err := runs.Create(context.Background(), newRun(tn, in, "same-key"), quota)
		if err == nil {
			ids[i] = r.ID
		}
		if c {
			created.Add(1)
		}
	})
	require.EqualValues(t, 1, created.Load())
	for _, id := range ids {
		require.Equal(t, ids[0], id)
	}
	other := newRun(tn, in, "same-key")
	other.RequestHash = "different"
	_, _, err := runs.Create(t.Context(), other, quota)
	require.ErrorIs(t, err, repository.ErrIdempotencyMismatch)
}

func TestQuotaUnderParallelRequests(t *testing.T) {
	t.Parallel()
	for name, q := range map[string]model.Quota{"runs": {MaxRuns: 3, MaxVCPU: 99, MaxMemoryMiB: 9999}, "vcpu": {MaxRuns: 99, MaxVCPU: 3, MaxMemoryMiB: 9999}, "memory": {MaxRuns: 99, MaxVCPU: 99, MaxMemoryMiB: 1000}} {
		tn := tenant()
		in := newInput(t, tn)
		var ok, refused atomic.Int32
		parallel(12, func(int) {
			_, _, err := runs.Create(context.Background(), newRun(tn, in, uuid.NewString()), q)
			if err == nil {
				ok.Add(1)
			} else if errors.Is(err, repository.ErrQuotaExceeded) {
				refused.Add(1)
			}
		})
		require.EqualValues(t, 3, ok.Load(), name)
		require.EqualValues(t, 9, refused.Load(), name)
	}
}

func TestClaimHasOneWinner(t *testing.T) {
	t.Parallel()
	r := queued(t, tenant())
	var won atomic.Int32
	parallel(10, func(int) {
		if got, err := hosts.Claim(context.Background(), r.ID, hostID); err == nil && len(got.Commands) == 1 {
			won.Add(1)
		}
	})
	require.EqualValues(t, 1, won.Load())
}

func TestCancel(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	r := queued(t, tenant())
	require.NoError(t, runs.Cancel(ctx, r.TenantID, r.ID))
	require.NoError(t, runs.Cancel(ctx, r.TenantID, r.ID), "safe to repeat")
	require.False(t, openQuota(t, r.ID))
	_, err := hosts.Claim(ctx, r.ID, hostID)
	require.ErrorIs(t, err, repository.ErrNotClaimable)
	require.ErrorIs(t, runs.Cancel(ctx, tenant(), r.ID), repository.ErrNotFound)

	b, sb := bound(t, tenant(), hostID)
	require.NoError(t, runs.Cancel(ctx, b.TenantID, b.ID))
	require.True(t, openQuota(t, b.ID))
	cancels, err := hosts.Beat(ctx, hostID, []uuid.UUID{sb}, time.Minute)
	require.NoError(t, err)
	require.Equal(t, []uuid.UUID{b.ID}, cancels)
}

func TestLeasesAndLostRuns(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	host := uuid.NewString()
	id := clock.NewID()
	require.NoError(t, hosts.CreateSandbox(ctx, id, host, "gvisor", -time.Second))
	exp, err := hosts.Expired(ctx, host, 10)
	require.NoError(t, err)
	require.Len(t, exp, 1)
	_, err = hosts.Beat(ctx, host, []uuid.UUID{id}, time.Minute)
	require.NoError(t, err)
	exp, err = hosts.Expired(ctx, host, 10)
	require.NoError(t, err)
	require.Empty(t, exp)
	leased, err := hosts.Leased(ctx, []uuid.UUID{id, uuid.New()})
	require.NoError(t, err)
	require.Equal(t, map[uuid.UUID]bool{id: true}, leased)

	claimed := queued(t, tenant())
	_, err = hosts.Claim(ctx, claimed.ID, host)
	require.NoError(t, err)
	withSandbox, _ := bound(t, tenant(), host)
	n, err := hosts.RequeueLost(ctx, host, -time.Second)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	got, err := runs.Get(ctx, claimed.TenantID, claimed.ID)
	require.NoError(t, err)
	require.Equal(t, model.RunQueued, got.State)
	got, err = runs.Get(ctx, withSandbox.TenantID, withSandbox.ID)
	require.NoError(t, err)
	require.Equal(t, model.RunStarting, got.State, "never repeated: hostile code may have started")
}

// Not parallel: these jobs work on the rows of all tenants.
func TestWorkerJobs(t *testing.T) {
	ctx := t.Context()
	r := queued(t, tenant())
	has := map[string]int{}
	collect := func(_ context.Context, id, task string, raw json.RawMessage) error {
		var p struct {
			RunID string `json:"run_id"`
		}
		require.NoError(t, json.Unmarshal(raw, &p))
		require.Equal(t, "run:start", task)
		has[p.RunID]++
		return nil
	}
	down := errors.New("redis is down")
	_, err := workers.Relay(ctx, 1000, func(context.Context, string, string, json.RawMessage) error { return down })
	require.ErrorIs(t, err, down)
	pending, _, err := workers.OutboxLag(ctx)
	require.NoError(t, err)
	require.Positive(t, pending)
	_, err = workers.Relay(ctx, 1000, collect)
	require.NoError(t, err)
	_, err = workers.Relay(ctx, 1000, collect)
	require.NoError(t, err)
	require.Equal(t, 1, has[r.ID.String()], "sent once")

	n, err := workers.RepublishStuck(ctx, time.Hour)
	require.NoError(t, err)
	require.Zero(t, n)
	_, err = workers.RepublishStuck(ctx, 0)
	require.NoError(t, err)
	_, err = workers.Relay(ctx, 1000, collect)
	require.NoError(t, err)
	require.Equal(t, 2, has[r.ID.String()], "a wiped Redis does not lose the run")

	require.NoError(t, workers.EnsurePartitions(ctx, 12))
	_, err = owner.Pool.Exec(ctx, `UPDATE inputs SET created_at=now()-interval '8 days' WHERE id=$1`, r.InputID)
	require.NoError(t, err)
	deleted, err := workers.Retain(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, deleted)
}
