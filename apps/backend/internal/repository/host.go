package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ErrNotClaimable means another host has the run, or it is no longer queued.
var ErrNotClaimable = errors.New("run is not claimable")

// Host is used by hostd and the reaper, with the sandbox_host role.
type Host struct{ db *database.Database }

func NewHost(db *database.Database) *Host { return &Host{db: db} }

// Register records the host after its protections were checked.
func (h *Host) Register(ctx context.Context, id, driver string, slots int, capabilities any) error {
	_, err := h.db.Pool.Exec(ctx, `INSERT INTO hosts (id, driver, slots, capabilities) VALUES ($1,$2,$3,$4)
		ON CONFLICT (id) DO UPDATE SET driver=$2, slots=$3, capabilities=$4, last_seen_at=now()`, id, driver, slots, capabilities)
	return wrap("register host", err)
}

// Claim moves a queued run to this host. Only one caller can succeed.
func (h *Host) Claim(ctx context.Context, runID uuid.UUID, hostID string) (*model.Run, error) {
	var run *model.Run
	err := h.db.InTx(ctx, func(tx pgx.Tx) error {
		var err error
		run, err = scanRun(tx.QueryRow(ctx, `UPDATE runs SET state='starting', host_id=$2, claimed_at=now() WHERE id=$1 AND state='queued' RETURNING `+runColumns, runID, hostID))
		if errors.Is(err, ErrNotFound) {
			return ErrNotClaimable
		}
		if err != nil {
			return err
		}
		run.Commands, err = selectCommands(ctx, tx, run.ID, run.TenantID)
		return err
	})
	return run, err
}

// Unclaim puts a run back in the queue. It is allowed only while no sandbox was bound to it. With notify it also
// writes a new message; without it the caller's own message must be delivered again, with the queue's back-off.
func (h *Host) Unclaim(ctx context.Context, runID uuid.UUID, notify bool) error {
	return h.db.InTx(ctx, func(tx pgx.Tx) error { return unclaim(ctx, tx, runID, notify) })
}

func unclaim(ctx context.Context, tx pgx.Tx, runID uuid.UUID, notify bool) error {
	tag, err := tx.Exec(ctx, `UPDATE runs SET state='queued', host_id=NULL, claimed_at=NULL WHERE id=$1 AND state='starting'
		AND NOT EXISTS (SELECT 1 FROM sandboxes WHERE run_id=$1)`, runID)
	if err != nil {
		return fmt.Errorf("unclaim: %w", err)
	}
	if tag.RowsAffected() == 0 || !notify {
		return nil
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox (id, task, payload) VALUES ($1,'run:start',$2)`, clock.NewID(), map[string]string{"run_id": runID.String()})
	return wrap("requeue", err)
}

// CreateSandbox records a sandbox before anything exists on the host, so nothing can be forgotten.
func (h *Host) CreateSandbox(ctx context.Context, id uuid.UUID, hostID, driver string, lease time.Duration) error {
	_, err := h.db.Pool.Exec(ctx, `INSERT INTO sandboxes (id, host_id, driver, lease_expires_at) VALUES ($1,$2,$3, now() + $4)`, id, hostID, driver, lease)
	return wrap("create sandbox", err)
}

// MarkReady is called after the sandbox passed its checks.
func (h *Host) MarkReady(ctx context.Context, id uuid.UUID) error {
	return h.mustAffect(ctx, "mark ready", `UPDATE sandboxes SET state='ready' WHERE id=$1 AND state='creating'`, id)
}

// Binding is everything stored when a run takes a sandbox.
type Binding struct {
	RunID, SandboxID uuid.UUID
	TenantID         string
	Policy           string
	KeyHash          string
	Deadline         time.Time
	Driver, Tier     string
	Unsafe, Warm     bool
}

// Bind gives a clean sandbox to one run, for ever (R3).
func (h *Host) Bind(ctx context.Context, b Binding) error {
	return h.db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE sandboxes SET state='bound', run_id=$2, tenant_id=$3, bound_at=now() WHERE id=$1 AND state='ready'`, b.SandboxID, b.RunID, b.TenantID)
		if err != nil {
			return fmt.Errorf("bind: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return errors.New("bind: sandbox is not ready")
		}
		batch := &pgx.Batch{}
		batch.Queue(`INSERT INTO capabilities (id, sandbox_id, tenant_id, key_hash, policy, expires_at) VALUES ($1,$2,$3,$4,$5,$6)`,
			clock.NewID(), b.SandboxID, b.TenantID, b.KeyHash, b.Policy, b.Deadline)
		batch.Queue(`UPDATE runs SET driver=$2, isolation_tier=$3, unsafe_for_hostile_code=$4, warm_start=$5, deadline_at=$6 WHERE id=$1`,
			b.RunID, b.Driver, b.Tier, b.Unsafe, b.Warm, b.Deadline)
		batch.Queue(`INSERT INTO run_events (id, run_id, tenant_id, type, detail) VALUES ($1,$2,$3,'sandbox_bound',$4)`,
			clock.NewID(), b.RunID, b.TenantID, map[string]any{"driver": b.Driver, "isolation_tier": b.Tier, "warm": b.Warm})
		return wrap("bind", tx.SendBatch(ctx, batch).Close())
	})
}

// SetRunState moves a run forward and records the event.
func (h *Host) SetRunState(ctx context.Context, runID uuid.UUID, tenantID string, state model.RunState, reason string) error {
	return h.db.InTx(ctx, func(tx pgx.Tx) error { return setRunState(ctx, tx, runID, tenantID, state, reason) })
}

func setRunState(ctx context.Context, tx pgx.Tx, runID uuid.UUID, tenantID string, state model.RunState, reason string) error {
	tag, err := tx.Exec(ctx, `UPDATE runs SET state=$2, reason=$3, finished_at=CASE WHEN $4 THEN now() ELSE finished_at END WHERE id=$1
		AND state NOT IN ('succeeded','failed','timed_out','cancelled','infra_error')`, runID, state, reason, state.Terminal())
	if err != nil {
		return fmt.Errorf("set run state: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil // already final: the first result wins
	}
	_, err = tx.Exec(ctx, `INSERT INTO run_events (id, run_id, tenant_id, type, detail) VALUES ($1,$2,$3,$4,$5)`,
		clock.NewID(), runID, tenantID, string(state), toJSON(map[string]any{"reason": reason}))
	return wrap("insert run event", err)
}

// RunStarted stores the measured start time.
func (h *Host) RunStarted(ctx context.Context, runID uuid.UUID, start time.Duration) error {
	return h.mustAffect(ctx, "store start time", `UPDATE runs SET start_ms=$2 WHERE id=$1`, runID, start.Milliseconds())
}

// OutputTruncated notes that the output limit was reached.
func (h *Host) OutputTruncated(ctx context.Context, runID uuid.UUID) error {
	return h.mustAffect(ctx, "mark truncated", `UPDATE runs SET output_truncated=true WHERE id=$1`, runID)
}

// CommandStarted and CommandFinished time commands with the host's clock.
func (h *Host) CommandStarted(ctx context.Context, runID uuid.UUID, seq int) error {
	return h.mustAffect(ctx, "command started", `UPDATE run_commands SET started_at=now() WHERE run_id=$1 AND seq=$2`, runID, seq)
}

func (h *Host) CommandFinished(ctx context.Context, runID uuid.UUID, seq, reported int) error {
	return h.mustAffect(ctx, "command finished", `UPDATE run_commands SET finished_at=now(), reported_exit_code=$3 WHERE run_id=$1 AND seq=$2`, runID, seq, reported)
}

// AddSecurityEvents stores what host components saw.
func (h *Host) AddSecurityEvents(ctx context.Context, sandboxID, runID uuid.UUID, tenantID string, events []model.SecurityEvent) error {
	if len(events) == 0 {
		return nil
	}
	b := &pgx.Batch{}
	for _, e := range events {
		b.Queue(`INSERT INTO security_events (id, run_id, sandbox_id, tenant_id, source, type, detail) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			clock.NewID(), runID, sandboxID, tenantID, e.Source, e.Type, toJSON(e.Detail))
	}
	return wrap("insert security events", h.db.Pool.SendBatch(ctx, b).Close())
}

// AddArtifact stores one export result. trust is left to the only value the schema allows.
func (h *Host) AddArtifact(ctx context.Context, a *model.Artifact) error {
	_, err := h.db.Pool.Exec(ctx, `INSERT INTO artifacts (id, run_id, tenant_id, path, status, reason, sha256, size_bytes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		a.ID, a.RunID, a.TenantID, a.Path, a.Status, a.Reason, a.SHA256, a.SizeBytes)
	return wrap("insert artifact", err)
}

// BeginTeardown can be repeated.
func (h *Host) BeginTeardown(ctx context.Context, id uuid.UUID) error {
	_, err := h.db.Pool.Exec(ctx, `UPDATE sandboxes SET state='tearing_down' WHERE id=$1 AND state IN ('creating','ready','bound')`, id)
	return wrap("begin teardown", err)
}

// RecordStep stores the time a teardown step was confirmed. The first time is kept.
func (h *Host) RecordStep(ctx context.Context, id uuid.UUID, step model.TeardownStep) error {
	if _, err := h.db.Pool.Exec(ctx, `UPDATE sandboxes SET steps = jsonb_build_object($2::text, now()) || steps WHERE id=$1`, id, string(step)); err != nil {
		return fmt.Errorf("record step %s: %w", step, err)
	}
	if step != model.StepRevoke {
		return nil
	}
	_, err := h.db.Pool.Exec(ctx, `UPDATE capabilities SET revoked_at=coalesce(revoked_at, now()) WHERE sandbox_id=$1`, id)
	return wrap("record revocation", err)
}

// ConfirmDestroyed marks the sandbox gone and then releases the quota, in that order (R6).
// If the run has no result yet, its host was lost and it becomes infra_error.
func (h *Host) ConfirmDestroyed(ctx context.Context, id uuid.UUID) error {
	return h.db.InTx(ctx, func(tx pgx.Tx) error {
		var runID *uuid.UUID
		var tenant *string
		err := tx.QueryRow(ctx, `UPDATE sandboxes SET state='destroyed', destroyed_at=now(),
			steps = jsonb_build_object('confirm', now(), 'release', now()) || steps
			WHERE id=$1 AND state='tearing_down' RETURNING run_id, tenant_id`, id).Scan(&runID, &tenant)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // confirmed before
		}
		if err != nil {
			return fmt.Errorf("confirm destroyed: %w", err)
		}
		if runID == nil {
			return nil
		}
		if err := setRunState(ctx, tx, *runID, *tenant, model.RunInfraError, "host_lost"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE quota_reservations SET released_at=now() WHERE run_id=$1 AND released_at IS NULL`, *runID); err != nil {
			return fmt.Errorf("release quota: %w", err)
		}
		_, err = tx.Exec(ctx, `INSERT INTO run_events (id, run_id, tenant_id, type) VALUES ($1,$2,$3,'sandbox_destroyed')`, clock.NewID(), *runID, *tenant)
		return wrap("insert run event", err)
	})
}

// Beat extends the leases of the given live sandboxes and returns the runs whose cancel was requested.
func (h *Host) Beat(ctx context.Context, hostID string, live []uuid.UUID, lease time.Duration) ([]uuid.UUID, error) {
	b := &pgx.Batch{}
	b.Queue(`UPDATE hosts SET last_seen_at=now() WHERE id=$1`, hostID)
	b.Queue(`UPDATE sandboxes SET lease_expires_at=now()+$3 WHERE host_id=$1 AND id = ANY($2)`, hostID, live, lease)
	b.Queue(`SELECT r.id FROM runs r JOIN sandboxes s ON s.run_id=r.id WHERE s.id = ANY($1) AND r.cancel_requested_at IS NOT NULL`, live)
	res := h.db.Pool.SendBatch(ctx, b)
	defer func() { _ = res.Close() }()
	for range 2 {
		if _, err := res.Exec(); err != nil {
			return nil, fmt.Errorf("heartbeat: %w", err)
		}
	}
	rows, err := res.Query()
	if err != nil {
		return nil, fmt.Errorf("read cancels: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	return ids, wrap("read cancels", err)
}

// Expired lists sandboxes on this host whose owner stopped renewing them.
func (h *Host) Expired(ctx context.Context, hostID string, limit int) ([]model.Sandbox, error) {
	rows, err := h.db.Pool.Query(ctx, `SELECT id, run_id, tenant_id, state FROM sandboxes WHERE host_id=$1 AND state<>'destroyed' AND lease_expires_at < now() ORDER BY lease_expires_at LIMIT $2`, hostID, limit)
	if err != nil {
		return nil, fmt.Errorf("list expired: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.Sandbox, error) {
		var s model.Sandbox
		return s, row.Scan(&s.ID, &s.RunID, &s.TenantID, &s.State)
	})
	return out, wrap("list expired", err)
}

// Leased reports which IDs still have a valid lease. The reaper leaves those alone.
func (h *Host) Leased(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]bool, error) {
	rows, err := h.db.Pool.Query(ctx, `SELECT id FROM sandboxes WHERE id = ANY($1) AND state<>'destroyed' AND lease_expires_at >= now()`, ids)
	if err != nil {
		return nil, fmt.Errorf("list leased: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	out := make(map[uuid.UUID]bool, len(found))
	for _, id := range found {
		out[id] = true
	}
	return out, wrap("list leased", err)
}

// RequeueLost returns runs that a dead hostd claimed but never bound. It is safe because hostile
// code cannot have started.
func (h *Host) RequeueLost(ctx context.Context, hostID string, claimedBefore time.Duration) (int, error) {
	rows, err := h.db.Pool.Query(ctx, `SELECT id FROM runs r WHERE host_id=$1 AND state='starting' AND claimed_at < now()-$2::interval
		AND NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.run_id=r.id) LIMIT 100`, hostID, claimedBefore)
	if err != nil {
		return 0, fmt.Errorf("find lost runs: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, fmt.Errorf("find lost runs: %w", err)
	}
	for _, id := range ids {
		if err := h.Unclaim(ctx, id, true); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}

func (h *Host) mustAffect(ctx context.Context, what, sql string, args ...any) error {
	tag, err := h.db.Pool.Exec(ctx, sql, args...)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if tag.RowsAffected() != 1 {
		return fmt.Errorf("%s: %w", what, ErrNotFound)
	}
	return nil
}
