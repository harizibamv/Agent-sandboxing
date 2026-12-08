// Package repository holds the SQL.
package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/lib/clock"
	"agent-sandboxing/backend/internal/model"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrQuotaExceeded means the tenant has no free slots, vCPU or memory.
	ErrQuotaExceeded = errors.New("quota exceeded")
	// ErrIdempotencyMismatch means the key was used before with a different request.
	ErrIdempotencyMismatch = errors.New("idempotency key reused with a different request")
	// ErrNotFound means there is no such row for this tenant.
	ErrNotFound = errors.New("not found")
)

// Runs is used by the API. Every method runs in a transaction limited to one tenant.
type Runs struct{ db *database.Database }

func NewRuns(db *database.Database) *Runs { return &Runs{db: db} }

const runColumns = `id, tenant_id, user_id, input_id, profile, egress_policy, vcpu, memory_mib, exports, state, reason,
	isolation_tier, driver, unsafe_for_hostile_code, warm_start, start_ms, output_truncated, created_at, claimed_at,
	finished_at, deadline_at, idempotency_key, request_hash, trace_parent`

func scanRun(row pgx.Row) (*model.Run, error) {
	var r model.Run
	err := row.Scan(&r.ID, &r.TenantID, &r.UserID, &r.InputID, &r.Profile, &r.EgressPolicy, &r.VCPU, &r.MemoryMiB, &r.Exports,
		&r.State, &r.Reason, &r.IsolationTier, &r.Driver, &r.UnsafeForHostileCode, &r.WarmStart, &r.StartMS, &r.OutputTruncated,
		&r.CreatedAt, &r.ClaimedAt, &r.FinishedAt, &r.DeadlineAt, &r.IdempotencyKey, &r.RequestHash, &r.TraceParent)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan run: %w", err)
	}
	return &r, nil
}

// CreateInput records an upload.
func (r *Runs) CreateInput(ctx context.Context, in *model.Input) error {
	return r.db.InTenantTx(ctx, in.TenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO inputs (id, tenant_id, user_id, sha256, size_bytes) VALUES ($1,$2,$3,$4,$5) RETURNING created_at`,
			in.ID, in.TenantID, in.UserID, in.SHA256, in.SizeBytes).Scan(&in.CreatedAt)
		if err != nil {
			return fmt.Errorf("insert input: %w", err)
		}
		return nil
	})
}

// Create stores the run, its quota reservation, its first event and its outbox row together.
// A repeated idempotency key returns the first run and false.
func (r *Runs) Create(ctx context.Context, run *model.Run, dflt model.Quota) (*model.Run, bool, error) {
	var out *model.Run
	created := false
	err := r.db.InTenantTx(ctx, run.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO tenant_quotas (tenant_id, max_runs, max_vcpu, max_memory_mib) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
			run.TenantID, dflt.MaxRuns, dflt.MaxVCPU, dflt.MaxMemoryMiB); err != nil {
			return fmt.Errorf("ensure quota: %w", err)
		}
		// The row lock makes quota checks and idempotency checks of one tenant take turns.
		var q model.Quota
		if err := tx.QueryRow(ctx, `SELECT max_runs, max_vcpu, max_memory_mib FROM tenant_quotas WHERE tenant_id=$1 FOR UPDATE`,
			run.TenantID).Scan(&q.MaxRuns, &q.MaxVCPU, &q.MaxMemoryMiB); err != nil {
			return fmt.Errorf("lock quota: %w", err)
		}
		existing, err := scanRun(tx.QueryRow(ctx, `SELECT `+runColumns+` FROM runs WHERE tenant_id=$1 AND idempotency_key=$2`, run.TenantID, run.IdempotencyKey))
		if err == nil {
			if existing.RequestHash != run.RequestHash {
				return ErrIdempotencyMismatch
			}
			out = existing
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		var inputOK bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM inputs WHERE id=$1 AND tenant_id=$2)`, run.InputID, run.TenantID).Scan(&inputOK); err != nil {
			return fmt.Errorf("check input: %w", err)
		}
		if !inputOK {
			return ErrNotFound
		}
		var runs, vcpu, mem int
		if err := tx.QueryRow(ctx, `SELECT count(*), coalesce(sum(vcpu),0), coalesce(sum(memory_mib),0) FROM quota_reservations WHERE tenant_id=$1 AND released_at IS NULL`,
			run.TenantID).Scan(&runs, &vcpu, &mem); err != nil {
			return fmt.Errorf("sum quota: %w", err)
		}
		if runs+1 > q.MaxRuns || vcpu+run.VCPU > q.MaxVCPU || mem+run.MemoryMiB > q.MaxMemoryMiB {
			return ErrQuotaExceeded
		}
		if err := insertRun(ctx, tx, run); err != nil {
			return err
		}
		created = true
		out, err = scanRun(tx.QueryRow(ctx, `SELECT `+runColumns+` FROM runs WHERE id=$1 AND tenant_id=$2`, run.ID, run.TenantID))
		return err
	})
	if err != nil {
		return nil, false, err
	}
	out.Commands = run.Commands
	if !created {
		out, err = r.Get(ctx, run.TenantID, out.ID)
	}
	return out, created, err
}

func insertRun(ctx context.Context, tx pgx.Tx, run *model.Run) error {
	b := &pgx.Batch{}
	b.Queue(`INSERT INTO runs (id, tenant_id, user_id, idempotency_key, request_hash, input_id, profile, egress_policy, vcpu, memory_mib, exports, trace_parent)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		run.ID, run.TenantID, run.UserID, run.IdempotencyKey, run.RequestHash, run.InputID, run.Profile, run.EgressPolicy, run.VCPU, run.MemoryMiB, run.Exports, run.TraceParent)
	for _, c := range run.Commands {
		b.Queue(`INSERT INTO run_commands (run_id, seq, tenant_id, name, argv, timeout_seconds) VALUES ($1,$2,$3,$4,$5,$6)`,
			run.ID, c.Seq, run.TenantID, c.Name, c.Argv, c.TimeoutSeconds)
	}
	b.Queue(`INSERT INTO quota_reservations (run_id, tenant_id, vcpu, memory_mib) VALUES ($1,$2,$3,$4)`, run.ID, run.TenantID, run.VCPU, run.MemoryMiB)
	b.Queue(`INSERT INTO run_events (id, run_id, tenant_id, type) VALUES ($1,$2,$3,'queued')`, clock.NewID(), run.ID, run.TenantID)
	b.Queue(`INSERT INTO outbox (id, task, payload) VALUES ($1,'run:start',$2)`, clock.NewID(), map[string]string{"run_id": run.ID.String()})
	if err := tx.SendBatch(ctx, b).Close(); err != nil {
		return fmt.Errorf("insert run: %w", err)
	}
	return nil
}

// Get returns one run with its commands.
func (r *Runs) Get(ctx context.Context, tenantID string, id uuid.UUID) (*model.Run, error) {
	var run *model.Run
	err := r.db.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		if run, err = scanRun(tx.QueryRow(ctx, `SELECT `+runColumns+` FROM runs WHERE id=$1 AND tenant_id=$2`, id, tenantID)); err != nil {
			return err
		}
		run.Commands, err = selectCommands(ctx, tx, id, tenantID)
		return err
	})
	return run, err
}

func selectCommands(ctx context.Context, tx pgx.Tx, id uuid.UUID, tenantID string) ([]model.Command, error) {
	rows, err := tx.Query(ctx, `SELECT seq, name, argv, timeout_seconds, reported_exit_code, started_at, finished_at FROM run_commands WHERE run_id=$1 AND tenant_id=$2 ORDER BY seq`, id, tenantID)
	if err != nil {
		return nil, fmt.Errorf("select commands: %w", err)
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.Command, error) {
		var c model.Command
		return c, row.Scan(&c.Seq, &c.Name, &c.Argv, &c.TimeoutSeconds, &c.ReportedExitCode, &c.StartedAt, &c.FinishedAt)
	})
	if err != nil {
		return nil, fmt.Errorf("select commands: %w", err)
	}
	return out, nil
}

// List returns runs newest first. before is the last ID of the previous page.
func (r *Runs) List(ctx context.Context, tenantID string, before *uuid.UUID, limit int) ([]*model.Run, error) {
	var out []*model.Run
	err := r.db.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+runColumns+` FROM runs WHERE tenant_id=$1 AND ($2::uuid IS NULL OR id < $2) ORDER BY id DESC LIMIT $3`, tenantID, before, limit)
		if err != nil {
			return fmt.Errorf("list runs: %w", err)
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*model.Run, error) { return scanRun(row) })
		return err
	})
	return out, err
}

// Cancel ends a queued run at once, or asks the host to stop a running one. It is safe to repeat.
func (r *Runs) Cancel(ctx context.Context, tenantID string, id uuid.UUID) error {
	return r.db.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var state model.RunState
		err := tx.QueryRow(ctx, `SELECT state FROM runs WHERE id=$1 AND tenant_id=$2 FOR UPDATE`, id, tenantID).Scan(&state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("lock run: %w", err)
		}
		if state.Terminal() {
			return nil
		}
		if state != model.RunQueued {
			_, err = tx.Exec(ctx, `UPDATE runs SET cancel_requested_at=coalesce(cancel_requested_at, now()) WHERE id=$1 AND tenant_id=$2`, id, tenantID)
			return wrap("request cancel", err)
		}
		b := &pgx.Batch{}
		b.Queue(`UPDATE runs SET state='cancelled', reason='cancelled_by_user', finished_at=now() WHERE id=$1 AND tenant_id=$2`, id, tenantID)
		b.Queue(`UPDATE quota_reservations SET released_at=now() WHERE run_id=$1 AND tenant_id=$2 AND released_at IS NULL`, id, tenantID)
		b.Queue(`INSERT INTO run_events (id, run_id, tenant_id, type) VALUES ($1,$2,$3,'cancelled')`, clock.NewID(), id, tenantID)
		return wrap("cancel queued run", tx.SendBatch(ctx, b).Close())
	})
}

// Events returns run and security events in order, after the given event ID.
func (r *Runs) Events(ctx context.Context, tenantID string, id uuid.UUID, after *uuid.UUID, limit int) ([]model.Event, error) {
	var out []model.Event
	err := r.db.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			(SELECT id, 'run' AS category, 'control' AS source, type, detail, created_at FROM run_events
			  WHERE run_id=$1 AND tenant_id=$2 AND ($3::uuid IS NULL OR id > $3) ORDER BY id LIMIT $4)
			UNION ALL
			(SELECT id, 'security', source, type, detail, created_at FROM security_events
			  WHERE run_id=$1 AND tenant_id=$2 AND ($3::uuid IS NULL OR id > $3) ORDER BY id LIMIT $4)
			ORDER BY id LIMIT $4`, id, tenantID, after, limit)
		if err != nil {
			return fmt.Errorf("select events: %w", err)
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.Event, error) {
			var e model.Event
			return e, row.Scan(&e.ID, &e.Category, &e.Source, &e.Type, &e.Detail, &e.CreatedAt)
		})
		return wrap("select events", err)
	})
	return out, err
}

const artifactColumns = `id, run_id, tenant_id, path, status, reason, sha256, size_bytes, trust, created_at`

func scanArtifact(row pgx.CollectableRow) (model.Artifact, error) {
	var a model.Artifact
	return a, row.Scan(&a.ID, &a.RunID, &a.TenantID, &a.Path, &a.Status, &a.Reason, &a.SHA256, &a.SizeBytes, &a.Trust, &a.CreatedAt)
}

// Artifacts lists what a run exported, including rejections. Exports per run are bounded.
func (r *Runs) Artifacts(ctx context.Context, tenantID string, runID uuid.UUID) ([]model.Artifact, error) {
	var out []model.Artifact
	err := r.db.InTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+artifactColumns+` FROM artifacts WHERE run_id=$1 AND tenant_id=$2 ORDER BY id`, runID, tenantID)
		if err != nil {
			return fmt.Errorf("select artifacts: %w", err)
		}
		out, err = pgx.CollectRows(rows, scanArtifact)
		return wrap("select artifacts", err)
	})
	return out, err
}

func wrap(what string, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

func toJSON(v map[string]any) json.RawMessage {
	if len(v) == 0 {
		return json.RawMessage("{}")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{"error":"detail could not be encoded"}`)
	}
	return raw
}
