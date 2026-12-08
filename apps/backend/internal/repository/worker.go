package repository

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"agent-sandboxing/backend/internal/database"
	"agent-sandboxing/backend/internal/lib/clock"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Worker is used by the relay and the retention job, with the sandbox_worker role.
type Worker struct{ db *database.Database }

func NewWorker(db *database.Database) *Worker { return &Worker{db: db} }

// Relay publishes pending rows in order. Rows stay locked while they are published, so two workers
// never send the same row, and a failed publish leaves the row pending.
func (w *Worker) Relay(ctx context.Context, limit int, publish func(ctx context.Context, id, task string, payload json.RawMessage) error) (int, error) {
	type message struct {
		id      uuid.UUID
		task    string
		payload json.RawMessage
	}
	n := 0
	err := w.db.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, task, payload FROM outbox WHERE published_at IS NULL ORDER BY created_at LIMIT $1 FOR UPDATE SKIP LOCKED`, limit)
		if err != nil {
			return fmt.Errorf("read outbox: %w", err)
		}
		msgs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (message, error) {
			var m message
			return m, row.Scan(&m.id, &m.task, &m.payload)
		})
		if err != nil {
			return fmt.Errorf("read outbox: %w", err)
		}
		done := make([]uuid.UUID, 0, len(msgs))
		var pubErr error
		for _, m := range msgs {
			if pubErr = publish(ctx, m.id.String(), m.task, m.payload); pubErr != nil {
				break
			}
			done = append(done, m.id)
		}
		if len(done) == 0 {
			return pubErr
		}
		// Keep what was sent even if a later publish failed. The next round reports the failure again.
		n = len(done)
		_, err = tx.Exec(ctx, `UPDATE outbox SET published_at=now() WHERE id = ANY($1)`, done)
		return wrap("mark published", err)
	})
	return n, err
}

// OutboxLag returns the number of pending rows and the age of the oldest.
func (w *Worker) OutboxLag(ctx context.Context) (int, time.Duration, error) {
	var n int
	var secs float64
	err := w.db.Pool.QueryRow(ctx, `SELECT count(*), coalesce(extract(epoch FROM now()-min(created_at)),0) FROM outbox WHERE published_at IS NULL`).Scan(&n, &secs)
	return n, time.Duration(secs * float64(time.Second)), wrap("outbox lag", err)
}

// RepublishStuck covers a wiped Redis: a run that stays queued without a pending message gets a new one.
func (w *Worker) RepublishStuck(ctx context.Context, olderThan time.Duration) (int, error) {
	n := 0
	err := w.db.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM runs r WHERE state='queued' AND created_at < now()-$1::interval
			AND NOT EXISTS (SELECT 1 FROM outbox o WHERE o.payload->>'run_id' = r.id::text AND (o.published_at IS NULL OR o.published_at > now()-$1::interval))
			ORDER BY created_at LIMIT 200`, olderThan)
		if err != nil {
			return fmt.Errorf("find stuck runs: %w", err)
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return fmt.Errorf("find stuck runs: %w", err)
		}
		for _, id := range ids {
			if _, err := tx.Exec(ctx, `INSERT INTO outbox (id, task, payload) VALUES ($1,'run:start',$2)`, clock.NewID(), map[string]string{"run_id": id.String()}); err != nil {
				return fmt.Errorf("republish: %w", err)
			}
		}
		n = len(ids)
		return nil
	})
	return n, err
}

// EnsurePartitions creates the partitions for the coming days.
func (w *Worker) EnsurePartitions(ctx context.Context, days int) error {
	_, err := w.db.Pool.Exec(ctx, `SELECT ensure_partitions((now() AT TIME ZONE 'UTC')::date, $1)`, days)
	return wrap("ensure partitions", err)
}

const retentionBatch = 5000

// Retain deletes rows past their retention time, in batches. The caller repeats until it returns 0.
func (w *Worker) Retain(ctx context.Context) (int64, error) {
	if _, err := w.db.Pool.Exec(ctx, `SELECT drop_old_partitions((now() AT TIME ZONE 'UTC')::date)`); err != nil {
		return 0, fmt.Errorf("drop partitions: %w", err)
	}
	var total int64
	for _, sql := range []string{
		`DELETE FROM outbox WHERE id IN (SELECT id FROM outbox WHERE published_at < now()-interval '3 days' LIMIT $1)`,
		`DELETE FROM inputs WHERE id IN (SELECT id FROM inputs WHERE created_at < now()-interval '7 days' LIMIT $1)`,
		`DELETE FROM artifacts WHERE id IN (SELECT id FROM artifacts WHERE created_at < now()-interval '30 days' LIMIT $1)`,
		`DELETE FROM sandboxes WHERE id IN (SELECT id FROM sandboxes WHERE state='destroyed' AND created_at < now()-interval '90 days' LIMIT $1)`,
		`DELETE FROM hosts WHERE id IN (SELECT id FROM hosts WHERE last_seen_at < now()-interval '30 days' LIMIT $1)`,
		`DELETE FROM runs WHERE id IN (SELECT id FROM runs WHERE created_at < now()-interval '400 days'
			AND state IN ('succeeded','failed','timed_out','cancelled','infra_error') LIMIT $1)`,
	} {
		tag, err := w.db.Pool.Exec(ctx, sql, retentionBatch)
		if err != nil {
			return total, fmt.Errorf("retention: %w", err)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
