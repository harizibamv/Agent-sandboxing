// Package worker runs the background jobs that need no access to sandboxes: the outbox relay and retention.
package worker

import (
	"context"
	"sync"
	"time"

	"agent-sandboxing/backend/internal/lib/blob"
	"agent-sandboxing/backend/internal/lib/queue"
	"agent-sandboxing/backend/internal/lib/telemetry"
	"agent-sandboxing/backend/internal/repository"

	"github.com/rs/zerolog"
)

const (
	relayEvery  = 100 * time.Millisecond
	relayBatch  = 100
	lagEvery    = 5 * time.Second
	stuckEvery  = 30 * time.Second
	stuckAfter  = 2 * time.Minute
	retainEvery = time.Hour
	jobTimeout  = 30 * time.Second
	daysAhead   = 7
	day         = 24 * time.Hour
)

var blobRetention = map[string]time.Duration{"input": 7 * day, "log": 14 * day, "artifact": 30 * day}

// Worker holds the dependencies.
type Worker struct {
	Repo    *repository.Worker
	Queue   *queue.Publisher
	Blobs   blob.Store
	Metrics *telemetry.Metrics
	Log     *zerolog.Logger
}

// Run loops until ctx ends.
func (w *Worker) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for name, j := range map[string]struct {
		every time.Duration
		fn    func(context.Context) error
	}{
		"relay": {relayEvery, w.relay}, "outbox_lag": {lagEvery, w.lag}, "republish": {stuckEvery, w.republish}, "retention": {retainEvery, w.retain},
	} {
		wg.Go(func() {
			t := time.NewTicker(j.every)
			defer t.Stop()
			failing := false
			for {
				jctx, cancel := context.WithTimeout(ctx, jobTimeout)
				err := j.fn(jctx)
				cancel()
				if err != nil && ctx.Err() == nil {
					w.Metrics.WorkerErrors.WithLabelValues(name).Inc()
					if !failing { // once per outage, not ten times a second
						w.Log.Error().Err(err).Str("job", name).Msg("job failed; it will be tried again")
					}
				}
				failing = err != nil
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
			}
		})
	}
	wg.Wait()
}

func (w *Worker) relay(ctx context.Context) error {
	w.Metrics.Heartbeat.WithLabelValues("worker").SetToCurrentTime()
	for {
		n, err := w.Repo.Relay(ctx, relayBatch, w.Queue.Publish)
		if err != nil {
			w.Metrics.RelayErrors.Inc()
			return err
		}
		if n < relayBatch {
			return nil
		}
	}
}

func (w *Worker) lag(ctx context.Context) error {
	n, oldest, err := w.Repo.OutboxLag(ctx)
	if err == nil {
		w.Metrics.OutboxPending.Set(float64(n))
		w.Metrics.OutboxOldest.Set(oldest.Seconds())
	}
	return err
}

func (w *Worker) republish(ctx context.Context) error {
	n, err := w.Repo.RepublishStuck(ctx, stuckAfter)
	if n > 0 {
		w.Log.Warn().Int("runs", n).Msg("queued runs had no message; published again")
	}
	return err
}

func (w *Worker) retain(ctx context.Context) error {
	if err := w.Repo.EnsurePartitions(ctx, daysAhead); err != nil {
		return err
	}
	for {
		n, err := w.Repo.Retain(ctx)
		if err != nil {
			return err
		}
		if n == 0 {
			break
		}
	}
	for kind, keep := range blobRetention {
		if _, err := w.Blobs.DeleteOlderThan(ctx, kind, time.Now().Add(-keep)); err != nil {
			return err
		}
	}
	return nil
}
