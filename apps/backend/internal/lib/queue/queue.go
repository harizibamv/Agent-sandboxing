// Package queue names the Asynq tasks and wraps the client.
package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/hibiken/asynq"
)

const (
	TaskRunStart = "run:start"

	// QueueRuns is read only by sandbox hosts.
	QueueRuns = "runs"

	enqueueTimeout = 5 * time.Second
	// maxTaskTime is longer than any run can take, including teardown.
	maxTaskTime = 45 * time.Minute
	maxRetry    = 10
)

// RunStart is the payload of TaskRunStart. Repeats are harmless: claiming is a conditional update.
type RunStart struct {
	RunID string `json:"run_id"`
}

// Publisher sends outbox rows to Redis.
type Publisher struct{ client *asynq.Client }

func NewPublisher(redisAddr string) *Publisher {
	return &Publisher{client: asynq.NewClient(asynq.RedisClientOpt{Addr: redisAddr})}
}

// Publish enqueues once per id. A second call with the same id is a success.
func (p *Publisher) Publish(ctx context.Context, id, task string, payload json.RawMessage) error {
	ctx, cancel := context.WithTimeout(ctx, enqueueTimeout)
	defer cancel()
	_, err := p.client.EnqueueContext(ctx, asynq.NewTask(task, payload),
		asynq.TaskID(id), asynq.Queue(QueueRuns), asynq.MaxRetry(maxRetry), asynq.Timeout(maxTaskTime))
	if err != nil && !errors.Is(err, asynq.ErrTaskIDConflict) {
		return fmt.Errorf("enqueue %s: %w", task, err)
	}
	return nil
}

func (p *Publisher) Close() error { return p.client.Close() }
