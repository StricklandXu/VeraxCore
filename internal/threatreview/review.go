// Package threatreview runs queued offline reviews of archived P5 tasks.
package threatreview

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"veraxcore/internal/threatrun"
)

var ErrSourceNotFinished = errors.New("is not finished")

type Status string

const (
	Queued    Status = "queued"
	Running   Status = "running"
	Completed Status = "completed"
	Failed    Status = "failed"
	Canceled  Status = "canceled"
)

type Task struct {
	ID             string                 `json:"task_id"`
	SourceTaskID   string                 `json:"source_task_id"`
	SourceDatabase string                 `json:"source_database"`
	Status         Status                 `json:"status"`
	QueuedAt       time.Time              `json:"queued_at"`
	StartedAt      time.Time              `json:"started_at,omitzero"`
	FinishedAt     time.Time              `json:"finished_at,omitzero"`
	WorkerPID      int                    `json:"worker_pid,omitempty"`
	Result         *threatrun.ReplayedRun `json:"result,omitempty"`
	Error          string                 `json:"error,omitempty"`
}

// Submit validates the source task before creating an independent review task.
// Original evidence is verified when the review runs.
func (store *Store) Submit(ctx context.Context, sourceDatabase, sourceTaskID string) (Task, error) {
	if strings.TrimSpace(sourceDatabase) == "" || strings.TrimSpace(sourceTaskID) == "" {
		return Task{}, fmt.Errorf("P5 database path and source task ID are required")
	}
	sourceDatabase, err := filepath.Abs(sourceDatabase)
	if err != nil {
		return Task{}, err
	}
	if store.sourceDatabase != "" && store.sourceDatabase != sourceDatabase {
		return Task{}, fmt.Errorf("P5 source database differs from the configured source")
	}
	run, err := readSource(ctx, sourceDatabase, sourceTaskID)
	if err != nil {
		return Task{}, err
	}
	switch run.Status {
	case threatrun.RunCompleted, threatrun.RunPartial, threatrun.RunFailed:
		if !run.FinishedAt.IsZero() {
			return store.enqueue(ctx, sourceDatabase, sourceTaskID)
		}
	}
	return Task{}, fmt.Errorf("P5 source task %q %w", sourceTaskID, ErrSourceNotFinished)
}

// RunNext claims and executes one queued task. A nil task and nil error mean
// the queue has no waiting task. A recompute error is persisted on a failed task.
func (store *Store) RunNext(ctx context.Context) (*Task, error) {
	task, _, err := store.RunNextTimed(ctx)
	return task, err
}

// RunNextTimed runs the same worker as RunNext and reports time spent inside Recompute.
// Source loading, queue operations, and result persistence are outside that duration.
func (store *Store) RunNextTimed(ctx context.Context) (*Task, time.Duration, error) {
	var elapsed time.Duration
	task, err := store.runNext(ctx, func(ctx context.Context, task Task) (threatrun.ReplayedRun, error) {
		run, err := readSource(ctx, task.SourceDatabase, task.SourceTaskID)
		if err != nil {
			return threatrun.ReplayedRun{}, err
		}
		started := time.Now()
		result, err := threatrun.Recompute(run)
		elapsed = time.Since(started)
		return result, err
	})
	return task, elapsed, err
}

func (store *Store) runNext(ctx context.Context, recompute func(context.Context, Task) (threatrun.ReplayedRun, error)) (*Task, error) {
	task, err := store.claim(ctx)
	if err != nil || task == nil {
		return task, err
	}
	result, recomputeErr := recompute(ctx, *task)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return store.finish(ctx, task.ID, result, recomputeErr)
}

func readSource(ctx context.Context, database, taskID string) (threatrun.RunRecord, error) {
	source, err := threatrun.OpenReadOnlyStore(ctx, database)
	if err != nil {
		return threatrun.RunRecord{}, err
	}
	defer source.Close()
	return source.Get(ctx, taskID)
}
