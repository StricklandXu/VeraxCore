package main

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

type timing struct {
	SubmitNS    time.Duration `json:"submit_ns"`
	QueueNS     time.Duration `json:"queue_ns"`
	RecomputeNS time.Duration `json:"recompute_ns"`
	BatchNS     time.Duration `json:"batch_ns,omitempty"`
}

type observation struct {
	Timing timing                 `json:"timing"`
	Result *threatrun.ReplayedRun `json:"result,omitempty"`
	Review *threatreview.Task     `json:"review,omitempty"`
	Error  string                 `json:"error,omitempty"`
}

type comparison struct {
	Input       sample      `json:"input"`
	A           observation `json:"sequential"`
	B           observation `json:"queued"`
	Differences []string    `json:"differences"`
}

type trial struct {
	Number     int          `json:"number"`
	First      string       `json:"first"`
	Sequential timing       `json:"sequential"`
	Queued     timing       `json:"queued"`
	Cases      []comparison `json:"cases"`
}

func runTrial(ctx context.Context, samples []sample, queuePath string, number int) trial {
	current := trial{Number: number}
	var a, b []observation
	if number%2 == 1 {
		current.First = "sequential"
		a, current.Sequential = runSequential(ctx, samples)
		b, current.Queued = runQueued(ctx, samples, queuePath)
	} else {
		current.First = "queued"
		b, current.Queued = runQueued(ctx, samples, queuePath)
		a, current.Sequential = runSequential(ctx, samples)
	}
	for i, input := range samples {
		current.Cases = append(current.Cases, comparison{
			Input: input, A: a[i], B: b[i], Differences: compareCase(input, a[i], b[i]),
		})
	}
	return current
}

func runSequential(ctx context.Context, samples []sample) ([]observation, timing) {
	rows := make([]observation, len(samples))
	batchStart := time.Now()
	for i, input := range samples {
		run, err := loadSource(ctx, input)
		if err != nil {
			rows[i].Error = err.Error()
			continue
		}
		started := time.Now()
		replayed, err := threatrun.Recompute(run)
		rows[i].Timing.RecomputeNS = time.Since(started)
		if err != nil {
			rows[i].Error = err.Error()
			continue
		}
		rows[i].Result = &replayed
	}
	return rows, batchTiming(rows, time.Since(batchStart))
}

func runQueued(ctx context.Context, samples []sample, queuePath string) ([]observation, timing) {
	rows := make([]observation, len(samples))
	submitted := make([]string, 0, len(samples))
	positions := make(map[string]int, len(samples))
	batchStart := time.Now()
	store, err := threatreview.OpenStore(ctx, queuePath)
	if err != nil {
		for i := range rows {
			rows[i].Error = err.Error()
		}
		return rows, batchTiming(rows, time.Since(batchStart))
	}
	defer store.Close()
	for i, input := range samples {
		started := time.Now()
		task, err := store.Submit(ctx, input.Database, input.TaskID)
		rows[i].Timing.SubmitNS = time.Since(started)
		if err != nil {
			rows[i].Error = err.Error()
			continue
		}
		positions[task.ID] = i
		submitted = append(submitted, task.ID)
	}
	for _, expectedID := range submitted {
		row := &rows[positions[expectedID]]
		task, elapsed, err := store.RunNextTimed(ctx)
		if err != nil {
			row.Error = err.Error()
			continue
		}
		if task == nil {
			row.Error = fmt.Sprintf("queue empty before review %s ran", expectedID)
			continue
		}
		if task.ID != expectedID {
			row.Error = fmt.Sprintf("queue out of order: expected %s, got %s", expectedID, task.ID)
		}
		position, ok := positions[task.ID]
		if ok {
			rows[position].Review = task
			rows[position].Timing.RecomputeNS = elapsed
		}
	}
	batchElapsed := time.Since(batchStart)
	for _, id := range submitted {
		row := &rows[positions[id]]
		stored, err := store.Status(ctx, id)
		if err != nil {
			row.Error = err.Error()
			continue
		}
		if row.Error == "" && (row.Review == nil || !reflect.DeepEqual(*row.Review, stored)) {
			row.Error = fmt.Sprintf("run-next result differs from persisted status for review %s", id)
		}
		row.Review = &stored
		if !stored.StartedAt.IsZero() {
			row.Timing.QueueNS = stored.StartedAt.Sub(stored.QueuedAt)
		}
	}
	return rows, batchTiming(rows, batchElapsed)
}

func batchTiming(rows []observation, batch time.Duration) timing {
	total := timing{BatchNS: batch}
	for _, row := range rows {
		total.SubmitNS += row.Timing.SubmitNS
		total.QueueNS += row.Timing.QueueNS
		total.RecomputeNS += row.Timing.RecomputeNS
	}
	return total
}
