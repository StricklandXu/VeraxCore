package threatreviewapi

import (
	"context"
	"sync"
	"time"

	"veraxcore/internal/threatreview"
)

// RunWorkers runs the requested offline workers until ctx is canceled and all
// in-flight jobs finish. The optional observer is called concurrently for each
// returned task or error, with the duration reported by runNext.
func RunWorkers(ctx context.Context, workers int, runNext func(context.Context) (*threatreview.Task, time.Duration, error), observe func(*threatreview.Task, time.Duration, error)) {
	var group sync.WaitGroup
	for range workers {
		group.Go(func() { runWorker(ctx, runNext, observe) })
	}
	group.Wait()
}

func runWorker(ctx context.Context, runNext func(context.Context) (*threatreview.Task, time.Duration, error), observe func(*threatreview.Task, time.Duration, error)) {
	// A graceful stop lets the current claim persist its terminal state.
	finishCtx := context.WithoutCancel(ctx)
	for ctx.Err() == nil {
		task, elapsed, err := runNext(finishCtx)
		if observe != nil && (task != nil || err != nil) {
			observe(task, elapsed, err)
		}
		if err == nil && task != nil {
			continue
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		timer.Stop()
	}
}
