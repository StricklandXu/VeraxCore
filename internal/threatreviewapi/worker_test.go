package threatreviewapi

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"veraxcore/internal/threatreview"
)

func TestRunWorkersWaitsForAllInFlightTasks(t *testing.T) {
	const count = 2
	type observation struct {
		task    *threatreview.Task
		elapsed time.Duration
		err     error
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	started := make(chan context.Context, 3)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	observed := make(chan observation, 3)
	done := make(chan struct{})
	workerErr := errors.New("worker error")
	var calls atomic.Int32

	go func() {
		defer close(done)
		RunWorkers(ctx, count, func(finishCtx context.Context) (*threatreview.Task, time.Duration, error) {
			call := calls.Add(1)
			started <- finishCtx
			<-release
			if call == 1 {
				return &threatreview.Task{ID: "p6-finished"}, time.Millisecond, nil
			}
			return nil, 0, workerErr
		}, func(task *threatreview.Task, elapsed time.Duration, err error) {
			observed <- observation{task, elapsed, err}
		})
	}()

	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	var finishContexts []context.Context
	for range count {
		select {
		case finishCtx := <-started:
			finishContexts = append(finishContexts, finishCtx)
		case <-deadline.C:
			t.Fatal("workers did not start concurrently")
		}
	}
	stop()
	for _, finishCtx := range finishContexts {
		if err := finishCtx.Err(); err != nil {
			t.Fatalf("worker's in-flight context was canceled: %v", err)
		}
	}
	select {
	case <-done:
		t.Fatal("worker group returned before in-flight operations completed")
	default:
	}
	unblock()
	select {
	case <-done:
	case <-deadline.C:
		t.Fatal("worker group did not stop after in-flight operations completed")
	}
	if calls.Load() != count || len(observed) != count {
		t.Fatalf("got %d calls and %d observations, want %d each", calls.Load(), len(observed), count)
	}
	var resultObserved, errorObserved bool
	for range count {
		result := <-observed
		switch {
		case result.task != nil && result.task.ID == "p6-finished" && result.elapsed == time.Millisecond && result.err == nil:
			resultObserved = true
		case result.task == nil && result.elapsed == 0 && errors.Is(result.err, workerErr):
			errorObserved = true
		default:
			t.Fatalf("unexpected observer data: %+v", result)
		}
	}
	if !resultObserved || !errorObserved {
		t.Fatal("observer missed a task or worker error")
	}
}
