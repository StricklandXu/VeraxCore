package threatreview

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"veraxcore/internal/threatrun"
)

func TestQueueSkipsCanceledAndRunsInOrder(t *testing.T) {
	ctx := t.Context()
	store := openReviewTestStore(t, filepath.Join(t.TempDir(), "review.sqlite"))
	first := enqueueReviewForTest(t, store)
	second := enqueueReviewForTest(t, store)
	third := enqueueReviewForTest(t, store)
	if first.ID == second.ID || first.ID == third.ID || second.ID == third.ID {
		t.Fatal("submissions for the same source must have distinct review IDs")
	}
	if first.Status != Queued || first.QueuedAt.IsZero() || !first.StartedAt.IsZero() || !first.FinishedAt.IsZero() ||
		first.Result != nil || first.Error != "" || first.WorkerPID != 0 {
		t.Fatalf("unexpected queued task: %+v", first)
	}

	canceled, err := store.Cancel(ctx, second.ID)
	if err != nil || canceled.Status != Canceled || canceled.FinishedAt.IsZero() || !canceled.StartedAt.IsZero() ||
		canceled.Result != nil || canceled.Error != "" {
		t.Fatalf("cancel queued task: %+v, %v", canceled, err)
	}
	if again, err := store.Cancel(ctx, second.ID); err != nil || !reflect.DeepEqual(again, canceled) {
		t.Fatalf("repeat cancel: %+v, %v", again, err)
	}

	for _, queued := range []Task{first, third} {
		replay := reviewResultForTest(queued.SourceTaskID)
		var claimedID string
		finished, err := store.runNext(ctx, func(_ context.Context, task Task) (threatrun.ReplayedRun, error) {
			claimedID = task.ID
			return replay, nil
		})
		if err != nil || finished == nil || claimedID != queued.ID || finished.ID != queued.ID ||
			finished.Status != Completed || !reflect.DeepEqual(finished.Result, &replay) || finished.Error != "" ||
			finished.StartedAt.IsZero() || finished.FinishedAt.IsZero() || finished.WorkerPID != os.Getpid() {
			t.Fatalf("finish %q (claimed %q): %+v, %v", queued.ID, claimedID, finished, err)
		}
		stored, err := store.Status(ctx, queued.ID)
		if err != nil || !reflect.DeepEqual(stored, *finished) {
			t.Fatalf("fetch completed %q: %+v, %v", queued.ID, stored, err)
		}
	}
	if task, err := store.RunNext(ctx); err != nil || task != nil {
		t.Fatalf("empty queue: %+v, %v", task, err)
	}
}

func TestTwoWorkersClaimSameQueueOnlyOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "shared.sqlite")
	first := openReviewTestStore(t, path)
	second := openReviewTestStore(t, path)
	queued := enqueueReviewForTest(t, first)

	ready := make(chan struct{}, 2)
	start := make(chan struct{})
	entered := make(chan Task, 2)
	allowFinish := make(chan struct{})
	finished := make(chan reviewWorkerResult, 2)
	for _, worker := range []*Store{first, second} {
		go func() {
			ready <- struct{}{}
			<-start
			task, err := worker.runNext(ctx, func(ctx context.Context, task Task) (threatrun.ReplayedRun, error) {
				entered <- task
				select {
				case <-allowFinish:
					return reviewResultForTest(task.SourceTaskID), nil
				case <-ctx.Done():
					return threatrun.ReplayedRun{}, ctx.Err()
				}
			})
			finished <- reviewWorkerResult{task: task, err: err}
		}()
	}
	awaitReviewTestEvent(t, ctx, ready)
	awaitReviewTestEvent(t, ctx, ready)
	close(start)

	claimed := awaitReviewTestEvent(t, ctx, entered)
	if claimed.ID != queued.ID || claimed.Status != Running || claimed.WorkerPID != os.Getpid() ||
		claimed.StartedAt.IsZero() || !claimed.FinishedAt.IsZero() || claimed.Result != nil || claimed.Error != "" {
		t.Fatalf("unexpected claim: %+v", claimed)
	}
	stored, err := second.Status(ctx, queued.ID)
	if err != nil || !reflect.DeepEqual(stored, claimed) {
		t.Fatalf("running claim not visible to another store: %+v, %v", stored, err)
	}
	select {
	case duplicate := <-entered:
		t.Fatalf("other worker duplicated claim: %+v", duplicate)
	case got := <-finished:
		if got.err != nil || got.task != nil {
			t.Fatalf("other worker should see an empty queue: %+v, %v", got.task, got.err)
		}
	case <-ctx.Done():
		t.Fatalf("other worker did not return while first held claim: %v", ctx.Err())
	}
	close(allowFinish)
	got := awaitReviewTestEvent(t, ctx, finished)
	if got.err != nil || got.task == nil || got.task.ID != queued.ID || got.task.Status != Completed ||
		!got.task.StartedAt.Equal(claimed.StartedAt) || got.task.FinishedAt.IsZero() {
		t.Fatalf("claiming worker did not complete: %+v, %v", got.task, got.err)
	}
}

func TestCancelAndWorkerResultCompete(t *testing.T) {
	for _, tc := range []struct {
		name       string
		cancelWins bool
		replayErr  error
	}{
		{name: "cancel before result", cancelWins: true},
		{name: "cancel before error", cancelWins: true, replayErr: errors.New("original evidence unavailable")},
		{name: "result before cancel"},
		{name: "error before cancel", replayErr: errors.New("original evidence SHA-256 mismatch")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(t.Context(), 10*time.Second)
			defer stop()
			path := filepath.Join(t.TempDir(), "review.sqlite")
			worker := openReviewTestStore(t, path)
			operator := openReviewTestStore(t, path)
			queued := enqueueReviewForTest(t, operator)
			replay := reviewResultForTest(queued.SourceTaskID)
			entered := make(chan Task, 1)
			allowFinish := make(chan struct{})
			finished := make(chan reviewWorkerResult, 1)
			go func() {
				task, err := worker.runNext(ctx, func(ctx context.Context, task Task) (threatrun.ReplayedRun, error) {
					entered <- task
					select {
					case <-allowFinish:
						return replay, tc.replayErr
					case <-ctx.Done():
						return threatrun.ReplayedRun{}, ctx.Err()
					}
				})
				finished <- reviewWorkerResult{task: task, err: err}
			}()
			claimed := awaitReviewTestEvent(t, ctx, entered)
			if claimed.ID != queued.ID || claimed.Status != Running {
				t.Fatalf("unexpected running task: %+v", claimed)
			}

			var want Task
			if tc.cancelWins {
				var err error
				want, err = operator.Cancel(ctx, queued.ID)
				if err != nil || want.Status != Canceled || want.FinishedAt.IsZero() || want.Result != nil || want.Error != "" ||
					!want.StartedAt.Equal(claimed.StartedAt) || want.WorkerPID != claimed.WorkerPID {
					t.Fatalf("cancel running task: %+v, %v", want, err)
				}
			}
			close(allowFinish)
			got := awaitReviewTestEvent(t, ctx, finished)
			if got.err != nil || got.task == nil {
				t.Fatalf("worker returned %+v, %v", got.task, got.err)
			}
			if !tc.cancelWins {
				want = *got.task
				if want.FinishedAt.IsZero() {
					t.Fatalf("worker did not persist the finish time: %+v", want)
				}
				if tc.replayErr == nil {
					if want.Status != Completed || !reflect.DeepEqual(want.Result, &replay) || want.Error != "" {
						t.Fatalf("unexpected completed task: %+v", want)
					}
				} else if want.Status != Failed || want.Result != nil || want.Error != tc.replayErr.Error() {
					t.Fatalf("unexpected failed task: %+v", want)
				}
				if _, err := operator.Cancel(ctx, queued.ID); err == nil {
					t.Fatalf("changed terminal state %q by canceling", want.Status)
				}
			}
			if !reflect.DeepEqual(*got.task, want) {
				t.Fatalf("worker overwrote cancellation: got %+v, want %+v", got.task, want)
			}
			stored, err := operator.Status(ctx, queued.ID)
			if err != nil || !reflect.DeepEqual(stored, want) {
				t.Fatalf("stored terminal task %+v, %v, want %+v", stored, err, want)
			}
		})
	}
}

func TestInterruptedClaimPersistsForManualCancel(t *testing.T) {
	path := filepath.Join(t.TempDir(), "review.sqlite")
	worker, err := OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()
	queued := enqueueReviewForTest(t, worker)
	ctx, interrupt := context.WithCancel(t.Context())
	defer interrupt()
	_, err = worker.runNext(ctx, func(ctx context.Context, _ Task) (threatrun.ReplayedRun, error) {
		interrupt()
		return threatrun.ReplayedRun{}, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted worker error: %v", err)
	}
	if err := worker.Close(); err != nil {
		t.Fatal(err)
	}
	operator := openReviewTestStore(t, path)
	actual, err := operator.Status(t.Context(), queued.ID)
	if err != nil || actual.Status != Running || actual.StartedAt.IsZero() || actual.WorkerPID != os.Getpid() ||
		!actual.FinishedAt.IsZero() || actual.Result != nil || actual.Error != "" {
		t.Fatalf("interrupted task after reopen: %+v, %v", actual, err)
	}
	if task, err := operator.RunNext(t.Context()); err != nil || task != nil {
		t.Fatalf("interrupted task must not be automatically reclaimed: %+v, %v", task, err)
	}
	if canceled, err := operator.Cancel(t.Context(), queued.ID); err != nil || canceled.Status != Canceled {
		t.Fatalf("cancel interrupted task: %+v, %v", canceled, err)
	}
}

func TestReviewRecoversHotJournalAfterWorkerCrash(t *testing.T) {
	const crashDatabaseVar = "VERAX_P6_TEST_CRASH_DB"
	if path := os.Getenv(crashDatabaseVar); path != "" {
		leaveReviewCrashJournal(t, path)
		return
	}

	path := filepath.Join(t.TempDir(), "review.sqlite")
	queue := openReviewTestStore(t, path)
	queued := enqueueReviewForTest(t, queue)
	if err := queue.Close(); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, executable, "-test.run=^TestReviewRecoversHotJournalAfterWorkerCrash$")
	command.Env = append(os.Environ(), crashDatabaseVar+"="+path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("worker crash fixture: %v\n%s", err, output)
	}
	journal, err := os.ReadFile(path + "-journal")
	magic := []byte{0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7}
	if err != nil || !bytes.HasPrefix(journal, magic) {
		t.Fatalf("worker did not leave a synced SQLite rollback journal: %v", err)
	}

	operator := openReviewTestStore(t, path)
	stored, err := operator.Status(ctx, queued.ID)
	if err != nil || stored.Status != Running || stored.StartedAt.IsZero() || stored.WorkerPID != command.Process.Pid ||
		!stored.FinishedAt.IsZero() || stored.Result != nil || stored.Error != "" {
		t.Fatalf("recovered task: %+v, %v", stored, err)
	}
	if _, err := os.Stat(path + "-journal"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SQLite did not remove the recovered rollback journal: %v", err)
	}
	if canceled, err := operator.Cancel(ctx, queued.ID); err != nil || canceled.Status != Canceled {
		t.Fatalf("cancel recovered task: %+v, %v", canceled, err)
	}
}

func leaveReviewCrashJournal(t *testing.T, path string) {
	t.Helper()
	ctx := t.Context()
	store := openReviewTestStore(t, path)
	claimed, err := store.claim(ctx)
	if err != nil || claimed == nil {
		t.Fatalf("claim task in worker process: %+v, %v", claimed, err)
	}
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A small cache forces dirty pages to spill before the next transaction commits.
	if _, err := conn.ExecContext(ctx, `CREATE TABLE crash_pages (payload BLOB);
		WITH RECURSIVE pages(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM pages WHERE n<100)
		INSERT INTO crash_pages SELECT zeroblob(4096) FROM pages;
		PRAGMA cache_size=2;`); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE p6_reviews SET status = 'canceled', finished_at = started_at WHERE task_id = ?`, claimed.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE crash_pages SET payload = randomblob(4096)`); err != nil {
		t.Fatal(err)
	}
	// Exit with the write transaction open, as when a worker process is killed.
	os.Exit(0)
}

func TestReviewStoreRejectsP5DatabaseWithoutWriting(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "source.sqlite")
	source, err := threatrun.OpenStore(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if review, err := OpenStore(ctx, path); err == nil {
		_ = review.Close()
		t.Fatal("opened the P5 database as a review queue")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, after) {
		t.Fatal("opening a P5 database as a review queue changed the source")
	}
}

type reviewWorkerResult struct {
	task *Task
	err  error
}

func awaitReviewTestEvent[T any](t *testing.T, ctx context.Context, ch <-chan T) T {
	t.Helper()
	select {
	case event := <-ch:
		return event
	case <-ctx.Done():
		t.Fatalf("waiting for worker: %v", ctx.Err())
		var zero T
		return zero
	}
}

func openReviewTestStore(t *testing.T, path string) *Store {
	t.Helper()
	store, err := OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	return store
}

func enqueueReviewForTest(t *testing.T, store *Store) Task {
	t.Helper()
	queued, err := store.enqueue(t.Context(), filepath.Join(t.TempDir(), "source.sqlite"), "p5-source")
	if err != nil {
		t.Fatal(err)
	}
	return queued
}

func reviewResultForTest(sourceID string) threatrun.ReplayedRun {
	return threatrun.ReplayedRun{
		Mode:              "recomputed",
		TaskID:            sourceID,
		RecordedRunStatus: threatrun.RunPartial,
		StoredOutcome:     "INSUFFICIENT_EVIDENCE",
		MatchesStored:     true,
		VerifiedOriginals: []threatrun.EvidenceRef{{Path: "http.json", SHA256: "fixture", Pointer: "#/http"}},
		Decision:          threatrun.Decision{RuleID: "rule", Outcome: "INSUFFICIENT_EVIDENCE", Reason: "fixture"},
	}
}
