package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatreviewapi"
	"veraxcore/internal/threatrun"
)

const reviews = "/api/reviews"

func TestAsyncReviewAndCancellation(t *testing.T) {
	db, queuePath, source := reviewFixture(t)
	queue, server := openAPI(t, db, queuePath)
	ctx, stop := context.WithCancel(t.Context())
	t.Cleanup(stop)
	permit := make(chan struct{}, 1)
	done := startTestWorker(ctx, func(finishCtx context.Context) (*threatreview.Task, error) {
		select {
		case <-permit:
			return queue.RunNext(finishCtx)
		case <-ctx.Done():
			return nil, nil
		}
	})
	t.Cleanup(func() {
		stop()
		<-done
	})

	first := submitReview(t, server, source.ID)
	waiting := submitReview(t, server, source.ID)
	contested := submitReview(t, server, source.ID)
	queued := request(t, server, "GET", first.StatusURL, "", http.StatusOK)
	if queued.Status != threatreview.Queued || queued.QueuedAt.IsZero() || !queued.StartedAt.IsZero() ||
		!queued.FinishedAt.IsZero() || queued.Result != nil {
		t.Fatalf("invalid status while the worker is paused: %+v", queued)
	}
	canceled := request(t, server, "POST", waiting.StatusURL+"/cancel", "", http.StatusOK)
	if canceled.Status != threatreview.Canceled || !canceled.StartedAt.IsZero() || canceled.FinishedAt.IsZero() {
		t.Fatalf("cancel a waiting review: %+v", canceled)
	}
	repeated := request(t, server, "POST", waiting.StatusURL+"/cancel", "", http.StatusOK)
	if !repeated.FinishedAt.Equal(canceled.FinishedAt) || repeated.Status != threatreview.Canceled {
		t.Fatalf("repeat cancel changed record: %+v", repeated)
	}

	// Block the real RunNext between its SQLite claim and its source read.
	release := lockSource(t, db)
	permit <- struct{}{}
	running := awaitStatus(t, server, first.StatusURL, threatreview.Running)
	if running.StartedAt.Before(queued.QueuedAt) || !running.FinishedAt.IsZero() ||
		running.WorkerPID != os.Getpid() || running.Result != nil {
		t.Fatalf("invalid running status: %+v", running)
	}
	release()
	completed := awaitStatus(t, server, first.StatusURL, threatreview.Completed)
	if !completed.StartedAt.Equal(running.StartedAt) || completed.FinishedAt.Before(running.StartedAt) ||
		completed.Result == nil || completed.Result.StoredOutcome != "CONFIRMED" ||
		completed.Result.Decision.Outcome != "CONFIRMED" || !completed.Result.MatchesStored {
		t.Fatalf("invalid completed status: %+v", completed)
	}
	for _, ref := range completed.Result.VerifiedOriginals {
		if ref.Path != filepath.Base(ref.Path) || ref.Pointer != "#/http" || len(ref.SHA256) != 64 {
			t.Fatalf("invalid public evidence reference: %+v", ref)
		}
	}
	details := string(completed.Result.Decision.Details)
	if !strings.Contains(details, `"path":"http.json"`) ||
		strings.Contains(details, filepath.ToSlash(filepath.Dir(db))) {
		t.Fatalf("decision did not replace nested archive paths with filenames: %s", details)
	}
	conflict := request(t, server, "POST", first.StatusURL+"/cancel", "", http.StatusConflict)
	if conflict.Error != "review_finished" || !strings.Contains(conflict.Message, "completed") {
		t.Fatalf("completion winning cancellation: %+v", conflict)
	}

	release = lockSource(t, db)
	permit <- struct{}{}
	running = awaitStatus(t, server, contested.StatusURL, threatreview.Running)
	canceled = request(t, server, "POST", contested.StatusURL+"/cancel", "", http.StatusOK)
	if canceled.Status != threatreview.Canceled || !canceled.StartedAt.Equal(running.StartedAt) ||
		canceled.FinishedAt.IsZero() || canceled.Result != nil {
		t.Fatalf("cancellation winning completion: %+v", canceled)
	}
	stop()
	release()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("worker did not stop")
	}
	final := request(t, server, "GET", contested.StatusURL, "", http.StatusOK)
	if final.Status != threatreview.Canceled || !final.FinishedAt.Equal(canceled.FinishedAt) || final.Result != nil {
		t.Fatalf("worker overwrote cancellation: %+v", final)
	}
}

func TestWorkerRestartAndGracefulStop(t *testing.T) {
	db, queuePath, source := reviewFixture(t)
	queue, server := openAPI(t, db, queuePath)
	legacy := submitReview(t, server, source.ID)
	active := submitReview(t, server, source.ID)
	pending := submitReview(t, server, source.ID)
	rawQueue := openSQLiteFixture(t, queuePath)
	if _, err := rawQueue.Exec(`UPDATE p6_reviews SET status = 'running', started_at = queued_at, worker_pid = 123 WHERE task_id = ?`, legacy.ID); err != nil {
		t.Fatal(err)
	}

	anotherSource := filepath.Join(t.TempDir(), "other-source.sqlite")
	contents, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(anotherSource, contents, 0600); err != nil {
		t.Fatal(err)
	}
	cliQueue, err := threatreview.OpenStore(t.Context(), queuePath)
	if err != nil {
		t.Fatal(err)
	}
	defer cliQueue.Close()
	other, err := cliQueue.Submit(t.Context(), anotherSource, source.ID)
	if err != nil {
		t.Fatal(err)
	}

	release := lockSource(t, db)
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := startTestWorker(ctx, queue.RunNext)
	awaitStatus(t, server, active.StatusURL, threatreview.Running)
	stop()
	release()
	select {
	case <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("graceful worker stop timed out")
	}
	awaitStatus(t, server, active.StatusURL, threatreview.Completed)
	if state := request(t, server, "GET", pending.StatusURL, "", http.StatusOK); state.Status != threatreview.Queued {
		t.Fatalf("worker claimed another task during shutdown: %+v", state)
	}
	server.Close()
	if err := queue.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, restarted := openAPI(t, db, queuePath)
	restartCtx, stopRestart := context.WithCancel(t.Context())
	restartedDone := startTestWorker(restartCtx, reopened.RunNext)
	t.Cleanup(func() {
		stopRestart()
		<-restartedDone
	})
	awaitStatus(t, restarted, pending.StatusURL, threatreview.Completed)
	stale := request(t, restarted, "GET", legacy.StatusURL, "", http.StatusOK)
	if stale.Status != threatreview.Running || stale.WorkerPID != 123 || !stale.FinishedAt.IsZero() {
		t.Fatalf("restart changed the legacy claim: %+v", stale)
	}
	otherState := request(t, restarted, "GET", reviews+"/"+other.ID, "", http.StatusOK)
	if otherState.Status != threatreview.Queued {
		t.Fatalf("worker used an unconfigured source: %+v", otherState)
	}
}

func TestRequestErrors(t *testing.T) {
	db, queuePath, source := reviewFixture(t)
	p5, err := threatrun.OpenStore(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if err := p5.Start(t.Context(), threatrun.RunRecord{ID: "unfinished", Plan: source.Plan, StartedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if err := p5.Close(); err != nil {
		t.Fatal(err)
	}
	queue, server := openAPI(t, db, queuePath)
	for _, tc := range []struct {
		method, target, body, errorCode string
		status                          int
	}{
		{"POST", reviews, `{"source_task_id": "missing"}`, "source_not_found", 404},
		{"POST", reviews, `{"source_task_id": "unfinished"}`, "source_not_finished", 409},
		{"POST", reviews, `{"source_task_id": "../../source.sqlite"}`, "invalid_submission", 400},
		{"POST", reviews, `{"source_task_id": "p5-id", "database": "another.sqlite"}`, "invalid_submission", 400},
		{"POST", reviews, `{"source_task_id": "123", "source_task_id": "456"}`, "invalid_submission", 400},
		{"POST", reviews, `{"SOURCE_TASK_ID": "p5-id"}`, "invalid_submission", 400},
		{"POST", reviews, `{"source_task_id": "p5-id"} {}`, "invalid_submission", 400},
		{"POST", reviews, `{"source_task_id": null}`, "invalid_submission", 400},
		{"POST", reviews, strings.Repeat("x", 4097), "body_too_large", 413},
		{"POST", reviews, "", "unsupported_media_type", 415},
		{"POST", reviews + "?db=other.sqlite", "{}", "invalid_request", 400},
		{"GET", reviews, "", "method_not_allowed", 405},
		{"GET", reviews + "/unknown", "", "review_not_found", 404},
		{"POST", reviews + "/unknown/cancel", "", "review_not_found", 404},
		{"POST", reviews + "/unknown/cancel", "{}", "invalid_request", 400},
		{"GET", reviews + "/%2fetc", "", "invalid_review_id", 400},
		{"GET", "/unknown", "", "route_not_found", 404},
	} {
		result := request(t, server, tc.method, tc.target, tc.body, tc.status)
		if result.Error != tc.errorCode || result.Message == "" {
			t.Errorf("%s %s body %q: %+v", tc.method, tc.target, tc.body, result)
		}
	}
	tasks, _, err := queue.ListHistory(t.Context(), 0, 10)
	if err != nil || len(tasks) != 0 {
		t.Fatalf("invalid requests changed queue: %+v, %v", tasks, err)
	}
}

func TestListenNetwork(t *testing.T) {
	for _, tt := range []struct {
		address         string
		containerListen bool
		want            string
	}{
		{address: "127.0.0.1:8767", want: "tcp"},
		{address: "[::1]:8767", want: "tcp"},
		{address: "0.0.0.0:8767", containerListen: true, want: "tcp4"},
		{address: "0.0.0.0:8767"},
		{address: "[::]:8767", containerListen: true},
		{address: ":8767", containerListen: true},
		{address: "192.0.2.1:8767", containerListen: true},
		{address: "localhost:8767", containerListen: true},
	} {
		got, err := listenNetwork(tt.address, tt.containerListen)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("listenNetwork(%q, %t) = %q, %v; want %q", tt.address, tt.containerListen, got, err, tt.want)
		}
	}
}

func TestStartupRequiresIndependentDatabaseAndLoopback(t *testing.T) {
	db, queuePath, _ := reviewFixture(t)
	if err := serve(t.Context(), db, queuePath, "0.0.0.0:0", false); err == nil {
		t.Fatal("accepted non-loopback listen address")
	}
	if err := serve(t.Context(), db, db, "127.0.0.1:0", false); err == nil {
		t.Fatal("accepted P5 source as writable queue")
	}
}

func TestFailedReviewHidesOriginalPath(t *testing.T) {
	db, queuePath, source := reviewFixture(t)
	missing := source.Steps[0].Evidence[0].Path
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	queue, server := openAPI(t, db, queuePath)
	accepted := submitReview(t, server, source.ID)
	processed, err := queue.RunNext(t.Context())
	if err != nil || processed == nil || !strings.Contains(processed.Error, missing) {
		t.Fatalf("P6 should retain the local diagnosis: %+v, %v", processed, err)
	}
	failed := request(t, server, "GET", accepted.StatusURL, "", http.StatusOK)
	if failed.Status != threatreview.Failed || failed.Result != nil || failed.FinishedAt.IsZero() ||
		!strings.Contains(failed.Error, "original evidence unavailable") ||
		!strings.Contains(failed.Error, "[路径已隐藏]") || strings.Contains(failed.Error, missing) {
		t.Fatalf("invalid public failure diagnosis: %+v", failed)
	}
	if conflict := request(t, server, "POST", accepted.StatusURL+"/cancel", "", http.StatusConflict); conflict.Error != "review_finished" {
		t.Fatalf("failure winning cancellation: %+v", conflict)
	}
}

type apiResponse struct {
	threatreview.Task
	StatusURL string `json:"status_url"`
	Message   string `json:"message"`
}

func submitReview(t *testing.T, server *httptest.Server, id string) apiResponse {
	t.Helper()
	result := request(t, server, "POST", reviews, `{"source_task_id":"`+id+`"}`, http.StatusAccepted)
	if result.ID == "" || result.Status != threatreview.Queued || result.StatusURL != reviews+"/"+result.ID {
		t.Fatalf("invalid acknowledgment: %+v", result)
	}
	return result
}

func request(t *testing.T, server *httptest.Server, method, target, body string, want int) apiResponse {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, server.URL+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var result apiResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("decode %s %s: %v", method, target, err)
	}
	if resp.StatusCode != want || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%s %s: want %d JSON, got %d %+v", method, target, want, resp.StatusCode, result)
	}
	if resp.StatusCode == http.StatusAccepted && resp.Header.Get("Location") != result.StatusURL {
		t.Fatalf("Location does not match status_url: %+v", resp.Header)
	}
	if result.SourceDatabase != "" {
		t.Fatal("response disclosed the local source database")
	}
	return result
}

func awaitStatus(t *testing.T, server *httptest.Server, target string, want threatreview.Status) apiResponse {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		result := request(t, server, "GET", target, "", http.StatusOK)
		if result.Status == want {
			return result
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: want %s, got %+v", target, want, result)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func reviewFixture(t *testing.T) (string, string, threatrun.RunRecord) {
	t.Helper()
	dir := t.TempDir()
	p5Path := filepath.Join(dir, "p5.sqlite")
	p5, err := threatrun.OpenStore(t.Context(), p5Path)
	if err != nil {
		t.Fatal(err)
	}
	defer p5.Close()
	plan, err := threatrun.BuildPlan("../../configs/p5-demo-threat-model.json", "../../configs/p5-rules.json", "debug-content-exposure")
	if err != nil {
		t.Fatal(err)
	}
	run, err := threatrun.Execute(t.Context(), p5, filepath.Join(dir, "originals"), plan, "")
	if err != nil || run.Status != threatrun.RunCompleted {
		t.Fatalf("create P5 archive: %+v, %v", run, err)
	}
	return p5Path, filepath.Join(dir, "p6.sqlite"), run
}

func openAPI(t *testing.T, source, database string) (*threatreview.Store, *httptest.Server) {
	t.Helper()
	queue, err := threatreview.OpenStoreForSource(t.Context(), database, source)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = queue.Close() })
	server := httptest.NewServer(threatreviewapi.NewHandler(queue, source))
	t.Cleanup(server.Close)
	return queue, server
}

func openSQLiteFixture(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.ToSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func lockSource(t *testing.T, path string) func() {
	t.Helper()
	db := openSQLiteFixture(t, path)
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.ExecContext(t.Context(), "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	release := func() {
		if _, err := conn.ExecContext(context.Background(), "ROLLBACK"); err != nil {
			t.Error(err)
		}
	}
	return release
}

func startTestWorker(ctx context.Context, runNext func(context.Context) (*threatreview.Task, error)) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		threatreviewapi.RunWorkers(ctx, 1, func(finishCtx context.Context) (*threatreview.Task, time.Duration, error) {
			task, err := runNext(finishCtx)
			return task, 0, err
		}, nil)
	}()
	return done
}
