package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatreviewapi"
)

const reviewCollection = "/api/reviews"

type httpTrial struct {
	BatchNS              time.Duration               `json:"batch_ns"`
	Rows                 []httpTrialRow              `json:"rows"`
	Errors               []string                    `json:"errors"`
	Persisted            map[threatreview.Status]int `json:"persisted"`
	DuplicateTerminals   int                         `json:"duplicate_terminals"`
	DuplicateAcceptedIDs int                         `json:"duplicate_accepted_ids"`
	UnexpectedIDs        int                         `json:"unexpected_ids"`
}

type httpTrialRow struct {
	Input         sample              `json:"input"`
	SubmitStatus  int                 `json:"submit_status"`
	StatusHTTP    int                 `json:"status_http"`
	ReviewID      string              `json:"review_id,omitempty"`
	Status        threatreview.Status `json:"status,omitempty"`
	Outcome       string              `json:"outcome,omitempty"`
	SubmitNS      *time.Duration      `json:"submit_ns,omitempty"`
	QueueNS       *time.Duration      `json:"queue_ns,omitempty"`
	RecomputeNS   *time.Duration      `json:"recompute_ns,omitempty"`
	TerminalNS    *time.Duration      `json:"terminal_ns,omitempty"`
	TimedOut      bool                `json:"timed_out"`
	Differences   []string            `json:"differences"`
	HTTPResult    json.RawMessage     `json:"http_result,omitempty"`
	submitStarted time.Time
	statusURL     string
}

type terminalEvent struct {
	at        time.Time
	recompute time.Duration
}

type trialReviewStatus struct {
	ID           string              `json:"task_id"`
	SourceTaskID string              `json:"source_task_id"`
	Status       threatreview.Status `json:"status"`
	QueuedAt     time.Time           `json:"queued_at"`
	StartedAt    time.Time           `json:"started_at"`
	FinishedAt   time.Time           `json:"finished_at"`
	Result       json.RawMessage     `json:"result"`
}

func runHTTPTrial(ctx context.Context, samples []sample, expected []observation, queuePath string, clients, workers int) (trial httpTrial) {
	trial = httpTrial{
		Rows: make([]httpTrialRow, len(samples)), Errors: []string{},
		Persisted: make(map[threatreview.Status]int),
	}
	for i, item := range samples {
		trial.Rows[i] = httpTrialRow{Input: item, Differences: []string{}}
	}
	if clients < 1 || workers < 1 || len(samples) == 0 || len(expected) != len(samples) {
		trial.Errors = append(trial.Errors, "HTTP trial requires positive client and worker counts and a sequential result for each sample")
		return trial
	}
	if _, err := os.Lstat(queuePath); !errors.Is(err, os.ErrNotExist) {
		trial.Errors = append(trial.Errors, fmt.Sprintf("HTTP trial requires a new queue at %q (stat: %v)", queuePath, err))
		return trial
	}
	queue, err := threatreview.OpenStore(ctx, queuePath)
	if err != nil {
		trial.Errors = append(trial.Errors, err.Error())
		return trial
	}
	defer func() {
		if err := queue.Close(); err != nil {
			trial.Errors = append(trial.Errors, "close queue: "+err.Error())
		}
	}()

	mux := http.NewServeMux()
	// Status URLs returned by either source handler resolve directly on the
	// listener. A status lookup is keyed only by review ID in the shared queue.
	mux.Handle(reviewCollection+"/", threatreviewapi.NewHandler(queue, samples[0].Database))
	prefixes := make(map[string]string)
	for _, item := range samples {
		if _, seen := prefixes[item.Database]; !seen {
			prefix := fmt.Sprintf("/source/%d", len(prefixes))
			prefixes[item.Database] = prefix
			mux.Handle(prefix+"/", http.StripPrefix(prefix, threatreviewapi.NewHandler(queue, item.Database)))
		}
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		trial.Errors = append(trial.Errors, err.Error())
		return trial
	}
	server := &http.Server{
		Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second,
	}
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Serve(listener) }()
	transport := &http.Transport{MaxIdleConnsPerHost: clients, MaxConnsPerHost: clients}
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	defer func() {
		transport.CloseIdleConnections()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), server.WriteTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			trial.Errors = append(trial.Errors, "shutdown HTTP listener: "+errors.Join(err, server.Close()).Error())
		}
		if err := <-serverDone; err != nil && !errors.Is(err, http.ErrServerClosed) {
			trial.Errors = append(trial.Errors, "serve HTTP: "+err.Error())
		}
	}()

	var mutex sync.Mutex
	events := make(map[string][]terminalEvent)
	changed := make(chan struct{}, 1)
	var workerErrors []string
	workerCtx, stopWorkers := context.WithCancel(ctx)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		threatreviewapi.RunWorkers(workerCtx, workers, queue.RunNextTimed, func(task *threatreview.Task, elapsed time.Duration, err error) {
			now := time.Now()
			mutex.Lock()
			defer mutex.Unlock()
			if err != nil {
				workerErrors = append(workerErrors, "worker: "+err.Error())
				return
			}
			if task == nil {
				return
			}
			if !terminal(task.Status) {
				workerErrors = append(workerErrors, fmt.Sprintf("worker returned nonterminal review %q in state %s", task.ID, task.Status))
				return
			}
			events[task.ID] = append(events[task.ID], terminalEvent{now, elapsed})
			select {
			case changed <- struct{}{}:
			default:
			}
		})
	}()
	base := "http://" + listener.Addr().String()
	start := make(chan struct{})
	jobs := make(chan int, len(samples))
	for i := range samples {
		jobs <- i
	}
	close(jobs)
	var ready, submitters sync.WaitGroup
	ready.Add(clients)
	for range clients {
		submitters.Go(func() {
			ready.Done()
			<-start
			for i := range jobs {
				row := &trial.Rows[i]
				row.submit(ctx, client, base, prefixes[row.Input.Database])
			}
		})
	}
	ready.Wait()
	batchStart := time.Now()
	close(start)
	submitters.Wait()
	submitEnd := time.Now()
	accepted := make(map[string]bool)
	for _, row := range trial.Rows {
		if row.ReviewID != "" {
			if accepted[row.ReviewID] {
				trial.DuplicateAcceptedIDs++
			}
			accepted[row.ReviewID] = true
		}
	}
	batchEnd, observeErr := waitForTerminals(ctx, &mutex, events, changed, accepted, submitEnd)
	trial.BatchNS = batchEnd.Sub(batchStart)
	if observeErr != nil {
		trial.Errors = append(trial.Errors, "await terminal reviews: "+observeErr.Error())
	}
	stopWorkers()
	<-workerDone
	trial.Errors = append(trial.Errors, workerErrors...)

	// Read final status and inventory after timing. After a timeout, preserve the
	// states that survived the graceful worker stop as well as the timed results.
	verifyCtx, cancelVerify := context.WithTimeout(context.Background(), server.WriteTimeout)
	defer cancelVerify()
	persisted, err := listPersisted(verifyCtx, queue)
	if err != nil {
		trial.Errors = append(trial.Errors, err.Error())
	}
	unexpected := make(map[string]bool)
	for id, task := range persisted {
		trial.Persisted[task.Status]++
		if !accepted[id] {
			unexpected[id] = true
		}
	}
	for id, observed := range events {
		trial.DuplicateTerminals += len(observed) - 1
		if !accepted[id] {
			unexpected[id] = true
		}
	}
	trial.UnexpectedIDs = len(unexpected)
	for i := range trial.Rows {
		row := &trial.Rows[i]
		if row.ReviewID == "" {
			continue
		}
		if observed := events[row.ReviewID]; len(observed) > 0 && !observed[0].at.After(batchEnd) {
			row.RecomputeNS = &observed[0].recompute
			elapsed := observed[0].at.Sub(row.submitStarted)
			row.TerminalNS = &elapsed
		} else {
			row.TimedOut = errors.Is(observeErr, context.DeadlineExceeded)
			row.Differences = append(row.Differences, "no worker terminal event in the timed batch")
		}
		task, saved := persisted[row.ReviewID]
		if saved {
			row.Status = task.Status
			if !task.StartedAt.IsZero() && !task.StartedAt.After(batchEnd) {
				queueNS := task.StartedAt.Sub(task.QueuedAt)
				row.QueueNS = &queueNS
			}
			if task.Result != nil {
				row.Outcome = task.Result.Decision.Outcome
			}
			row.Differences = append(row.Differences, compareCase(row.Input, expected[i], observation{Review: &task})...)
			sourcePath, err := filepath.Abs(row.Input.Database)
			if err != nil || task.SourceDatabase != sourcePath {
				row.Differences = append(row.Differences, "persisted source database differs from the submitted sample")
			}
		} else {
			row.Differences = append(row.Differences, "accepted review missing from queue inventory")
		}
		row.checkHTTPStatus(verifyCtx, client, task, expected[i])
	}
	return trial
}

func (row *httpTrialRow) submit(ctx context.Context, client *http.Client, base, prefix string) {
	raw, err := json.Marshal(struct {
		SourceID string `json:"source_task_id"`
	}{row.Input.TaskID})
	if err != nil {
		row.Differences = append(row.Differences, "encode submission: "+err.Error())
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+prefix+reviewCollection, bytes.NewReader(raw))
	if err != nil {
		row.Differences = append(row.Differences, "create submission: "+err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	row.submitStarted = time.Now()
	response, err := client.Do(req)
	if err != nil {
		row.TimedOut = errors.Is(err, context.DeadlineExceeded)
		row.Differences = append(row.Differences, "POST review: "+err.Error())
		return
	}
	defer response.Body.Close()
	row.SubmitStatus = response.StatusCode
	if response.StatusCode == http.StatusAccepted {
		elapsed := time.Since(row.submitStarted)
		row.SubmitNS = &elapsed
	}
	body, err := io.ReadAll(response.Body)
	if err != nil {
		row.TimedOut = errors.Is(err, context.DeadlineExceeded)
		row.Differences = append(row.Differences, "read POST response: "+err.Error())
		return
	}
	if response.StatusCode != http.StatusAccepted {
		row.Differences = append(row.Differences, fmt.Sprintf("POST returned HTTP %d: %s", response.StatusCode, body))
		return
	}
	var ack struct {
		ID        string              `json:"task_id"`
		Status    threatreview.Status `json:"status"`
		StatusURL string              `json:"status_url"`
	}
	if err := json.Unmarshal(body, &ack); err != nil {
		row.Differences = append(row.Differences, fmt.Sprintf("read HTTP 202 acknowledgment: %v (%s)", err, body))
		return
	}
	if ack.ID == "" {
		row.Differences = append(row.Differences, "HTTP 202 acknowledgment lacks a review ID")
		return
	}
	row.ReviewID = ack.ID
	target := reviewCollection + "/" + url.PathEscape(ack.ID)
	row.statusURL = base + target
	if ack.StatusURL != target || response.Header.Get("Location") != target || ack.Status != threatreview.Queued {
		row.Differences = append(row.Differences, fmt.Sprintf("HTTP 202 acknowledgment did not match its review ID: %s", body))
	}
}

func waitForTerminals(ctx context.Context, mutex *sync.Mutex, events map[string][]terminalEvent, changed <-chan struct{}, accepted map[string]bool, batchEnd time.Time) (time.Time, error) {
	deadline, hasDeadline := ctx.Deadline()
	for {
		var observed int
		end := batchEnd
		mutex.Lock()
		for id := range accepted {
			if records := events[id]; len(records) > 0 && (!hasDeadline || !records[0].at.After(deadline)) {
				observed++
				if records[0].at.After(end) {
					end = records[0].at
				}
			}
		}
		mutex.Unlock()
		if observed == len(accepted) {
			return end, nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			if hasDeadline && errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return deadline, ctx.Err()
			}
			return time.Now(), ctx.Err()
		}
	}
}

func terminal(status threatreview.Status) bool {
	return status == threatreview.Completed || status == threatreview.Failed || status == threatreview.Canceled
}

func listPersisted(ctx context.Context, queue *threatreview.Store) (map[string]threatreview.Task, error) {
	result := make(map[string]threatreview.Task)
	for offset := 0; ; offset += threatreview.MaxHistoryLimit {
		tasks, more, err := queue.ListHistory(ctx, offset, threatreview.MaxHistoryLimit)
		if err != nil {
			return result, err
		}
		for _, task := range tasks {
			result[task.ID] = task
		}
		if !more {
			return result, nil
		}
	}
}

func (row *httpTrialRow) checkHTTPStatus(ctx context.Context, client *http.Client, task threatreview.Task, expected observation) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, row.statusURL, nil)
	if err != nil {
		row.Differences = append(row.Differences, "create status request: "+err.Error())
		return
	}
	response, err := client.Do(req)
	if err != nil {
		row.Differences = append(row.Differences, "GET status: "+err.Error())
		return
	}
	defer response.Body.Close()
	row.StatusHTTP = response.StatusCode
	body, err := io.ReadAll(response.Body)
	if err != nil {
		row.Differences = append(row.Differences, "read GET response: "+err.Error())
		return
	}
	if response.StatusCode != http.StatusOK {
		row.Differences = append(row.Differences, fmt.Sprintf("GET returned HTTP %d: %s", response.StatusCode, body))
		return
	}
	var view trialReviewStatus
	if err := json.Unmarshal(body, &view); err != nil {
		row.Differences = append(row.Differences, fmt.Sprintf("decode HTTP status: %v (%s)", err, body))
		return
	}
	row.HTTPResult = view.Result
	if view.ID != row.ReviewID || view.SourceTaskID != row.Input.TaskID || view.Status != task.Status ||
		!view.QueuedAt.Equal(task.QueuedAt) || !view.StartedAt.Equal(task.StartedAt) || !view.FinishedAt.Equal(task.FinishedAt) {
		row.Differences = append(row.Differences, "HTTP status identity, state or timestamps differ from persisted review")
	}
	if expected.Result == nil || len(view.Result) == 0 {
		row.Differences = append(row.Differences, "HTTP or sequential review result missing")
		return
	}
	baseline, err := threatreviewapi.ResultView(expected.Result)
	if err != nil {
		row.Differences = append(row.Differences, "project sequential result for HTTP: "+err.Error())
		return
	}
	var seen any
	decoder := json.NewDecoder(bytes.NewReader(view.Result))
	decoder.UseNumber()
	if err := decoder.Decode(&seen); err != nil {
		row.Differences = append(row.Differences, "decode HTTP review result: "+err.Error())
		return
	}
	for _, pointer := range diffValue("", baseline, seen) {
		row.Differences = append(row.Differences, "HTTP result differs at JSON Pointer "+pointer)
	}
}
