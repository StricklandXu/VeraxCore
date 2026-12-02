package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"veraxcore/internal/threatreview"
)

type experimentGroup struct {
	Name    string `json:"name"`
	Clients int    `json:"clients"`
	Workers int    `json:"workers"`
}

var sequentialGroup = experimentGroup{Name: "sequential"}

type experimentEnvironment struct {
	GoVersion    string                      `json:"go_version"`
	GOOS         string                      `json:"goos"`
	GOARCH       string                      `json:"goarch"`
	LogicalCPUs  int                         `json:"logical_cpus"`
	GOMAXPROCS   int                         `json:"gomaxprocs"`
	SQLiteModule string                      `json:"sqlite_module"`
	SQLite       threatreview.SQLiteSettings `json:"sqlite"`
}

type experimentReport struct {
	Environment    experimentEnvironment `json:"environment"`
	Inputs         []sample              `json:"inputs"`
	BatchSize      int                   `json:"batch_size"`
	CopiesPerInput int                   `json:"copies_per_input"`
	Repetitions    int                   `json:"repetitions"`
	TrialTimeoutNS time.Duration         `json:"trial_timeout_ns"`
	Before         []fileDigest          `json:"sha256_before"`
	After          []fileDigest          `json:"sha256_after"`
	InputIntegrity bool                  `json:"input_integrity"`
	Warmup         *experimentRound      `json:"warmup,omitempty"`
	Rounds         []experimentRound     `json:"rounds"`
	Summaries      []experimentSummary   `json:"summaries"`
	Errors         []string              `json:"errors"`
	Accepted       bool                  `json:"accepted"`
}

type experimentRound struct {
	Number     int                  `json:"number"`
	Sequential experimentSequential `json:"sequential"`
	HTTP       []experimentHTTPRun  `json:"http"`
}

type experimentSequential struct {
	BatchNS     time.Duration `json:"batch_ns"`
	Rows        []observation `json:"rows"`
	Differences [][]string    `json:"differences"`
}

type experimentHTTPRun struct {
	Group experimentGroup `json:"group"`
	httpTrial
}

func experimentGroups(clientList, workerList string) ([]experimentGroup, error) {
	clients, err := concurrencyCounts(clientList)
	if err != nil {
		return nil, fmt.Errorf("-clients: %w", err)
	}
	workers, err := concurrencyCounts(workerList)
	if err != nil {
		return nil, fmt.Errorf("-workers: %w", err)
	}
	var groups []experimentGroup
	for _, clientCount := range clients {
		groups = append(groups, httpGroup(clientCount, 1))
	}
	for _, workerCount := range workers {
		if workerCount != 1 {
			groups = append(groups, httpGroup(slices.Max(clients), workerCount))
		}
	}
	return groups, nil
}

func concurrencyCounts(list string) ([]int, error) {
	var counts []int
	for part := range strings.SplitSeq(list, ",") {
		count, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || count < 1 || slices.Contains(counts, count) {
			return nil, fmt.Errorf("expected distinct positive counts, got %q", list)
		}
		counts = append(counts, count)
	}
	return counts, nil
}

func httpGroup(clients, workers int) experimentGroup {
	return experimentGroup{Name: fmt.Sprintf("http-%dc-%dw", clients, workers), Clients: clients, Workers: workers}
}

func runExperiment(ctx context.Context, inputs []sample, groups []experimentGroup, batch, repetitions int, timeout time.Duration) experimentReport {
	result := experimentReport{
		Environment: experimentEnvironment{
			GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
			LogicalCPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0),
		},
		Inputs: inputs, BatchSize: batch, CopiesPerInput: batch / len(inputs), Repetitions: repetitions,
		TrialTimeoutNS: timeout, Rounds: []experimentRound{}, Errors: []string{},
	}
	if build, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range build.Deps {
			if dep.Path == "modernc.org/sqlite" {
				result.Environment.SQLiteModule = dep.Path + "@" + dep.Version
				break
			}
		}
	}
	paths, before, err := inventory(ctx, inputs)
	result.Before = before
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		return result
	}
	workspace, err := os.MkdirTemp("", "verax-p7-http-")
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		return result
	}

	settings, err := readQueueSettings(ctx, filepath.Join(workspace, "settings.sqlite"))
	result.Environment.SQLite = settings
	if err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("read queue SQLite settings: %v", err))
	}
	samples := make([]sample, batch)
	for i := range samples {
		samples[i] = inputs[i%len(inputs)]
	}
	if ctx.Err() == nil {
		warmup := runExperimentRound(ctx, samples, groups, workspace, 0, timeout)
		result.Warmup = &warmup
	}
	for number := 1; number <= repetitions && ctx.Err() == nil; number++ {
		result.Rounds = append(result.Rounds, runExperimentRound(ctx, samples, groups, workspace, number, timeout))
	}
	if err := ctx.Err(); err != nil {
		result.Errors = append(result.Errors, err.Error())
	}
	if err := os.RemoveAll(workspace); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("remove experiment queue databases: %v", err))
	}
	result.After, err = hashFiles(paths)
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
	}
	result.InputIntegrity = err == nil && slices.Equal(result.Before, result.After)
	for i, after := range result.After {
		if after != result.Before[i] {
			result.Errors = append(result.Errors, fmt.Sprintf("input SHA-256 changed: %s", after.Path))
		}
	}
	result.Summaries = summarizeExperiment(result.Rounds, groups)
	result.Accepted = result.InputIntegrity && len(result.Errors) == 0 && len(result.Rounds) == repetitions &&
		result.Warmup != nil && experimentAccepted(summarizeExperiment([]experimentRound{*result.Warmup}, groups), 1, batch) &&
		experimentAccepted(result.Summaries, repetitions, batch)
	return result
}

func readQueueSettings(ctx context.Context, path string) (threatreview.SQLiteSettings, error) {
	store, err := threatreview.OpenStore(ctx, path)
	if err != nil {
		return threatreview.SQLiteSettings{}, err
	}
	defer store.Close()
	return store.SQLiteSettings(ctx)
}

func runExperimentRound(ctx context.Context, samples []sample, groups []experimentGroup, workspace string, number int, timeout time.Duration) experimentRound {
	sequentialCtx, cancel := context.WithTimeout(ctx, timeout)
	rows, timing := runSequential(sequentialCtx, samples)
	cancel()
	current := experimentRound{Number: number, Sequential: experimentSequential{
		BatchNS: timing.BatchNS, Rows: rows, Differences: make([][]string, len(samples)),
	}}
	for i, row := range rows {
		switch {
		case row.Error != "":
			current.Sequential.Differences[i] = []string{row.Error}
		case row.Result == nil:
			current.Sequential.Differences[i] = []string{"sequential replay returned no result"}
		case row.Result.Decision.Outcome != samples[i].Outcome || row.Result.StoredOutcome != samples[i].Outcome || !row.Result.MatchesStored:
			current.Sequential.Differences[i] = []string{fmt.Sprintf("expected stored and replay outcome %q with matches_stored, got %q, %q, %t",
				samples[i].Outcome, row.Result.StoredOutcome, row.Result.Decision.Outcome, row.Result.MatchesStored)}
		}
	}
	rotation := max(0, number-1)
	for i := range groups {
		if ctx.Err() != nil {
			break
		}
		group := groups[(rotation+i)%len(groups)]
		queue := filepath.Join(workspace, fmt.Sprintf("round-%d-%s.sqlite", number, group.Name))
		trialCtx, cancel := context.WithTimeout(ctx, timeout)
		measurement := runHTTPTrial(trialCtx, samples, rows, queue, group.Clients, group.Workers)
		cancel()
		current.HTTP = append(current.HTTP, experimentHTTPRun{Group: group, httpTrial: measurement})
	}
	return current
}
