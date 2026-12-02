package main

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

func TestHTTPTrialUsesBothSources(t *testing.T) {
	plan, err := threatrun.BuildPlan("../../configs/p5-demo-threat-model.json", "../../configs/p5-rules.json", "debug-content-exposure")
	if err != nil {
		t.Fatal(err)
	}
	var inputs []sample
	for _, fault := range []string{"", threatrun.SourceHTTPWire} {
		dir := t.TempDir()
		path := filepath.Join(dir, "p5.sqlite")
		store, err := threatrun.OpenStore(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		archived, err := threatrun.Execute(t.Context(), store, filepath.Join(dir, "originals"), plan, fault)
		if err := errors.Join(err, store.Close()); err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, sample{Database: path, TaskID: archived.ID, Outcome: archived.Decision.Outcome})
	}
	if inputs[1].Outcome != "INSUFFICIENT_EVIDENCE" {
		t.Fatalf("invalid missing-evidence fixture: %s", inputs[1].Outcome)
	}
	paths, before, err := inventory(t.Context(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	samples := append(slices.Clone(inputs), inputs...)
	expected, _ := runSequential(t.Context(), samples)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	trial := runHTTPTrial(ctx, samples, expected, filepath.Join(t.TempDir(), "queue.sqlite"), 2, 2)
	if len(trial.Errors) != 0 || trial.DuplicateTerminals != 0 || trial.DuplicateAcceptedIDs != 0 || trial.UnexpectedIDs != 0 ||
		len(trial.Persisted) != 1 || trial.Persisted[threatreview.Completed] != len(samples) {
		t.Fatalf("unexpected trial counters: errors=%v, persisted=%v, duplicate terminals=%d, duplicate IDs=%d, unexpected IDs=%d",
			trial.Errors, trial.Persisted, trial.DuplicateTerminals, trial.DuplicateAcceptedIDs, trial.UnexpectedIDs)
	}
	for i, row := range trial.Rows {
		if row.SubmitStatus != http.StatusAccepted || row.StatusHTTP != http.StatusOK || row.Status != threatreview.Completed ||
			row.Outcome != samples[i].Outcome || row.TimedOut || len(row.Differences) != 0 ||
			row.SubmitNS == nil || row.QueueNS == nil || row.RecomputeNS == nil || row.TerminalNS == nil {
			t.Fatalf("row %d did not pass: %+v", i, row)
		}
		if *row.SubmitNS <= 0 || *row.QueueNS < 0 || *row.RecomputeNS < 0 || *row.TerminalNS <= 0 || *row.TerminalNS > trial.BatchNS {
			t.Fatalf("row %d invalid timing: submit=%v queue=%v recompute=%v terminal=%v batch=%v", i,
				*row.SubmitNS, *row.QueueNS, *row.RecomputeNS, *row.TerminalNS, trial.BatchNS)
		}
	}
	after, err := hashFiles(paths)
	if err != nil || !slices.Equal(before, after) {
		t.Fatalf("archive integrity after trial: before=%v, after=%v, error=%v", before, after, err)
	}
}

func TestWaitForTerminalsRejectsFinishAfterDeadline(t *testing.T) {
	deadline := time.Now().Add(-time.Second)
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	var mutex sync.Mutex
	events := map[string][]terminalEvent{"late": {{at: deadline.Add(time.Nanosecond)}}}
	end, err := waitForTerminals(ctx, &mutex, events, nil, map[string]bool{"late": true}, deadline)
	if !errors.Is(err, context.DeadlineExceeded) || !end.Equal(deadline) {
		t.Fatalf("late terminal: end=%v error=%v", end, err)
	}
}
