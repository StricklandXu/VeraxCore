package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

func TestReviewCLI(t *testing.T) {
	root := t.TempDir()
	p5 := filepath.Join(root, "p5.sqlite")
	p6 := filepath.Join(root, "p6.sqlite")
	source, err := threatrun.OpenStore(t.Context(), p5)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	plan, err := threatrun.BuildPlan(modelFile, rulesFile, debugScene)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	for _, id := range []string{"p5-running", "p5-finished"} {
		if err := source.Start(t.Context(), threatrun.RunRecord{ID: id, Plan: plan, StartedAt: started}); err != nil {
			t.Fatal(err)
		}
	}
	decision := threatrun.Decision{RuleID: plan.Rule.ID, Outcome: "INSUFFICIENT_EVIDENCE"}
	if err := source.Finish(t.Context(), "p5-finished", started.Add(time.Second), threatrun.RunFailed, decision, "no observations"); err != nil {
		t.Fatal(err)
	}
	if err := source.Close(); err != nil {
		t.Fatal(err)
	}
	sourceBefore, err := os.ReadFile(p5)
	if err != nil {
		t.Fatal(err)
	}

	invoke := func(path string, exit int, args ...string) (string, string) {
		t.Helper()
		var stdout, stderr bytes.Buffer
		args = append([]string{"-review-db", path}, args...)
		if code := run(t.Context(), args, &stdout, &stderr); code != exit {
			t.Fatalf("%v exit %d, wanted %d, stdout %q, stderr %q", args, code, exit, stdout.String(), stderr.String())
		}
		return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String())
	}
	readTask := func(raw string) threatreview.Task {
		t.Helper()
		var task threatreview.Task
		if err := json.Unmarshal([]byte(raw), &task); err != nil {
			t.Fatalf("read task from %q: %v", raw, err)
		}
		return task
	}

	for _, id := range []string{"p5-missing", "p5-running"} {
		out, diagnostic := invoke(p6, 1, "-mode", "submit", "-db", p5, "-task", id)
		if out != "" || !strings.Contains(diagnostic, id) {
			t.Fatalf("rejected submit stdout %q, stderr %q", out, diagnostic)
		}
	}
	out, diagnostic := invoke(p5, 1, "-mode", "submit", "-db", p5, "-task", "p5-finished")
	if out != "" || diagnostic == "" {
		t.Fatalf("P5 path used as queue stdout %q, stderr %q", out, diagnostic)
	}
	out, diagnostic = invoke(p6, 0, "-mode", "run-next")
	if out != "null" || diagnostic != "" {
		t.Fatalf("empty queue stdout %q, stderr %q", out, diagnostic)
	}

	submit := func() threatreview.Task {
		t.Helper()
		out, diagnostic := invoke(p6, 0, "-mode", "submit", "-db", p5, "-task", "p5-finished")
		task := readTask(out)
		if diagnostic != "" || task.ID == "" || task.SourceTaskID != "p5-finished" || task.Status != threatreview.Queued {
			t.Fatalf("submit stdout %q, stderr %q", out, diagnostic)
		}
		return task
	}
	first := submit()
	out, diagnostic = invoke(p6, 0, "-mode", "status", "-task", first.ID)
	if report := readTask(out); diagnostic != "" || report.ID != first.ID || report.Status != threatreview.Queued {
		t.Fatalf("queued status stdout %q, stderr %q", out, diagnostic)
	}

	out, diagnostic = invoke(p6, 0, "-mode", "cancel", "-task", first.ID)
	if report := readTask(out); diagnostic != "" || report.ID != first.ID || report.Status != threatreview.Canceled {
		t.Fatalf("cancel stdout %q, stderr %q", out, diagnostic)
	}
	second := submit()
	if first.ID == second.ID {
		t.Fatal("submitting the same source reused the canceled review ID")
	}
	out, diagnostic = invoke(p6, 1, "-mode", "run-next")
	failed := readTask(out)
	if failed.ID != second.ID || failed.Status != threatreview.Failed || failed.Result != nil ||
		!strings.Contains(failed.Error, "no archived step observations") || !strings.Contains(diagnostic, failed.Error) {
		t.Fatalf("failed run stdout %q, stderr %q", out, diagnostic)
	}
	statusOut, statusErr := invoke(p6, 0, "-mode", "status", "-task", second.ID)
	if statusOut != out || statusErr != "" {
		t.Fatalf("status did not preserve failure, stdout %q, stderr %q", statusOut, statusErr)
	}
	sourceAfter, err := os.ReadFile(p5)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sourceBefore, sourceAfter) {
		t.Fatal("review CLI modified the P5 database")
	}
}
