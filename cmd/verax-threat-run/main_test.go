package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"veraxcore/internal/demofixture"
	"veraxcore/internal/replay"
	"veraxcore/internal/threatreport"
	"veraxcore/internal/threatrun"
)

const (
	modelFile  = "../../configs/p5-demo-threat-model.json"
	rulesFile  = "../../configs/p5-rules.json"
	debugScene = "debug-content-exposure"
	tcpScene   = "unexpected-tcp-port-open"
)

func TestListRecentTasks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p5.sqlite")
	store, err := threatrun.OpenStore(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	args := []string{"-mode", "list", "-db", path}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), args, &stdout, &stderr); code != 0 || strings.TrimSpace(stdout.String()) != "[]" || stderr.Len() != 0 {
		t.Fatalf("empty list exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}

	started := time.Date(2026, time.November, 26, 8, 0, 0, 0, time.UTC)
	plan := threatrun.Plan{
		Scenario: threatrun.Scenario{Scenario: threatreport.Scenario{ID: "archived-demo"}},
		Rule:     threatrun.Rule{ID: "archived-rule"},
		Steps:    []threatrun.Step{{ID: "archived-step"}},
	}
	for _, record := range []threatrun.RunSummary{
		{ID: "p5-tie-a", StartedAt: started.Add(990 * time.Millisecond), Status: threatrun.RunPartial, Outcome: "INSUFFICIENT_EVIDENCE"},
		{ID: "p5-old", StartedAt: started, Status: threatrun.RunRunning},
		{ID: "p5-tie-z", StartedAt: started.Add(990 * time.Millisecond), Status: threatrun.RunFailed, Outcome: "INSUFFICIENT_EVIDENCE"},
		{ID: "p5-middle", StartedAt: started.Add(900 * time.Millisecond), Status: threatrun.RunRunning},
	} {
		if err := store.Start(t.Context(), threatrun.RunRecord{ID: record.ID, Plan: plan, StartedAt: record.StartedAt}); err != nil {
			t.Fatal(err)
		}
		if record.Status != threatrun.RunRunning {
			decision := threatrun.Decision{RuleID: plan.Rule.ID, Outcome: record.Outcome}
			if err := store.Finish(t.Context(), record.ID, started.Add(time.Second), record.Status, decision, "archive incomplete"); err != nil {
				t.Fatal(err)
			}
		}
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := run(t.Context(), append(slices.Clone(args), "-limit", "3"), &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("list exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	var records []threatrun.RunSummary
	if err := json.Unmarshal(stdout.Bytes(), &records); err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 || records[0].ID != "p5-tie-z" || records[1].ID != "p5-tie-a" || records[2].ID != "p5-middle" {
		t.Fatalf("unexpected order or limit: %+v", records)
	}
	if records[0].ScenarioID != "archived-demo" || records[0].RuleID != "archived-rule" ||
		records[0].Status != threatrun.RunFailed || records[0].Outcome != "INSUFFICIENT_EVIDENCE" || records[0].FinishedAt.IsZero() ||
		records[2].Status != threatrun.RunRunning || records[2].Outcome != "" || !records[2].FinishedAt.IsZero() {
		t.Fatalf("unexpected history summaries: %+v", records)
	}
	stdout.Reset()
	if code := run(t.Context(), append(slices.Clone(args), "-limit", "101"), &stdout, &stderr); code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("invalid limit exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("listing tasks modified the database")
	}
}

func TestPlanAndRejectionHaveNoRunSideEffects(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, "uncreated", "p5.sqlite")
	archives := filepath.Join(root, "captures")
	args := []string{"-model", modelFile, "-rules", rulesFile, "-db", db, "-archives", archives, "-scenario", debugScene}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), append(args, "-mode", "plan"), &stdout, &stderr); code != 0 || !json.Valid(stdout.Bytes()) {
		t.Fatalf("plan exit %d, output %q, error %q", code, stdout.String(), stderr.String())
	}
	model, err := os.ReadFile(modelFile)
	if err != nil {
		t.Fatal(err)
	}
	var broken struct {
		Asset     json.RawMessage              `json:"asset"`
		Entries   json.RawMessage              `json:"entries"`
		Scenarios []map[string]json.RawMessage `json:"scenarios"`
	}
	if err := json.Unmarshal(model, &broken); err != nil {
		t.Fatal(err)
	}
	for _, scenario := range broken.Scenarios {
		if string(scenario["id"]) == `"`+debugScene+`"` {
			delete(scenario, "candidate_rule_ids")
		}
	}
	brokenModel, err := json.Marshal(broken)
	if err != nil {
		t.Fatal(err)
	}
	brokenPath := filepath.Join(root, "model.json")
	if err := os.WriteFile(brokenPath, brokenModel, 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if code := run(t.Context(), append(args, "-mode", "execute", "-model", brokenPath), &stdout, &stderr); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "no associated candidate rules") {
		t.Fatalf("rejected run exit %d, output %q, error %q", code, stdout.String(), stderr.String())
	}
	for _, path := range []string{filepath.Dir(db), archives} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s was touched before execution: %v", path, err)
		}
	}
}

func TestRunSelectedStepsAndRetainFailedCapture(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, "p5.sqlite")
	args := []string{"-model", modelFile, "-rules", rulesFile, "-db", db, "-archives", filepath.Join(root, "evidence")}
	cases := []struct {
		name, scene, fault, outcome string
		status                      threatrun.RunStatus
		exit                        int
		sources, files              []string
	}{
		{"debug", debugScene, "", "CONFIRMED", threatrun.RunCompleted, 0,
			[]string{"http", "http_wire"}, []string{"fixture.json", "http.json", "http_wire.json", "replay.input.json"}},
		{"tcp", tcpScene, "", "non_compliant", threatrun.RunCompleted, 0,
			[]string{"tcp_listener"}, []string{"fixture.json", "tcp_listener.json"}},
		{"debug failed collection", debugScene, "http_wire", "INSUFFICIENT_EVIDENCE", threatrun.RunPartial, 1,
			[]string{"http", "http_wire"}, []string{"fixture.json", "http.json", "http_wire.json", "replay.input.json"}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			runArgs := append(slices.Clone(args), "-mode", "execute", "-scenario", test.scene, "-fault", test.fault)
			if code := run(t.Context(), runArgs, &stdout, &stderr); code != test.exit {
				t.Fatalf("exit %d, expected %d, stderr %q", code, test.exit, stderr.String())
			}
			var record threatrun.RunRecord
			if err := json.Unmarshal(stdout.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record.Status != test.status || record.Decision == nil || record.Decision.Outcome != test.outcome ||
				record.Endpoint.Host != "127.0.0.1" || record.Endpoint.Port == 3306 || record.Endpoint.Port == 0 ||
				len(record.Steps) != len(test.sources) {
				t.Fatalf("unexpected run: %+v", record)
			}
			provenance := threatrun.Provenance{Environment: "local_demo", EvidenceOrigin: "captured", FaultMode: test.fault}
			if record.Decision.Provenance == nil || *record.Decision.Provenance != provenance {
				t.Fatalf("unexpected persisted provenance: %+v", record.Decision.Provenance)
			}
			entries, err := os.ReadDir(filepath.Join(root, "evidence", record.ID))
			if err != nil {
				t.Fatal(err)
			}
			var files []string
			for _, entry := range entries {
				files = append(files, entry.Name())
			}
			if !slices.Equal(files, test.files) {
				t.Fatalf("batch originals: got %v, want %v", files, test.files)
			}
			for i, step := range record.Steps {
				if step.Source != test.sources[i] || step.Source != record.Plan.Steps[i].Source ||
					step.ID != record.Plan.Steps[i].ID || step.Position != i+1 || len(step.Evidence) != 1 {
					t.Fatalf("unexpected attempted step: %+v", step)
				}
				verifyOriginal(t, step, step.Source == test.fault)
			}
			if test.scene == debugScene {
				verifyHTTPReplay(t, *record.Decision, test.fault != "")
			}
			var report bytes.Buffer
			if code := run(context.Background(), []string{"-mode", "report", "-db", db, "-task", record.ID}, &report, &stderr); code != 0 || !bytes.Equal(report.Bytes(), stdout.Bytes()) {
				t.Fatalf("SQLite report differs from execution output, exit %d, stderr %q", code, stderr.String())
			}
			verifyRecomputed(t, db, record, provenance)
		})
	}
}

func verifyOriginal(t *testing.T, step threatrun.StepRecord, failed bool) {
	t.Helper()
	want := threatrun.StepSuccess
	if failed {
		want = threatrun.StepFailed
	}
	if step.Status != want || (step.Error != "") != failed {
		t.Fatalf("unexpected step state: %+v", step)
	}
	ref := step.Evidence[0]
	raw := verifyHash(t, ref.Path, ref.SHA256)
	if step.Source == threatrun.SourceTCP {
		if ref.Pointer != "#/observation" || !bytes.Contains(raw, []byte(`"state": "open"`)) {
			t.Fatalf("TCP raw observation or pointer missing: %s %s", ref.Pointer, raw)
		}
		return
	}
	var capture struct {
		HTTP replay.HTTPArchive `json:"http"`
		Wire []byte             `json:"wire_base64"`
	}
	if err := json.Unmarshal(raw, &capture); err != nil {
		t.Fatal(err)
	}
	if ref.Pointer != "#/http" || capture.HTTP.StatusCode != 200 || !capture.HTTP.BodyComplete ||
		capture.HTTP.Body == nil || !strings.Contains(*capture.HTTP.Body, demofixture.DebugMarker) {
		t.Fatalf("missing original debug response: %s", raw)
	}
	if step.Source == threatrun.SourceHTTPWire && !bytes.Contains(capture.Wire, []byte(demofixture.DebugMarker)) {
		t.Fatalf("raw wire response missing fixed marker: %q", capture.Wire)
	}
}

func verifyHTTPReplay(t *testing.T, decision threatrun.Decision, failed bool) {
	t.Helper()
	var verdict threatreport.Verdict
	if err := json.Unmarshal(decision.Details, &verdict); err != nil {
		t.Fatal(err)
	}
	if len(verdict.Evidence) == 0 {
		t.Fatal("HTTP verdict has no admitted evidence")
	}
	ref := verdict.Evidence[0].Archive
	raw := verifyHash(t, ref.Path, ref.SHA256)
	synthetic, records, err := replay.ReadInput(bytes.NewReader(raw))
	if err != nil || synthetic != failed || verdict.Synthetic != failed {
		t.Fatalf("invalid demo replay provenance: archive synthetic=%t, verdict synthetic=%t, err=%v", synthetic, verdict.Synthetic, err)
	}
	replayed := replay.EvaluateDemoHTTP(synthetic, records)
	if replayed.Outcome != decision.Outcome || len(replayed.Excluded) != len(verdict.Excluded) {
		t.Fatalf("replayed decision differs: %+v", replayed)
	}
	if failed && (len(verdict.Excluded) != 1 || verdict.Excluded[0].ReasonCode != "http_execution_incomplete" ||
		verdict.Excluded[0].RecordPointer != "#/records/1" || len(verdict.Evidence) != 1) {
		t.Fatalf("failure exclusion or retained independent evidence missing: %+v", verdict)
	}
}

func verifyRecomputed(t *testing.T, db string, record threatrun.RunRecord, provenance threatrun.Provenance) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	args := []string{"-mode", "replay", "-db", db, "-task", record.ID}
	if code := run(t.Context(), args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("offline replay exit %d, stderr %q", code, stderr.String())
	}
	var result threatrun.ReplayedRun
	if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Mode != "recomputed" || result.TaskID != record.ID || result.RecordedRunStatus != record.Status ||
		result.Provenance != provenance || !result.MatchesStored || result.StoredOutcome != record.Decision.Outcome ||
		result.Decision.Outcome != record.Decision.Outcome || result.Decision.ReasonCode != record.Decision.ReasonCode {
		t.Fatalf("unexpected offline result: %+v", result)
	}
	var want []threatrun.EvidenceRef
	for _, step := range record.Steps {
		want = append(want, step.Evidence...)
	}
	if !slices.Equal(result.VerifiedOriginals, want) {
		t.Fatalf("verified originals: got %+v want %+v", result.VerifiedOriginals, want)
	}
	if record.Plan.Scenario.ID != debugScene {
		return
	}
	var verdict threatreport.Verdict
	if err := json.Unmarshal(result.Decision.Details, &verdict); err != nil {
		t.Fatal(err)
	}
	for _, entry := range verdict.Evidence {
		if !slices.Contains(want, threatrun.EvidenceRef{Path: entry.Archive.Path, SHA256: entry.Archive.SHA256, Pointer: entry.RawRef, EvidenceID: entry.EvidenceID}) {
			t.Fatalf("recomputed evidence does not point to a verified original: %+v", entry)
		}
	}
	for _, entry := range verdict.Excluded {
		if entry.RecordPointer != "#" || !slices.Contains(want, threatrun.EvidenceRef{Path: entry.Archive.Path, SHA256: entry.Archive.SHA256, Pointer: entry.RawRef, EvidenceID: entry.EvidenceID}) {
			t.Fatalf("recomputed exclusion does not point to a verified original: %+v", entry)
		}
	}
	if provenance.FaultMode != "" {
		return
	}
	recorded := *record.Decision
	recorded.Outcome = "CONFLICT"
	record.Decision = &recorded
	independent, err := threatrun.Recompute(record)
	if err != nil || independent.MatchesStored || independent.StoredOutcome != "CONFLICT" || independent.Decision.Outcome != "CONFIRMED" {
		t.Fatalf("replay must not reuse a stored verdict: %+v, err %v", independent, err)
	}
	// JSON whitespace changes no observation, but it invalidates the original's digest.
	ref := want[1]
	raw := verifyHash(t, ref.Path, ref.SHA256)
	if err := os.WriteFile(ref.Path, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), args, &stdout, &stderr); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "SHA-256 mismatch") {
		t.Fatalf("changed evidence: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	if err := os.Remove(ref.Path); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run(t.Context(), args, &stdout, &stderr); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "original evidence unavailable") {
		t.Fatalf("missing evidence: exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
	stderr.Reset()
	if code := run(t.Context(), []string{"-mode", "report", "-db", db, "-task", record.ID}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("missing evidence must not hide the stored report: exit %d, stderr %q", code, stderr.String())
	}
}

func verifyHash(t *testing.T, path, sha256Hex string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if actual := fmt.Sprintf("%x", sha256.Sum256(raw)); actual != sha256Hex {
		t.Fatalf("SHA-256 for %s: got %s, want %s", path, actual, sha256Hex)
	}
	return raw
}
