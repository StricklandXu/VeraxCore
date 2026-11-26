package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"veraxcore/internal/replay"
	"veraxcore/internal/threatreport"
)

const scenarioID = "debug-content-exposure"

func TestRunReportsReplayVerdictAndArchiveReferences(t *testing.T) {
	modelPath := filepath.Join("..", "..", "configs", "demo-threat-model.json")
	input := filepath.Join("..", "..", "testdata", "replay", "confirmed.json")
	raw, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	synthetic, records, err := replay.ReadInput(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	want := replay.Evaluate(synthetic, records)
	args := []string{"-model", modelPath, "-scenario", scenarioID, "-input", input}
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit=%d stderr=%s", code, &stderr)
	}
	var report threatreport.Report
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Entry.AssetID != report.Asset.ID || report.Scenario.EntryID != report.Entry.ID ||
		report.Scenario.ID != scenarioID || report.Scenario.CheckID != want.RuleID || report.Scenario.Rationale == "" {
		t.Fatalf("unexpected model trace: %+v", report)
	}
	if len(report.Entry.Bindings) != 1 || report.Entry.Bindings[0] != (threatreport.Binding{BatchID: records[0].BatchID, Endpoint: records[0].Endpoint}) {
		t.Fatalf("unexpected archive bindings: %+v", report.Entry.Bindings)
	}
	got := report.Verdict
	if got.RuleID != want.RuleID || got.Synthetic != want.Synthetic || got.Outcome != want.Outcome ||
		got.Explanation != want.Explanation || len(got.Evidence) != len(want.Evidence) || len(got.Excluded) != 0 {
		t.Fatalf("unexpected verdict: %+v", got)
	}
	wantArchive := threatreport.ArchiveRef{Path: filepath.ToSlash(input), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	for i, evidence := range got.Evidence {
		if evidence.Evidence != want.Evidence[i] || evidence.Archive != wantArchive {
			t.Errorf("unexpected evidence[%d]: %+v", i, evidence)
		}
	}
}

func TestRunRejectsModelOrArchiveBeforeVerdict(t *testing.T) {
	modelPath := filepath.Join("..", "..", "configs", "demo-threat-model.json")
	inputPath := filepath.Join("..", "..", "testdata", "replay", "confirmed.json")
	raw, err := os.ReadFile(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	lastPath := bytes.LastIndex(raw, []byte(`"/debug"`))
	if lastPath < 0 {
		t.Fatal("archive fixture lacks the debug path")
	}
	modelRaw, err := os.ReadFile(modelPath)
	if err != nil {
		t.Fatal(err)
	}
	var model map[string]map[string]any
	if err := json.Unmarshal(modelRaw, &model); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, scenario, check, input, want string
	}{
		{"unknown scenario", "unknown-scenario", replay.DebugRuleID, "", "not found in threat model"},
		{"missing association", scenarioID, "", "", "has no associated check"},
		{"unsupported association", scenarioID, "other-check", "", "associates unsupported check"},
		{"entry mismatch", scenarioID, replay.DebugRuleID,
			string(raw[:lastPath]) + `"/not-debug"` + string(raw[lastPath+len(`"/debug"`):]),
			"archive endpoint mismatch at records[1].endpoint"},
		{"strict archive input", scenarioID, replay.DebugRuleID, `{"synthetic":true,"records":[],"records":[]}`, "duplicate key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if test.check == "" {
				delete(model["scenario"], "check_id")
			} else {
				model["scenario"]["check_id"] = test.check
			}
			modelBytes, err := json.Marshal(model)
			if err != nil {
				t.Fatal(err)
			}
			modelCopy := filepath.Join(dir, "model.json")
			if err := os.WriteFile(modelCopy, modelBytes, 0600); err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(dir, "input.json")
			if test.input != "" {
				if err := os.WriteFile(input, []byte(test.input), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			args := []string{"-model", modelCopy, "-scenario", test.scenario, "-input", input}
			if code := run(args, &stdout, &stderr); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), test.want) {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
			}
		})
	}
}

func TestRunRejectsAmbiguousModelFields(t *testing.T) {
	modelPath := filepath.Join("..", "..", "configs", "demo-threat-model.json")
	input := filepath.Join("..", "..", "testdata", "replay", "confirmed.json")
	raw, err := os.ReadFile(modelPath)
	if err != nil {
		t.Fatal(err)
	}

	const check = `"check_id": "web-debug-not-exposed"`
	for _, test := range []struct {
		name, original, replacement, want string
	}{
		{"duplicate check_id", check, `"check_id": "unsupported-check", ` + check, `duplicate key "check_id"`},
		{"mixed case check_id", check, `"check_id": "unsupported-check", "CHECK_ID": "web-debug-not-exposed"`, `unknown field "CHECK_ID" at $.scenario`},
		{"uppercase check_id", check, `"CHECK_ID": "web-debug-not-exposed"`, `unknown field "CHECK_ID" at $.scenario`},
		{"escaped duplicate check_id", check, `"check\u005fid": "unsupported-check", ` + check, `duplicate key "check_id"`},
		{"duplicate section", `"scenario": {`, `"scenario": {}, "scenario": {`, `duplicate key "scenario"`},
		{"uppercase section", `"scenario":`, `"SCENARIO":`, `unknown field "SCENARIO" at $`},
		{"uppercase asset name", `"name":`, `"NAME":`, `unknown field "NAME" at $.asset`},
		{"uppercase entry path", `"path":`, `"PATH":`, `unknown field "PATH" at $.entry`},
	} {
		t.Run(test.name, func(t *testing.T) {
			model := bytes.Replace(raw, []byte(test.original), []byte(test.replacement), 1)
			if bytes.Equal(model, raw) {
				t.Fatalf("model fixture lacks %s", test.original)
			}
			path := filepath.Join(t.TempDir(), "model.json")
			if err := os.WriteFile(path, model, 0600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			args := []string{"-model", path, "-scenario", scenarioID, "-input", input}
			if code := run(args, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
				stderr.String() != "error: invalid threat model JSON: "+test.want+"\n" {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
			}
		})
	}
}
