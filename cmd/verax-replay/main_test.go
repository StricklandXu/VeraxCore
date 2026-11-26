package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"veraxcore/internal/replay"
)

func TestRunSamples(t *testing.T) {
	for _, tc := range []struct {
		sample, outcome, code, httpPolarity string
	}{
		{"confirmed", "CONFIRMED", "both_positive", "POSITIVE"},
		{"conflict", "CONFLICT", "opposing_evidence", "NEGATIVE"},
	} {
		t.Run(tc.sample, func(t *testing.T) {
			path := filepath.Join("..", "..", "testdata", "replay", tc.sample+".json")
			var stdout, stderr bytes.Buffer
			args := []string{"-input", path}
			if code := run(args, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit=%d stderr=%s", code, &stderr)
			}
			var report replay.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.RuleID != "web-debug-not-exposed" || report.Outcome != tc.outcome || report.ReasonCode != tc.code ||
				!report.Synthetic || report.Reason == "" || len(report.Excluded) != 0 || len(report.Evidence) != 2 {
				t.Fatalf("unexpected report: %+v", report)
			}
			for i, want := range []replay.Evidence{
				{Reference: replay.Reference{Source: "nuclei", EvidenceID: tc.sample + "-nuclei", RawRef: "#/records/0/nuclei"}, Polarity: "POSITIVE"},
				{Reference: replay.Reference{Source: "http", EvidenceID: tc.sample + "-http", RawRef: "#/records/1/http"}, Polarity: tc.httpPolarity},
			} {
				if report.Evidence[i] != want {
					t.Fatalf("evidence[%d] = %+v, want %+v", i, report.Evidence[i], want)
				}
			}
			var repeated bytes.Buffer
			if code := run(args, &repeated, &stderr); code != 0 || !bytes.Equal(stdout.Bytes(), repeated.Bytes()) {
				t.Fatalf("repeated run produced different output, exit=%d output=%s", code, &repeated)
			}
		})
	}
}

func TestRunInvalidInput(t *testing.T) {
	for _, tc := range []struct {
		name, contents string
	}{
		{"unreadable", ""},
		{"invalid JSON", `{"synthetic":true,"records":[}`},
		{"invalid outer shape", `[]`},
		{"missing synthetic declaration", `{"records":[]}`},
		{"null records", `{"synthetic":true,"records":null}`},
		{"trailing JSON", `{"synthetic":true,"records":[]} {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "input.json")
			if tc.contents != "" {
				if err := os.WriteFile(path, []byte(tc.contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-input", path}, &stdout, &stderr); code != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
			}
		})
	}
}

func TestRunRejectsDuplicateJSONKeys(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "..", "testdata", "replay", "confirmed.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, firstValue string
	}{
		{"records", "[]"},
		{"http", "null"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			quotedKey := `"` + tc.key + `"`
			member := quotedKey + ":"
			mutated := bytes.Replace(input, []byte(member), []byte(member+" "+tc.firstValue+", "+member), 1)
			if bytes.Equal(input, mutated) {
				t.Fatalf("fixture missing member %s", quotedKey)
			}
			path := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(path, mutated, 0600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-input", path}, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), "duplicate key "+quotedKey) {
				t.Fatalf("exit=%d stdout=%s stderr=%s", code, &stdout, &stderr)
			}
		})
	}
}

func TestRunInvalidEvidenceReferences(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("..", "..", "testdata", "replay", "confirmed.json"))
	if err != nil {
		t.Fatal(err)
	}
	const nucleiRef = "#/records/0/nuclei"
	const httpRef = "#/records/1/http"
	nuclei := replay.Reference{Source: "nuclei", EvidenceID: "confirmed-nuclei", RawRef: nucleiRef}
	http := replay.Reference{Source: "http", EvidenceID: "confirmed-http", RawRef: httpRef}
	for _, tc := range []struct {
		name     string
		refs     [2]string
		retained []replay.Evidence
		excluded []int
	}{
		{"HTTP reference out of bounds", [2]string{nucleiRef, "#/records/99/http"}, []replay.Evidence{{Reference: nuclei, Polarity: "POSITIVE"}}, []int{1}},
		{"swapped references", [2]string{httpRef, nucleiRef}, []replay.Evidence{}, []int{0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := strings.NewReplacer(nucleiRef, tc.refs[0], httpRef, tc.refs[1])
			path := filepath.Join(t.TempDir(), "input.json")
			if err := os.WriteFile(path, []byte(mutated.Replace(string(input))), 0600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			if code := run([]string{"-input", path}, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
				t.Fatalf("exit=%d stderr=%s", code, &stderr)
			}
			var report replay.Report
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.Outcome != "INSUFFICIENT_EVIDENCE" || report.ReasonCode != "evidence_excluded" ||
				!reflect.DeepEqual(report.Evidence, tc.retained) || len(report.Excluded) != len(tc.excluded) {
				t.Fatalf("unexpected report: %+v", report)
			}
			refs := [2]replay.Reference{nuclei, http}
			for i, index := range tc.excluded {
				want := refs[index]
				want.RawRef = tc.refs[index]
				excluded := report.Excluded[i]
				if excluded.Reference != want || excluded.RecordIndex != index ||
					excluded.ReasonCode != "invalid_raw_ref" || excluded.Reason == "" {
					t.Fatalf("unexpected exclusion: %+v, want reference %+v at index %d", excluded, want, index)
				}
			}
		})
	}
}
