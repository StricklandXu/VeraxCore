package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"veraxcore/internal/demofixture"
	"veraxcore/internal/model"
	"veraxcore/internal/replay"
)

func TestSummarizeKeepsKnownUnadjudicatedAndExecutionErrors(t *testing.T) {
	knownError := methodResult{Class: executionError, Error: "invalid archive"}
	resultRow := func(truth string, single, multi methodResult) sampleResult {
		return sampleResult{sample: sample{Kind: demo, Truth: truth}, Single: single, Multi: multi}
	}
	rows := []sampleResult{
		resultRow(positive, testOutcome(positive), testOutcome("CONFIRMED")),
		resultRow(positive, testOutcome(negative), testOutcome("NO_FINDING")),
		resultRow(positive, testOutcome("MISSING_SOURCE", fixedSource), testOutcome("SUSPECTED", fixedSource)),
		resultRow(positive, knownError, knownError),
		resultRow(negative, testOutcome(positive), testOutcome("CONFIRMED")),
		resultRow(negative, testOutcome(negative), testOutcome("NO_FINDING")),
		resultRow(negative, testOutcome("INSUFFICIENT_EVIDENCE"), testOutcome("INSUFFICIENT_EVIDENCE", companionSource)),
		resultRow(negative, knownError, knownError),
		resultRow(unknown, testOutcome(positive), testOutcome("CONFLICT")),
	}
	group := summarize(rows)[0]
	if group.Kind != demo || group.SampleCount != 9 || group.KnownPositive != 4 || group.KnownNegative != 4 || group.Unknown != 1 {
		t.Fatalf("unexpected group totals: %+v", group)
	}
	wantCounts := counts{
		TP: 1, FP: 1, TN: 1, FN: 1,
		PositiveUnresolved: 1, NegativeUnresolved: 1, PositiveErrors: 1, NegativeErrors: 1,
	}
	wantMetrics := map[string]ratio{
		"detection_rate":             {1, 4, 8, "25.00%"},
		"false_positive_rate":        {1, 4, 8, "25.00%"},
		"adjudicable_rate":           {4, 8, 8, "50.00%"},
		"insufficient_evidence_rate": {1, 8, 8, "12.50%"},
		"execution_errors":           {2, 8, 8, "25.00%"},
		"conflict":                   {0, 8, 8, "0.00%"},
	}
	for name, method := range map[string]methodSummary{"single": group.Single, "multi": group.Multi} {
		if method.counts != wantCounts {
			t.Errorf("%s counts = %+v, want %+v", name, method.counts, wantCounts)
		}
		for key, want := range wantMetrics {
			if got := method.Metrics[key]; got != want {
				t.Errorf("%s %s = %+v, want %+v", name, key, got, want)
			}
		}
	}
	if group.Single.Metrics["missing_source"] != (ratio{1, 8, 8, "12.50%"}) ||
		group.Multi.Metrics["missing_source"] != (ratio{2, 8, 8, "25.00%"}) ||
		group.Multi.Metrics["suspected"] != (ratio{1, 8, 8, "12.50%"}) {
		t.Fatalf("unexpected missing-source or suspected metrics: single %+v, multi %+v", group.Single.Metrics, group.Multi.Metrics)
	}
	if !reflect.DeepEqual(group.Single.UnknownOutcomes, map[string]int{positive: 1}) ||
		!reflect.DeepEqual(group.Multi.UnknownOutcomes, map[string]int{"CONFLICT": 1}) {
		t.Fatalf("unexpected unknown outcomes: single %v, multi %v", group.Single.UnknownOutcomes, group.Multi.UnknownOutcomes)
	}
}

func TestSummarizeZeroDenominators(t *testing.T) {
	for _, tc := range []struct {
		truth, outcome  string
		zeroMetric      string
		populatedMetric string
		wantMetric      ratio
	}{
		{positive, positive, "false_positive_rate", "detection_rate", ratio{1, 1, 1, "100.00%"}},
		{negative, negative, "detection_rate", "false_positive_rate", ratio{0, 1, 1, "0.00%"}},
	} {
		t.Run(tc.truth, func(t *testing.T) {
			known := testOutcome(tc.outcome)
			notKnown := testOutcome("INSUFFICIENT_EVIDENCE", fixedSource)
			groups := summarize([]sampleResult{
				{sample: sample{Kind: demo, Truth: tc.truth}, Single: known, Multi: known},
				{sample: sample{Kind: synthetic, Truth: unknown}, Single: notKnown, Multi: notKnown},
			})
			for _, method := range []methodSummary{groups[0].Single, groups[0].Multi} {
				if method.Metrics[tc.zeroMetric] != (ratio{0, 0, 1, "N/A"}) || method.Metrics[tc.populatedMetric] != tc.wantMetric {
					t.Errorf("unexpected single-class metrics: %+v", method.Metrics)
				}
			}
			allUnknown := groups[1]
			if allUnknown.Kind != synthetic || allUnknown.Unknown != 1 || allUnknown.SampleCount != 1 {
				t.Fatalf("unexpected all-unknown group: %+v", allUnknown)
			}
			for _, method := range []methodSummary{allUnknown.Single, allUnknown.Multi} {
				if len(method.KnownOutcomes) != 0 || method.UnknownOutcomes["INSUFFICIENT_EVIDENCE"] != 1 || method.UnknownMissing != 1 {
					t.Errorf("unexpected all-unknown outcomes: %+v", method)
				}
				for name, metric := range method.Metrics {
					if metric != (ratio{0, 0, 0, "N/A"}) {
						t.Errorf("all-unknown %s = %+v, want a zero denominator", name, metric)
					}
				}
			}
		})
	}
}

func TestEvaluateSampleKeepsEvidenceFromOriginalRecordIndices(t *testing.T) {
	const nucleiRef = "#/records/0/nuclei"
	const httpRef = "#/records/1/http"
	for _, tc := range []struct {
		name, singleOutcome, multiOutcome, class string
		change                                   func([]replay.Record) []replay.Record
		missing, singleRefs, multiRefs           []string
		incomplete                               bool
	}{
		{
			name: "direct HTTP missing", singleOutcome: "MISSING_SOURCE", multiOutcome: "SUSPECTED", class: unadjudicated,
			change:  func(records []replay.Record) []replay.Record { return records[:1] },
			missing: []string{fixedSource}, multiRefs: []string{nucleiRef},
		},
		{
			name: "direct HTTP incomplete", singleOutcome: "INSUFFICIENT_EVIDENCE", multiOutcome: "INSUFFICIENT_EVIDENCE", class: unadjudicated,
			change: func(records []replay.Record) []replay.Record {
				records[1].HTTP.BodyComplete = false
				return records
			},
			missing: []string{}, multiRefs: []string{nucleiRef}, incomplete: true,
		},
		{
			name: "both positive", singleOutcome: positive, multiOutcome: "CONFIRMED", class: positive,
			missing: []string{}, singleRefs: []string{httpRef}, multiRefs: []string{nucleiRef, httpRef},
		},
		{
			name: "both negative", singleOutcome: negative, multiOutcome: "NO_FINDING", class: negative,
			change: func(records []replay.Record) []replay.Record {
				*records[0].Nuclei.Stdout = ""
				*records[1].HTTP.Body = "404 page not found\n"
				records[1].HTTP.StatusCode = 404
				return records
			},
			missing: []string{}, singleRefs: []string{httpRef}, multiRefs: []string{nucleiRef, httpRef},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records := testRecords(nucleiRef, httpRef)
			if tc.change != nil {
				records = tc.change(records)
			}
			data, err := json.Marshal(struct {
				Synthetic bool            `json:"synthetic"`
				Records   []replay.Record `json:"records"`
			}{true, records})
			if err != nil {
				t.Fatal(err)
			}
			row := evaluateSample(preparedSample{sample: sample{Kind: synthetic, Truth: unknown, OriginalBatch: "test-batch"}, data: data})
			for _, method := range []struct {
				result  methodResult
				outcome string
				refs    []string
			}{{row.Single, tc.singleOutcome, tc.singleRefs}, {row.Multi, tc.multiOutcome, tc.multiRefs}} {
				got := method.result
				if got.Raw == nil || got.Raw.Outcome != method.outcome || got.Class != tc.class || !reflect.DeepEqual(got.MissingSources, tc.missing) {
					t.Fatalf("unexpected method result: %+v, raw %+v", got, got.Raw)
				}
				var refs []string
				for _, evidence := range got.Raw.Evidence {
					refs = append(refs, evidence.RawRef)
				}
				if !reflect.DeepEqual(refs, method.refs) {
					t.Errorf("%s references = %v, want %v", method.outcome, refs, method.refs)
				}
				if tc.incomplete {
					excluded := got.Raw.Excluded
					if len(excluded) != 1 || excluded[0].RecordIndex != 1 || excluded[0].RawRef != httpRef || excluded[0].ReasonCode != "http_body_incomplete" {
						t.Errorf("%s excluded evidence = %+v", method.outcome, excluded)
					}
				} else if len(got.Raw.Excluded) != 0 {
					t.Errorf("%s unexpectedly excluded evidence: %+v", method.outcome, got.Raw.Excluded)
				}
			}
		})
	}
}

func TestEvaluateSampleRecordsSharedDecodeFailure(t *testing.T) {
	row := evaluateSample(preparedSample{sample: sample{Kind: synthetic, Truth: positive}, data: []byte(`{"synthetic":true,"records":`)})
	for _, method := range []methodResult{row.Single, row.Multi} {
		if method.Class != executionError || method.Raw != nil || method.Error == "" {
			t.Errorf("invalid archive produced %+v", method)
		}
	}
}

func TestVerifyAfterDetectsArchiveMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.json")
	before, after := []byte("original"), []byte("modified")
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	checks := make(map[string]integrityCheck)
	if _, err := readFrozen(frozenFile{Path: path, SHA256: sha(before)}, checks); err != nil {
		t.Fatal(err)
	}
	if !verifyAfter(checks) {
		t.Fatalf("unchanged archive failed verification: %+v", checks[path])
	}
	if err := os.WriteFile(path, after, 0600); err != nil {
		t.Fatal(err)
	}
	if verifyAfter(checks) {
		t.Fatal("changed archive passed verification")
	}
	check := checks[path]
	if check.FrozenSHA256 != sha(before) || check.SHA256Before != sha(before) || check.SHA256After != sha(after) || check.Error == "" {
		t.Errorf("unexpected archive integrity record: %+v", check)
	}
}

func testOutcome(outcome string, missing ...string) methodResult {
	return classify(replay.Report{Outcome: outcome}, missing)
}

func testRecords(nucleiRef, httpRef string) []replay.Record {
	endpoint := replay.Endpoint{Scheme: "http", Host: "127.0.0.1", Port: 8080, Method: "GET", Path: "/debug"}
	const batch = "test-batch"
	const observedAt = "2026-11-22T01:00:00Z"
	const templateID = "veraxcore-debug-exposure"
	stdout := `{"template-id":"veraxcore-debug-exposure","matched-at":"http://127.0.0.1:8080/debug"}`
	stderr := `{"errors":0,"requests":1,"templates":1,"total":1}`
	exitCode, redirected, body := 0, false, demofixture.DebugMarker
	return []replay.Record{
		{
			Reference: replay.Reference{Source: companionSource, EvidenceID: "nuclei-1", RawRef: nucleiRef},
			RuleID:    replay.DebugRuleID, BatchID: batch, ObservedAt: observedAt, Endpoint: endpoint,
			Nuclei: &replay.NucleiArchive{
				Plan:            replay.NucleiPlan{TemplateID: templateID, TemplatePath: "templates/demo-debug.yaml", Endpoint: endpoint},
				ExecutionStatus: model.ExecutionSuccess, ExitCode: &exitCode, Stdout: &stdout, Stderr: &stderr,
			},
		},
		{
			Reference: replay.Reference{Source: fixedSource, EvidenceID: "http-1", RawRef: httpRef},
			RuleID:    replay.DebugRuleID, BatchID: batch, ObservedAt: observedAt, Endpoint: endpoint,
			HTTP: &replay.HTTPArchive{
				ExecutionStatus: model.ExecutionSuccess, StatusCode: 200, BodyComplete: true, Body: &body, Redirected: &redirected,
			},
		},
	}
}
