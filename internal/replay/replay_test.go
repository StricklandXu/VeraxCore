package replay

import (
	"reflect"
	"testing"

	"veraxcore/internal/model"
)

const (
	matched    = `{"template-id":"veraxcore-debug-exposure","matched-at":"http://127.0.0.1:8080/debug"}`
	completed  = `{"errors":"0","requests":"1","templates":"1","total":"1"}`
	noExposure = "404 page not found"
)

func TestDecisionTable(t *testing.T) {
	nuclei, http := positiveRecords()
	nucleiNegative, httpNegative := positiveRecords()
	nucleiNegative.Nuclei.Stdout = pointer("")
	httpNegative.HTTP.StatusCode = 404
	httpNegative.HTTP.Body = pointer(noExposure)
	httpFirst, nucleiNegativeSecond := http, nucleiNegative
	httpFirst.RawRef = "#/records/0/http"
	nucleiNegativeSecond.RawRef = "#/records/1/nuclei"

	for _, tc := range []struct {
		name, outcome, code string
		records             []Record
		polarities          []string
	}{
		{"two positives", "CONFIRMED", "both_positive", []Record{nuclei, http}, []string{positive, positive}},
		{"Nuclei positive conflict", "CONFLICT", "opposing_evidence", []Record{nuclei, httpNegative}, []string{positive, negative}},
		{"HTTP positive conflict", "CONFLICT", "opposing_evidence", []Record{httpFirst, nucleiNegativeSecond}, []string{positive, negative}},
		{"Nuclei only positive", "SUSPECTED", "single_positive", []Record{nuclei}, []string{positive}},
		{"HTTP only positive", "SUSPECTED", "single_positive", []Record{httpFirst}, []string{positive}},
		{"two negatives", "NO_FINDING", "both_negative", []Record{nucleiNegative, httpNegative}, []string{negative, negative}},
		{"single negative", "INSUFFICIENT_EVIDENCE", "single_negative", []Record{nucleiNegative}, []string{negative}},
		{"no records", "INSUFFICIENT_EVIDENCE", "no_evidence", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Evaluate(true, tc.records)
			if report.RuleID != DebugRuleID || !report.Synthetic || report.Outcome != tc.outcome || report.ReasonCode != tc.code || report.Reason == "" {
				t.Fatalf("unexpected report: %+v", report)
			}
			want := make([]Evidence, 0, len(tc.records))
			for i, record := range tc.records {
				want = append(want, Evidence{record.Reference, tc.polarities[i]})
			}
			if !reflect.DeepEqual(report.Evidence, want) || len(report.Excluded) != 0 {
				t.Fatalf("evidence = %+v, excluded = %+v, want evidence %+v", report.Evidence, report.Excluded, want)
			}
		})
	}
}

func TestComparisonBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, outcome, code string
		change              func(*Record, *Record)
	}{
		{"different batches", "INSUFFICIENT_EVIDENCE", "batch_mismatch", func(_, http *Record) { http.BatchID = "different" }},
		{"different ports", "INSUFFICIENT_EVIDENCE", "endpoint_mismatch", func(_, http *Record) { http.Endpoint.Port++ }},
		{"different schemes", "INSUFFICIENT_EVIDENCE", "endpoint_mismatch", func(_, http *Record) { http.Endpoint.Scheme = "https" }},
		{"different hosts", "INSUFFICIENT_EVIDENCE", "endpoint_mismatch", func(_, http *Record) { http.Endpoint.Host = "localhost" }},
		{"over 30 seconds", "INSUFFICIENT_EVIDENCE", "outside_time_window", func(_, http *Record) { http.ObservedAt = "2026-11-22T09:00:30.001+08:00" }},
		{"over 30 seconds in reverse order", "INSUFFICIENT_EVIDENCE", "outside_time_window", func(nuclei, _ *Record) { nuclei.ObservedAt = "2026-11-22T01:00:42.001Z" }},
		{"exactly 30 seconds across zones", "CONFIRMED", "both_positive", func(_, http *Record) { http.ObservedAt = "2026-11-22T09:00:30+08:00" }},
		{"default URL port and host case", "CONFIRMED", "both_positive", func(nuclei, http *Record) {
			nuclei.Endpoint.Host, nuclei.Endpoint.Port = "LOCALHOST", 80
			nuclei.Nuclei.Plan.Endpoint = nuclei.Endpoint
			nuclei.Nuclei.Stdout = pointer(`{"template-id":"veraxcore-debug-exposure","matched-at":"http://localhost/debug"}`)
			http.Endpoint = nuclei.Endpoint
			http.Endpoint.Host = "localhost"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nuclei, http := positiveRecords()
			tc.change(&nuclei, &http)
			report := Evaluate(false, []Record{nuclei, http})
			want := []Evidence{{nuclei.Reference, positive}, {http.Reference, positive}}
			if report.Outcome != tc.outcome || report.ReasonCode != tc.code ||
				!reflect.DeepEqual(report.Evidence, want) || len(report.Excluded) != 0 {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}

func TestInvalidArchiveDoesNotCountAsMissingSource(t *testing.T) {
	for _, tc := range []struct {
		name, source, code string
		change             func(*Record)
	}{
		{"wrong path", httpSource, "endpoint_out_of_scope", func(record *Record) { record.Endpoint.Path = "/other" }},
		{"wrong method", httpSource, "endpoint_out_of_scope", func(record *Record) { record.Endpoint.Method = "POST" }},
		{"wrong rule", httpSource, "wrong_rule", func(record *Record) { record.RuleID = "other" }},
		{"missing referenced archive", httpSource, "raw_ref_archive_missing", func(record *Record) { record.HTTP = nil }},
		{"wrong reference source at own index", httpSource, "invalid_raw_ref", func(record *Record) { record.RawRef = "#/records/1/nuclei" }},
		{"missing timestamp", httpSource, "invalid_observed_at", func(record *Record) { record.ObservedAt = "" }},
		{"redirect response", httpSource, "http_redirect", func(record *Record) { record.HTTP.StatusCode = 302 }},
		{"followed redirect", httpSource, "http_redirect", func(record *Record) { record.HTTP.Redirected = pointer(true) }},
		{"timeout", httpSource, "http_execution_incomplete", func(record *Record) { record.HTTP.ExecutionStatus = model.ExecutionTimeout }},
		{"failed HTTP", httpSource, "http_execution_incomplete", func(record *Record) { record.HTTP.ExecutionStatus = model.ExecutionFailed }},
		{"partial body with marker", httpSource, "http_body_incomplete", func(record *Record) { record.HTTP.BodyComplete = false }},
		{"body missing", httpSource, "http_body_incomplete", func(record *Record) { record.HTTP.Body = nil }},
		{"other status", httpSource, "http_status_out_of_scope", func(record *Record) { record.HTTP.StatusCode = 500 }},
		{"404 with marker", httpSource, "http_unclassified_response", func(record *Record) { record.HTTP.StatusCode = 404 }},
		{"exit zero but no stats", nucleiSource, "nuclei_output_unverified", func(record *Record) {
			record.Nuclei.Stdout, record.Nuclei.Stderr = pointer(""), pointer("")
		}},
		{"match but no stats", nucleiSource, "nuclei_output_unverified", func(record *Record) { record.Nuclei.Stderr = pointer("") }},
		{"unexpected template hit", nucleiSource, "nuclei_output_unverified", func(record *Record) {
			record.Nuclei.Stdout = pointer(`{"template-id":"other","matched-at":"http://127.0.0.1:8080/debug"}`)
		}},
		{"unexpected hit port", nucleiSource, "nuclei_match_endpoint_mismatch", func(record *Record) {
			record.Nuclei.Stdout = pointer(`{"template-id":"veraxcore-debug-exposure","matched-at":"http://127.0.0.1:8081/debug"}`)
		}},
		{"unexpected hit path", nucleiSource, "nuclei_match_endpoint_mismatch", func(record *Record) {
			record.Nuclei.Stdout = pointer(`{"template-id":"veraxcore-debug-exposure","matched-at":"http://127.0.0.1:8080/other"}`)
		}},
		{"match with query", nucleiSource, "nuclei_match_endpoint_mismatch", func(record *Record) {
			record.Nuclei.Stdout = pointer(`{"template-id":"veraxcore-debug-exposure","matched-at":"http://127.0.0.1:8080/debug?extra"}`)
		}},
		{"requests not single", nucleiSource, "nuclei_output_unverified", func(record *Record) {
			record.Nuclei.Stderr = pointer(`{"errors":0,"requests":2,"templates":1,"total":2}`)
		}},
		{"Nuclei request error", nucleiSource, "nuclei_output_unverified", func(record *Record) {
			record.Nuclei.Stdout = pointer("")
			record.Nuclei.Stderr = pointer(`{"errors":1,"requests":1,"templates":1,"total":1}`)
		}},
		{"no match with wrong plan", nucleiSource, "nuclei_plan_mismatch", func(record *Record) {
			record.Nuclei.Stdout = pointer("")
			record.Nuclei.Plan.Endpoint.Port++
		}},
		{"other template path", nucleiSource, "nuclei_plan_mismatch", func(record *Record) {
			record.Nuclei.Plan.TemplatePath = "another/demo-debug.yaml"
		}},
		{"nonzero exit", nucleiSource, "nuclei_execution_incomplete", func(record *Record) { record.Nuclei.ExitCode = pointer(1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nuclei, http := positiveRecords()
			records := []Record{nuclei, http}
			invalidIndex := 0
			if tc.source == httpSource {
				invalidIndex = 1
			}
			invalid, valid := &records[invalidIndex], &records[1-invalidIndex]
			tc.change(invalid)
			report := Evaluate(true, records)
			want := []Evidence{{valid.Reference, positive}}
			if report.Outcome != "INSUFFICIENT_EVIDENCE" || report.ReasonCode != "evidence_excluded" ||
				!reflect.DeepEqual(report.Evidence, want) || len(report.Excluded) != 1 ||
				report.Excluded[0].Reference != invalid.Reference || report.Excluded[0].RecordIndex != invalidIndex ||
				report.Excluded[0].ReasonCode != tc.code || report.Excluded[0].Reason == "" {
				t.Fatalf("unexpected report: %+v", report)
			}
		})
	}
}

func TestHTTP200WithoutMarkerIsNegative(t *testing.T) {
	nuclei, http := positiveRecords()
	http.HTTP.Body = pointer("")
	report := Evaluate(true, []Record{nuclei, http})
	if report.Outcome != "CONFLICT" || len(report.Evidence) != 2 || report.Evidence[1].Polarity != negative {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestDuplicateSourceExcludesAllOfThatSource(t *testing.T) {
	nuclei, http := positiveRecords()
	duplicate := nuclei
	duplicate.EvidenceID = "nuclei-duplicate"
	duplicate.RawRef = "#/records/2/nuclei"
	report := Evaluate(true, []Record{nuclei, http, duplicate})
	if report.Outcome != "INSUFFICIENT_EVIDENCE" || report.ReasonCode != "evidence_excluded" ||
		!reflect.DeepEqual(report.Evidence, []Evidence{{http.Reference, positive}}) || len(report.Excluded) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	for i, record := range []Record{nuclei, duplicate} {
		excluded := report.Excluded[i]
		if excluded.Reference != record.Reference || excluded.RecordIndex != 2*i || excluded.ReasonCode != "duplicate_source" {
			t.Fatalf("unexpected exclusion: %+v", excluded)
		}
	}
}

func TestInvalidReferenceDoesNotExcludeCorrectlyReferencedEvidence(t *testing.T) {
	nuclei, http := positiveRecords()
	http.RawRef = nuclei.RawRef
	report := Evaluate(true, []Record{nuclei, http})
	if report.Outcome != "INSUFFICIENT_EVIDENCE" ||
		!reflect.DeepEqual(report.Evidence, []Evidence{{nuclei.Reference, positive}}) || len(report.Excluded) != 1 ||
		report.Excluded[0].Reference != http.Reference || report.Excluded[0].ReasonCode != "invalid_raw_ref" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func TestDuplicateEvidenceID(t *testing.T) {
	nuclei, http := positiveRecords()
	http.EvidenceID = nuclei.EvidenceID
	report := Evaluate(true, []Record{nuclei, http})
	if report.Outcome != "INSUFFICIENT_EVIDENCE" || len(report.Evidence) != 0 || len(report.Excluded) != 2 ||
		report.Excluded[0].ReasonCode != "duplicate_evidence_id" || report.Excluded[1].ReasonCode != "duplicate_evidence_id" {
		t.Fatalf("unexpected report: %+v", report)
	}
}

func positiveRecords() (Record, Record) {
	endpoint := Endpoint{Scheme: "http", Host: "127.0.0.1", Port: 8080, Method: "GET", Path: "/debug"}
	nuclei := Record{
		Reference: Reference{nucleiSource, "nuclei-1", "#/records/0/nuclei"},
		RuleID:    DebugRuleID, BatchID: "demo-batch", ObservedAt: "2026-11-22T01:00:00Z", Endpoint: endpoint,
		Nuclei: &NucleiArchive{
			Plan:            NucleiPlan{templateID, templatePath, endpoint},
			ExecutionStatus: model.ExecutionSuccess, ExitCode: pointer(0),
			Stdout: pointer(matched), Stderr: pointer(completed),
		},
	}
	http := Record{
		Reference: Reference{httpSource, "http-1", "#/records/1/http"},
		RuleID:    DebugRuleID, BatchID: "demo-batch", ObservedAt: "2026-11-22T01:00:12Z", Endpoint: endpoint,
		HTTP: &HTTPArchive{
			ExecutionStatus: model.ExecutionSuccess, StatusCode: 200, Body: pointer(debugMarker),
			BodyComplete: true, Redirected: pointer(false),
		},
	}
	return nuclei, http
}

func pointer[T any](value T) *T {
	return &value
}
