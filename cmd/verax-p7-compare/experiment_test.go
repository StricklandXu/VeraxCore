package main

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"veraxcore/internal/threatreview"
)

func TestExperimentGroups(t *testing.T) {
	groups, err := experimentGroups("1,2,4", "1,2,4")
	if err != nil {
		t.Fatal(err)
	}
	want := []experimentGroup{httpGroup(1, 1), httpGroup(2, 1), httpGroup(4, 1), httpGroup(4, 2), httpGroup(4, 4)}
	if !slices.Equal(groups, want) {
		t.Fatalf("groups = %#v, want %#v", groups, want)
	}
	for _, counts := range []string{"", "0", "-1", "1,1", "1,", "1,x"} {
		if _, err := concurrencyCounts(counts); err == nil {
			t.Errorf("accepted invalid concurrency list %q", counts)
		}
	}
}

func TestExperimentRanks(t *testing.T) {
	distribution := ranks([]time.Duration{50, 20, 40, 10, 30})
	if distribution.N != 5 || *distribution.P50 != 30 || *distribution.P95 != 50 {
		t.Fatalf("unexpected nearest ranks: %#v", distribution)
	}
	missing := ranks([]float64(nil))
	if missing.N != 0 || missing.P50 != nil || missing.P95 != nil {
		t.Fatalf("empty metric has quantiles: %#v", missing)
	}
}

func TestExperimentSummaryKeepsUnsuccessfulBatch(t *testing.T) {
	elapsed := time.Millisecond
	trial := httpTrial{
		BatchNS: time.Second,
		Rows: []httpTrialRow{
			{SubmitStatus: http.StatusAccepted, ReviewID: "first", Status: threatreview.Completed, TerminalNS: &elapsed},
			{SubmitStatus: http.StatusAccepted, ReviewID: "late", Status: threatreview.Completed, TimedOut: true},
			{SubmitStatus: http.StatusAccepted, ReviewID: "late", Status: threatreview.Completed, TimedOut: true},
			{SubmitStatus: http.StatusInternalServerError},
		},
		Persisted: map[threatreview.Status]int{threatreview.Completed: 2, threatreview.Queued: 1},
		Errors:    []string{"raw error"}, DuplicateAcceptedIDs: 1, DuplicateTerminals: 1, UnexpectedIDs: 1,
	}
	group := httpGroup(4, 2)
	run := experimentRound{HTTP: []experimentHTTPRun{{Group: group, httpTrial: trial}}}
	summary := summarizeExperiment([]experimentRound{run}, []experimentGroup{group})[1]
	c := summary.Counts
	if c.Accepted != 3 || c.UniqueAccepted != 2 || c.SubmissionFailures != 1 || c.Timeouts != 2 || c.Terminal != 2 ||
		c.TimedCompleted != 1 || c.Queued != 1 || c.DuplicateAcceptedIDs != 1 || c.DuplicateTerminals != 1 ||
		c.UnexpectedIDs != 1 || c.TrialErrors != 1 {
		t.Fatalf("unexpected unsuccessful batch counts: %#v", c)
	}
	if summary.Throughput.N != 1 || *summary.Throughput.P50 != 1 || experimentAccepted([]experimentSummary{summary}, 1, 4) {
		t.Fatalf("unsuccessful batch throughput or acceptance is wrong: %#v", summary)
	}
}
