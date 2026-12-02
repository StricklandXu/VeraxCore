package main

import (
	"net/http"
	"slices"
	"time"

	"veraxcore/internal/threatreview"
)

type experimentCounts struct {
	Tasks                int `json:"tasks"`
	Accepted             int `json:"accepted"`
	UniqueAccepted       int `json:"unique_accepted"`
	SubmissionFailures   int `json:"submission_failures"`
	Persisted            int `json:"persisted"`
	Terminal             int `json:"terminal"`
	Completed            int `json:"completed"`
	TimedCompleted       int `json:"timed_completed"`
	Matched              int `json:"matched"`
	Failed               int `json:"failed"`
	Canceled             int `json:"canceled"`
	Timeouts             int `json:"timeouts"`
	Queued               int `json:"queued"`
	Running              int `json:"running"`
	DuplicateTerminals   int `json:"duplicate_terminals"`
	DuplicateAcceptedIDs int `json:"duplicate_accepted_ids"`
	UnexpectedIDs        int `json:"unexpected_ids"`
	TrialErrors          int `json:"trial_errors"`
}

type percentiles[T ~int64 | ~float64] struct {
	N   int `json:"n"`
	P50 *T  `json:"p50,omitempty"`
	P95 *T  `json:"p95,omitempty"`
}

type experimentLatency struct {
	Submit    percentiles[time.Duration] `json:"submit"`
	Queue     percentiles[time.Duration] `json:"queue"`
	Recompute percentiles[time.Duration] `json:"recompute"`
	Terminal  percentiles[time.Duration] `json:"terminal"`
	Batch     percentiles[time.Duration] `json:"batch"`
}

type experimentSummary struct {
	Group      experimentGroup      `json:"group"`
	Rounds     int                  `json:"rounds"`
	Counts     experimentCounts     `json:"counts"`
	Outcomes   map[string]int       `json:"outcomes"`
	LatencyNS  experimentLatency    `json:"latency_ns"`
	Throughput percentiles[float64] `json:"throughput_tasks_per_second"`
}

type experimentAccumulator struct {
	summary                                   experimentSummary
	submit, queue, recompute, terminal, batch []time.Duration
	throughput                                []float64
}

func summarizeExperiment(rounds []experimentRound, groups []experimentGroup) []experimentSummary {
	accumulators := make([]experimentAccumulator, len(groups)+1)
	indices := make(map[string]int, len(groups))
	accumulators[0].summary = experimentSummary{Group: sequentialGroup, Outcomes: map[string]int{}}
	for i, group := range groups {
		indices[group.Name] = i + 1
		accumulators[i+1].summary = experimentSummary{Group: group, Outcomes: map[string]int{}}
	}
	for _, round := range rounds {
		accumulators[0].addSequential(round.Sequential)
		for _, run := range round.HTTP {
			accumulators[indices[run.Group.Name]].addHTTP(run.httpTrial)
		}
	}
	summaries := make([]experimentSummary, len(accumulators))
	for i, a := range accumulators {
		a.summary.LatencyNS = experimentLatency{
			Submit: ranks(a.submit), Queue: ranks(a.queue), Recompute: ranks(a.recompute),
			Terminal: ranks(a.terminal), Batch: ranks(a.batch),
		}
		a.summary.Throughput = ranks(a.throughput)
		summaries[i] = a.summary
	}
	return summaries
}

func (a *experimentAccumulator) addSequential(run experimentSequential) {
	a.summary.Rounds++
	counts := &a.summary.Counts
	counts.Tasks += len(run.Rows)
	completed := 0
	for i, row := range run.Rows {
		if row.Result == nil {
			counts.Failed++
			continue
		}
		completed++
		if len(run.Differences[i]) == 0 {
			counts.Matched++
		}
		a.summary.Outcomes[row.Result.Decision.Outcome]++
		a.recompute = append(a.recompute, row.Timing.RecomputeNS)
	}
	counts.Completed += completed
	counts.TimedCompleted += completed
	a.addBatch(run.BatchNS, completed)
}

func (a *experimentAccumulator) addHTTP(run httpTrial) {
	a.summary.Rounds++
	counts := &a.summary.Counts
	counts.Tasks += len(run.Rows)
	counts.TrialErrors += len(run.Errors)
	counts.DuplicateTerminals += run.DuplicateTerminals
	counts.DuplicateAcceptedIDs += run.DuplicateAcceptedIDs
	counts.UnexpectedIDs += run.UnexpectedIDs
	counts.Queued += run.Persisted[threatreview.Queued]
	counts.Running += run.Persisted[threatreview.Running]
	completed := run.Persisted[threatreview.Completed]
	failed := run.Persisted[threatreview.Failed]
	canceled := run.Persisted[threatreview.Canceled]
	counts.Completed += completed
	counts.Failed += failed
	counts.Canceled += canceled
	counts.Terminal += completed + failed + canceled
	for _, count := range run.Persisted {
		counts.Persisted += count
	}
	seen := make(map[string]bool, len(run.Rows))
	timedCompleted := 0
	for _, row := range run.Rows {
		if row.SubmitStatus == http.StatusAccepted {
			counts.Accepted++
			a.submit = appendDuration(a.submit, row.SubmitNS)
		} else {
			counts.SubmissionFailures++
		}
		if row.TimedOut {
			counts.Timeouts++
		}
		if len(row.Differences) == 0 && row.SubmitStatus == http.StatusAccepted && row.Status == threatreview.Completed {
			counts.Matched++
		}
		if row.SubmitStatus != http.StatusAccepted || row.ReviewID == "" || seen[row.ReviewID] {
			continue
		}
		seen[row.ReviewID] = true
		counts.UniqueAccepted++
		if row.Status == threatreview.Completed {
			a.summary.Outcomes[row.Outcome]++
			if !row.TimedOut && row.TerminalNS != nil {
				timedCompleted++
			}
		}
		a.queue = appendDuration(a.queue, row.QueueNS)
		a.recompute = appendDuration(a.recompute, row.RecomputeNS)
		a.terminal = appendDuration(a.terminal, row.TerminalNS)
	}
	counts.TimedCompleted += timedCompleted
	a.addBatch(run.BatchNS, timedCompleted)
}

func (a *experimentAccumulator) addBatch(elapsed time.Duration, completed int) {
	if elapsed > 0 {
		a.batch = append(a.batch, elapsed)
		a.throughput = append(a.throughput, float64(completed)/elapsed.Seconds())
	}
}

func appendDuration(values []time.Duration, value *time.Duration) []time.Duration {
	if value != nil {
		return append(values, *value)
	}
	return values
}

func ranks[T ~int64 | ~float64](values []T) percentiles[T] {
	n := len(values)
	if n == 0 {
		return percentiles[T]{}
	}
	slices.Sort(values)
	p50, p95 := values[(50*n+99)/100-1], values[(95*n+99)/100-1]
	return percentiles[T]{N: n, P50: &p50, P95: &p95}
}

func experimentAccepted(summaries []experimentSummary, rounds, batch int) bool {
	expected := rounds * batch
	for _, summary := range summaries {
		c := summary.Counts
		if summary.Rounds != rounds || c.Tasks != expected || c.Completed != expected || c.Matched != expected ||
			c.TimedCompleted != expected || summary.LatencyNS.Batch.N != rounds || summary.LatencyNS.Recompute.N != expected {
			return false
		}
		if summary.Group.Workers > 0 && (c.Accepted != expected || c.UniqueAccepted != expected || c.Persisted != expected ||
			c.Terminal != expected || c.SubmissionFailures != 0 || c.Failed != 0 || c.Canceled != 0 || c.Timeouts != 0 ||
			c.Queued != 0 || c.Running != 0 || c.DuplicateTerminals != 0 || c.DuplicateAcceptedIDs != 0 ||
			c.UnexpectedIDs != 0 || c.TrialErrors != 0 || summary.LatencyNS.Submit.N != expected ||
			summary.LatencyNS.Queue.N != expected || summary.LatencyNS.Terminal.N != expected) {
			return false
		}
	}
	return true
}
