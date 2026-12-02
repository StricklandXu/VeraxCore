// Command verax-p7-compare compares two offline review paths for P5 archives.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"time"
)

type report struct {
	GoVersion      string       `json:"go_version"`
	GOOS           string       `json:"goos"`
	GOARCH         string       `json:"goarch"`
	LogicalCPUs    int          `json:"logical_cpus"`
	GOMAXPROCS     int          `json:"gomaxprocs"`
	Workers        int          `json:"workers"`
	Repetitions    int          `json:"repetitions"`
	Inputs         []sample     `json:"inputs"`
	Before         []fileDigest `json:"sha256_before"`
	After          []fileDigest `json:"sha256_after"`
	InputIntegrity bool         `json:"input_integrity"`
	Trials         []trial      `json:"trials"`
	Summary        summary      `json:"summary"`
	Errors         []string     `json:"errors"`
	Accepted       bool         `json:"accepted"`
}

type distribution struct {
	Min    time.Duration `json:"min"`
	Median time.Duration `json:"median"`
	Max    time.Duration `json:"max"`
}

type timingSummary struct {
	BatchNS        distribution `json:"batch_ns"`
	SubmitSumNS    distribution `json:"submit_sum_ns"`
	QueueSumNS     distribution `json:"queue_sum_ns"`
	RecomputeSumNS distribution `json:"recompute_sum_ns"`
}

type summary struct {
	Comparisons int            `json:"comparisons"`
	Matched     int            `json:"matched"`
	Outcomes    map[string]int `json:"matched_outcomes"`
	Sequential  timingSummary  `json:"sequential"`
	Queued      timingSummary  `json:"queued"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string) int {
	flags := flag.NewFlagSet("verax-p7-compare", flag.ContinueOnError)
	manifest := flags.String("manifest", "testdata/p7/acceptance.json", "JSON manifest of P5 source databases and task IDs")
	repeat := flags.Int("repeat", 10, "number of paired repetitions")
	httpExperiment := flags.Bool("http-experiment", false, "measure loopback HTTP review with multiple client and worker counts")
	batch := flags.Int("batch", 60, "tasks per HTTP experiment batch (a multiple of the manifest size)")
	clients := flags.String("clients", "1,2,4", "HTTP experiment client counts with one worker")
	workers := flags.String("workers", "1,2,4", "HTTP experiment worker counts with the largest client count")
	trialTimeout := flags.Duration("trial-timeout", 30*time.Second, "HTTP experiment deadline per batch")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}
	if *repeat < 1 || flags.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "error: expected -repeat >= 1 and no positional arguments")
		return 1
	}
	samples, err := readManifest(*manifest)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if *httpExperiment {
		groups, err := experimentGroups(*clients, *workers)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		if *batch < len(samples) || *batch%len(samples) != 0 || *trialTimeout <= 0 {
			fmt.Fprintln(os.Stderr, "error: expected a positive -batch divisible by the manifest size and a positive -trial-timeout")
			return 1
		}
		result := runExperiment(ctx, samples, groups, *batch, *repeat, *trialTimeout)
		return writeReport(result, result.Accepted)
	}
	result := compare(ctx, samples, *repeat)
	return writeReport(result, result.Accepted)
}

func writeReport(result any, accepted bool) int {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	if !accepted {
		fmt.Fprintln(os.Stderr, "P7 comparison did not pass; see errors and per-case differences in the JSON report")
		return 1
	}
	return 0
}

func compare(ctx context.Context, samples []sample, repetitions int) report {
	result := report{
		GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH,
		LogicalCPUs: runtime.NumCPU(), GOMAXPROCS: runtime.GOMAXPROCS(0), Workers: 1,
		Repetitions: repetitions, Inputs: samples, Errors: []string{},
	}
	paths, before, err := inventory(ctx, samples)
	result.Before = before
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		return result
	}
	workdir, err := os.MkdirTemp("", "verax-p7-")
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
		return result
	}
	for index := range repetitions {
		current := runTrial(ctx, samples, filepath.Join(workdir, fmt.Sprintf("queue-%d.sqlite", index+1)), index+1)
		result.Trials = append(result.Trials, current)
		if err := ctx.Err(); err != nil {
			result.Errors = append(result.Errors, err.Error())
			break
		}
	}
	if err := os.RemoveAll(workdir); err != nil {
		result.Errors = append(result.Errors, fmt.Sprintf("remove temporary queue databases: %v", err))
	}
	result.After, err = hashFiles(paths)
	if err != nil {
		result.Errors = append(result.Errors, err.Error())
	}
	result.InputIntegrity = err == nil && slices.Equal(result.Before, result.After)
	for i, after := range result.After {
		if before := result.Before[i]; before != after {
			result.Errors = append(result.Errors, fmt.Sprintf("input SHA-256 changed: %s", before.Path))
		}
	}
	result.Summary = summarize(result.Trials)
	result.Accepted = result.InputIntegrity && len(result.Errors) == 0 &&
		len(result.Trials) == repetitions && result.Summary.Comparisons == repetitions*len(samples) &&
		result.Summary.Matched == result.Summary.Comparisons
	return result
}

func summarize(trials []trial) summary {
	result := summary{Outcomes: map[string]int{}}
	var sequential, queued []timing
	for _, current := range trials {
		sequential = append(sequential, current.Sequential)
		queued = append(queued, current.Queued)
		for _, row := range current.Cases {
			result.Comparisons++
			if len(row.Differences) == 0 {
				result.Matched++
				result.Outcomes[row.A.Result.Decision.Outcome]++
			}
		}
	}
	result.Sequential = summarizeTiming(sequential)
	result.Queued = summarizeTiming(queued)
	return result
}

func summarizeTiming(batches []timing) timingSummary {
	var batch, submit, queue, recompute []time.Duration
	for _, m := range batches {
		batch = append(batch, m.BatchNS)
		submit = append(submit, m.SubmitNS)
		queue = append(queue, m.QueueNS)
		recompute = append(recompute, m.RecomputeNS)
	}
	return timingSummary{stats(batch), stats(submit), stats(queue), stats(recompute)}
}

func stats(values []time.Duration) distribution {
	if len(values) == 0 {
		return distribution{}
	}
	slices.Sort(values)
	mid := len(values) / 2
	median := values[mid]
	if len(values)%2 == 0 {
		median = values[mid-1] + (median-values[mid-1])/2
	}
	return distribution{Min: values[0], Median: median, Max: values[len(values)-1]}
}
