// Command verax-truth compares two offline methods on the frozen demo corpus.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"veraxcore/internal/replay"
)

const (
	unadjudicated  = "UNADJUDICATED"
	executionError = "EXECUTION_ERROR"
)

type methodResult struct {
	Class          string         `json:"class"`
	Raw            *replay.Report `json:"raw_output,omitempty"`
	MissingSources []string       `json:"missing_sources"`
	Error          string         `json:"error,omitempty"`
}

type sampleResult struct {
	sample
	Single methodResult `json:"single"`
	Multi  methodResult `json:"multi"`
}

type experimentReport struct {
	ReferenceCommit string                    `json:"reference_commit"`
	RuleID          string                    `json:"rule_id"`
	SingleSource    string                    `json:"single_source"`
	ManifestPath    string                    `json:"manifest_path"`
	ManifestSHA256  string                    `json:"manifest_sha256"`
	Accepted        bool                      `json:"accepted"`
	InputIntegrity  bool                      `json:"input_integrity"`
	Files           map[string]integrityCheck `json:"files"`
	Samples         []sampleResult            `json:"samples"`
	Summary         []groupSummary            `json:"summary"`
}

func main() {
	flags := flag.NewFlagSet("verax-truth", flag.ExitOnError)
	manifestPath := flags.String("manifest", "testdata/ground-truth/manifest.json", "frozen sample manifest")
	outputDir := flags.String("out", "", "new output directory (default: unique directory under .runtime/acceptance)")
	flags.Parse(os.Args[1:])
	if flags.NArg() != 0 {
		flags.Usage()
		os.Exit(2)
	}
	if err := run(*manifestPath, *outputDir, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(manifestPath, outputDir string, stdout io.Writer) error {
	manifestBytes, err := os.ReadFile(manifestPath)
	if err != nil {
		return err
	}
	input, err := loadManifest(manifestBytes)
	if err != nil {
		return err
	}
	if outputDir == "" {
		root := filepath.Join(".runtime", "acceptance")
		if err := os.MkdirAll(root, 0755); err != nil {
			return err
		}
		outputDir, err = os.MkdirTemp(root, "task5-truth-")
	} else {
		err = os.Mkdir(outputDir, 0755)
	}
	if err != nil {
		return err
	}

	manifestSHA := sha(manifestBytes)
	checks := map[string]integrityCheck{
		manifestPath: {FrozenSHA256: manifestSHA, SHA256Before: manifestSHA},
	}
	prepared, err := prepareSamples(input.Samples, outputDir, checks)
	if err != nil {
		return err
	}
	result := experimentReport{
		ReferenceCommit: input.ReferenceCommit, RuleID: input.RuleID, SingleSource: input.SingleSource,
		ManifestPath: manifestPath, ManifestSHA256: manifestSHA, Files: checks, Accepted: true,
	}
	for _, item := range prepared {
		row := evaluateSample(item)
		result.Samples = append(result.Samples, row)
		if row.Single.Class == executionError || row.Multi.Class == executionError {
			result.Accepted = false
		}
	}
	result.InputIntegrity = verifyAfter(checks)
	result.Accepted = result.Accepted && result.InputIntegrity
	result.Summary = summarize(result.Samples)
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	outputPath := filepath.Join(outputDir, "results.json")
	if err := os.WriteFile(outputPath, append(data, '\n'), 0644); err != nil {
		return err
	}
	fmt.Fprintln(stdout, filepath.ToSlash(outputPath))
	if !result.Accepted {
		return fmt.Errorf("archive evaluation or input integrity failed; see %s", outputPath)
	}
	return nil
}

func evaluateSample(item preparedSample) sampleResult {
	row := sampleResult{sample: item.sample}
	isSynthetic, records, err := replay.ReadInput(bytes.NewReader(item.data))
	if err == nil && isSynthetic != (item.Kind == synthetic) {
		err = fmt.Errorf("archive synthetic flag disagrees with sample kind")
	}
	if err == nil {
		for index, record := range records {
			if record.BatchID != item.OriginalBatch {
				err = fmt.Errorf("record %d batch %q disagrees with frozen batch %q", index, record.BatchID, item.OriginalBatch)
				break
			}
		}
	}
	if err != nil {
		row.Single = methodResult{Class: executionError, Error: err.Error()}
		row.Multi = row.Single
		return row
	}
	row.Single = classify(replay.EvaluateHTTPOnly(isSynthetic, records), missingSources(records, fixedSource))
	row.Multi = classify(replay.Evaluate(isSynthetic, records), missingSources(records, fixedSource, companionSource))
	return row
}

func missingSources(records []replay.Record, sources ...string) []string {
	present := make(map[string]bool)
	for _, record := range records {
		present[record.Source] = true
	}
	missing := []string{}
	for _, source := range sources {
		if !present[source] {
			missing = append(missing, source)
		}
	}
	return missing
}

func classify(raw replay.Report, missing []string) methodResult {
	result := methodResult{Raw: &raw, MissingSources: missing}
	switch raw.Outcome {
	case positive, "CONFIRMED":
		result.Class = positive
	case negative, "NO_FINDING":
		result.Class = negative
	case "MISSING_SOURCE", "INSUFFICIENT_EVIDENCE", "SUSPECTED", "CONFLICT":
		result.Class = unadjudicated
	default:
		result.Class = executionError
		result.Error = fmt.Sprintf("unexpected raw outcome %q", raw.Outcome)
	}
	return result
}
