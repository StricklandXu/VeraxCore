package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"veraxcore/internal/threatreview"
	"veraxcore/internal/threatrun"
)

func compareCase(input sample, a, b observation) []string {
	differences := []string{}
	if a.Error != "" {
		differences = append(differences, "A replay: "+a.Error)
	}
	if b.Error != "" {
		differences = append(differences, "B queue: "+b.Error)
	}
	if b.Review == nil {
		return append(differences, "B did not return a stored review")
	}
	if b.Review.SourceTaskID != input.TaskID {
		differences = append(differences, fmt.Sprintf("B source_task_id: expected %s, got %s", input.TaskID, b.Review.SourceTaskID))
	}
	if b.Review.Status != threatreview.Completed {
		differences = append(differences, fmt.Sprintf("B status: expected completed, got %s (%s)", b.Review.Status, b.Review.Error))
	}
	if a.Result == nil || b.Review.Result == nil {
		return append(differences, fmt.Sprintf("replay result present: A=%t B=%t", a.Result != nil, b.Review.Result != nil))
	}
	for i, result := range []*threatrun.ReplayedRun{a.Result, b.Review.Result} {
		arm := []string{"A", "B"}[i]
		if result.Decision.Outcome != input.Outcome {
			differences = append(differences, fmt.Sprintf("%s /decision/outcome: expected %s, got %s", arm, input.Outcome, result.Decision.Outcome))
		}
		if result.StoredOutcome != input.Outcome || !result.MatchesStored {
			differences = append(differences, fmt.Sprintf("%s stored_outcome=%q, matches_stored=%t, expected outcome %q and match", arm, result.StoredOutcome, result.MatchesStored, input.Outcome))
		}
	}
	return append(differences, resultDifferences(*a.Result, *b.Review.Result)...)
}

func resultDifferences(a, b threatrun.ReplayedRun) []string {
	var values [2]any
	for i, replay := range []threatrun.ReplayedRun{a, b} {
		raw, err := json.Marshal(replay)
		if err != nil {
			return []string{fmt.Sprintf("encode replay result %d for comparison: %v", i+1, err)}
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(&values[i]); err != nil {
			return []string{fmt.Sprintf("decode replay result %d for comparison: %v", i+1, err)}
		}
	}
	return diffValue("", values[0], values[1])
}

// diffValue returns the JSON Pointers that differ. Both values are in the report.
func diffValue(path string, a, b any) []string {
	var differences []string
	switch left := a.(type) {
	case map[string]any:
		right, ok := b.(map[string]any)
		if !ok {
			return []string{path}
		}
		keys := slices.AppendSeq(slices.Collect(maps.Keys(left)), maps.Keys(right))
		slices.Sort(keys)
		for _, key := range slices.Compact(keys) {
			child := path + "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(key)
			l, lOK := left[key]
			r, rOK := right[key]
			if lOK != rOK {
				differences = append(differences, child)
				continue
			}
			differences = append(differences, diffValue(child, l, r)...)
		}
	case []any:
		right, ok := b.([]any)
		if !ok {
			return []string{path}
		}
		for i := range max(len(left), len(right)) {
			child := fmt.Sprintf("%s/%d", path, i)
			if i >= len(left) || i >= len(right) {
				differences = append(differences, child)
				continue
			}
			differences = append(differences, diffValue(child, left[i], right[i])...)
		}
	default:
		if a != b {
			return []string{path}
		}
	}
	return differences
}
