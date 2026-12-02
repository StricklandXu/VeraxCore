package replay

// EvaluateHTTPOnly applies the replay admission rule to the fixed direct HTTP
// source, preserving its original record index and ignoring companion evidence.
func EvaluateHTTPOnly(synthetic bool, records []Record) Report {
	result := Report{RuleID: DebugRuleID, Synthetic: synthetic,
		Evidence: []Evidence{}, Excluded: []ExcludedEvidence{}}
	count := 0
	ids := make(map[string]int)
	for _, record := range records {
		if record.Source == httpSource {
			count++
			ids[record.EvidenceID]++
		}
	}
	for index, record := range records {
		if record.Source != httpSource {
			continue
		}
		polarity, _, exclusion := record.observe(index, count, ids[record.EvidenceID], nucleiSource)
		if exclusion != (Explanation{}) {
			result.Excluded = append(result.Excluded, ExcludedEvidence{record.Reference, index, exclusion})
			continue
		}
		result.Evidence = append(result.Evidence, Evidence{record.Reference, polarity})
	}
	if count == 0 {
		return result.decide("MISSING_SOURCE", "http_missing", "归档没有直接 HTTP 来源的观测记录。")
	}
	if len(result.Evidence) == 0 {
		return result.decide("INSUFFICIENT_EVIDENCE", "http_evidence_excluded", "直接 HTTP 记录无法采纳，详见排除理由。")
	}
	if result.Evidence[0].Polarity == positive {
		return result.decide(positive, "http_positive", "直接 HTTP 观测为 HTTP 200，完整正文包含演示标记。")
	}
	return result.decide(negative, "http_negative", "直接 HTTP 观测已完成，完整正文未包含演示标记。")
}
