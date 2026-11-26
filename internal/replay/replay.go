// Package replay adjudicates archived evidence for the fixed VeraxCore demo check.
package replay

import "time"

const (
	// DebugRuleID identifies the demo check supported by Evaluate.
	DebugRuleID      = "web-debug-not-exposed"
	comparisonWindow = 30 * time.Second
	positive         = "POSITIVE"
	negative         = "NEGATIVE"
)

type Reference struct {
	Source     string `json:"source"`
	EvidenceID string `json:"evidence_id"`
	RawRef     string `json:"raw_ref"`
}

type Record struct {
	Reference
	RuleID     string         `json:"rule_id"`
	BatchID    string         `json:"batch_id"`
	ObservedAt string         `json:"observed_at"`
	Endpoint   Endpoint       `json:"endpoint"`
	Nuclei     *NucleiArchive `json:"nuclei,omitempty"`
	HTTP       *HTTPArchive   `json:"http,omitempty"`
}

type Explanation struct {
	ReasonCode string `json:"reason_code"`
	Reason     string `json:"reason"`
}

type Evidence struct {
	Reference
	Polarity string `json:"polarity"`
}

type ExcludedEvidence struct {
	Reference
	RecordIndex int `json:"record_index"`
	Explanation
}

type Report struct {
	RuleID    string `json:"rule_id"`
	Synthetic bool   `json:"synthetic"`
	Outcome   string `json:"outcome"`
	Explanation
	Evidence []Evidence         `json:"evidence"`
	Excluded []ExcludedEvidence `json:"excluded_evidence"`
}

type observation struct {
	batchID    string
	endpoint   Endpoint
	observedAt time.Time
}

// Evaluate uses the recorded times and preserves input order in both evidence lists.
func Evaluate(synthetic bool, records []Record) Report {
	return evaluate(synthetic, records, nucleiSource)
}

// EvaluateDemoHTTP applies the replay policy to the two native observations
// of the owned P5 fixture. The legacy replay still requires its Nuclei source.
func EvaluateDemoHTTP(synthetic bool, records []Record) Report {
	return evaluate(synthetic, records, httpWireSource)
}

func evaluate(synthetic bool, records []Record, companion string) Report {
	result := Report{
		RuleID: DebugRuleID, Synthetic: synthetic,
		Evidence: []Evidence{}, Excluded: []ExcludedEvidence{},
	}
	sources := make(map[string]int)
	ids := make(map[string]int)
	for _, record := range records {
		sources[record.Source]++
		ids[record.EvidenceID]++
	}
	var observations []observation
	for index, record := range records {
		polarity, observed, exclusion := record.observe(index, sources[record.Source], ids[record.EvidenceID], companion)
		if exclusion != (Explanation{}) {
			result.Excluded = append(result.Excluded, ExcludedEvidence{record.Reference, index, exclusion})
			continue
		}
		result.Evidence = append(result.Evidence, Evidence{record.Reference, polarity})
		observations = append(observations, observed)
	}

	const insufficient = "INSUFFICIENT_EVIDENCE"
	switch {
	case len(records) == 0:
		return result.decide(insufficient, "no_evidence", "没有提供任何来源的观测记录。")
	case len(result.Excluded) != 0:
		return result.decide(insufficient, "evidence_excluded", "已提供的记录中有无法采纳的证据，详见排除理由。")
	case len(observations) == 1:
		if result.Evidence[0].Polarity == positive {
			return result.decide("SUSPECTED", "single_positive", "仅有一个来源观察到 HTTP 200 和演示标记，另一来源未提供。")
		}
		return result.decide(insufficient, "single_negative", "仅有一个来源提供反证，另一来源未提供。")
	}

	first, second := observations[0], observations[1]
	switch {
	case first.batchID != second.batchID:
		return result.decide(insufficient, "batch_mismatch", "两份有效证据的观测批次不同。")
	case first.endpoint != second.endpoint:
		return result.decide(insufficient, "endpoint_mismatch", "两份有效证据的实际观测入口不同。")
	case first.observedAt.Sub(second.observedAt).Abs() > comparisonWindow:
		return result.decide(insufficient, "outside_time_window", "两份有效证据的观测时间相差超过 30 秒。")
	case result.Evidence[0].Polarity != result.Evidence[1].Polarity:
		return result.decide("CONFLICT", "opposing_evidence", "两份可比较的证据对同一入口是否返回 HTTP 200 且包含演示标记给出了相反结果。")
	case result.Evidence[0].Polarity == positive:
		return result.decide("CONFIRMED", "both_positive", "两份可比较的正证均表明该演示入口的 GET /debug 返回 HTTP 200 且正文包含演示标记。")
	default:
		return result.decide("NO_FINDING", "both_negative", "两份可比较的反证均支持本次演示条件下未发现该标记。")
	}
}

func (result Report) decide(outcome, code, reason string) Report {
	result.Outcome = outcome
	result.Explanation = Explanation{code, reason}
	return result
}
