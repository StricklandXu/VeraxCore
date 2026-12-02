package main

import "fmt"

type ratio struct {
	Numerator   int    `json:"numerator"`
	Denominator int    `json:"denominator"`
	SampleCount int    `json:"sample_count"`
	Display     string `json:"display"`
}

type counts struct {
	TP                 int `json:"tp"`
	FP                 int `json:"fp"`
	TN                 int `json:"tn"`
	FN                 int `json:"fn"`
	PositiveUnresolved int `json:"positive_unadjudicated"`
	NegativeUnresolved int `json:"negative_unadjudicated"`
	PositiveErrors     int `json:"positive_execution_errors"`
	NegativeErrors     int `json:"negative_execution_errors"`
}

type methodSummary struct {
	counts
	KnownOutcomes   map[string]int   `json:"known_raw_outcomes"`
	UnknownOutcomes map[string]int   `json:"unknown_raw_outcomes"`
	UnknownMissing  int              `json:"unknown_missing_source"`
	Metrics         map[string]ratio `json:"metrics"`
	knownMissing    int
}

type groupSummary struct {
	Kind          string        `json:"kind"`
	SampleCount   int           `json:"sample_count"`
	KnownPositive int           `json:"known_positive"`
	KnownNegative int           `json:"known_negative"`
	Unknown       int           `json:"unknown"`
	Single        methodSummary `json:"single"`
	Multi         methodSummary `json:"multi"`
}

func summarize(rows []sampleResult) []groupSummary {
	groups := make([]groupSummary, 0, 2)
	for _, kind := range []string{demo, synthetic} {
		group := groupSummary{Kind: kind, Single: newMethodSummary(), Multi: newMethodSummary()}
		for _, row := range rows {
			if row.Kind != kind {
				continue
			}
			group.SampleCount++
			switch row.Truth {
			case positive:
				group.KnownPositive++
			case negative:
				group.KnownNegative++
			case unknown:
				group.Unknown++
			}
			group.Single.add(row.Truth, row.Single)
			group.Multi.add(row.Truth, row.Multi)
		}
		group.Single.finish(group.KnownPositive, group.KnownNegative)
		group.Multi.finish(group.KnownPositive, group.KnownNegative)
		groups = append(groups, group)
	}
	return groups
}

func newMethodSummary() methodSummary {
	return methodSummary{KnownOutcomes: make(map[string]int), UnknownOutcomes: make(map[string]int),
		Metrics: make(map[string]ratio)}
}

func (summary *methodSummary) add(truth string, result methodResult) {
	outcome := executionError
	if result.Class != executionError {
		outcome = result.Raw.Outcome
	}
	if truth == unknown {
		summary.UnknownOutcomes[outcome]++
		if len(result.MissingSources) > 0 {
			summary.UnknownMissing++
		}
		return
	}
	summary.KnownOutcomes[outcome]++
	if len(result.MissingSources) > 0 {
		summary.knownMissing++
	}
	if truth == positive {
		switch result.Class {
		case positive:
			summary.TP++
		case negative:
			summary.FN++
		case unadjudicated:
			summary.PositiveUnresolved++
		case executionError:
			summary.PositiveErrors++
		}
	} else {
		switch result.Class {
		case positive:
			summary.FP++
		case negative:
			summary.TN++
		case unadjudicated:
			summary.NegativeUnresolved++
		case executionError:
			summary.NegativeErrors++
		}
	}
}

func (summary *methodSummary) finish(knownPositive, knownNegative int) {
	total := knownPositive + knownNegative
	summary.Metrics["detection_rate"] = fraction(summary.TP, knownPositive, total)
	summary.Metrics["false_positive_rate"] = fraction(summary.FP, knownNegative, total)
	summary.Metrics["adjudicable_rate"] = fraction(summary.TP+summary.FP+summary.TN+summary.FN, total, total)
	summary.Metrics["insufficient_evidence_rate"] = fraction(summary.KnownOutcomes["INSUFFICIENT_EVIDENCE"], total, total)
	summary.Metrics["missing_source"] = fraction(summary.knownMissing, total, total)
	summary.Metrics["conflict"] = fraction(summary.KnownOutcomes["CONFLICT"], total, total)
	summary.Metrics["suspected"] = fraction(summary.KnownOutcomes["SUSPECTED"], total, total)
	summary.Metrics["execution_errors"] = fraction(summary.PositiveErrors+summary.NegativeErrors, total, total)
}

func fraction(numerator, denominator, samples int) ratio {
	display := "N/A"
	if denominator != 0 {
		display = fmt.Sprintf("%.2f%%", 100*float64(numerator)/float64(denominator))
	}
	return ratio{numerator, denominator, samples, display}
}
