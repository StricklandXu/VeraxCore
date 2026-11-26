package scanner

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"veraxcore/internal/executor"
	"veraxcore/internal/model"
)

type Nuclei struct {
	Executor executor.ToolExecutor
	Binary   string
	Timeout  time.Duration
	Env      []string
}

func (scanner Nuclei) Scan(ctx context.Context, target model.Target, profile model.Profile) model.VulnerabilityScan {
	ids := templateIDs(profile)
	args := []string{
		"-u", target.URL, "-t", strings.Join(profile.Nuclei.Templates, ","),
		"-tags", strings.Join(profile.Nuclei.Tags, ","), "-id", strings.Join(ids, ","),
		"-jsonl", "-stats-json", "-stats-interval", "1", "-nc", "-duc", "-ni", "-no-stdin",
		"-timeout", "3", "-retries", "0", "-dr",
	}
	result, err := scanner.Executor.Execute(ctx, executor.Command{Name: scanner.Binary, Args: args, Env: scanner.Env, Timeout: scanner.Timeout})
	scan := model.VulnerabilityScan{Execution: execution("nuclei", result, err), Findings: []model.Finding{}}
	if err != nil {
		return scan
	}
	findings, err := ParseNucleiOutput(result.Stdout, result.Stderr, ids)
	// Preserve valid findings even if the rest of the scan cannot be trusted.
	scan.Findings = findings
	if err != nil {
		invalidOutput(&scan.Execution, fmt.Errorf("parse Nuclei: %w", err))
	}
	return scan
}

func templateIDs(profile model.Profile) []string {
	var ids []string
	for _, rule := range profile.Checks {
		if rule.Kind == model.TemplateNotMatched && !slices.Contains(ids, rule.TemplateID) {
			ids = append(ids, rule.TemplateID)
		}
	}
	return ids
}

type nucleiEvent struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name     string `json:"name"`
		Severity string `json:"severity"`
	} `json:"info"`
	MatchedAt string          `json:"matched-at"`
	Errors    json.RawMessage `json:"errors"`
	Requests  json.RawMessage `json:"requests"`
	Templates json.RawMessage `json:"templates"`
	Total     json.RawMessage `json:"total"`
}

type nucleiStats struct {
	Errors, Requests, Templates, Total int
}

// ParseNucleiOutput requires completion statistics as well as finding JSONL.
// Empty output, missing templates and request errors are never treated as a pass.
func ParseNucleiOutput(stdout, stderr string, expectedIDs []string) ([]model.Finding, error) {
	findings, _, err := parseNucleiOutput(stdout, stderr, expectedIDs)
	return findings, err
}

// ParseNucleiSingleRequestOutput also binds completion to exactly one request.
func ParseNucleiSingleRequestOutput(stdout, stderr, expectedID string) ([]model.Finding, error) {
	findings, stats, err := parseNucleiOutput(stdout, stderr, []string{expectedID})
	if err != nil {
		return findings, err
	}
	if stats.Total != 1 || stats.Requests != 1 {
		return findings, fmt.Errorf("completion statistics do not describe exactly one request")
	}
	return findings, nil
}

func parseNucleiOutput(stdout, stderr string, expectedIDs []string) ([]model.Finding, *nucleiStats, error) {
	findings := []model.Finding{}
	var latest *nucleiStats
	for _, stream := range []struct {
		text     string
		isOutput bool
	}{{stdout, true}, {stderr, false}} {
		lines := bufio.NewScanner(strings.NewReader(stream.text))
		lines.Buffer(make([]byte, 4096), 4*1024*1024)
		for lines.Scan() {
			line := strings.TrimSpace(lines.Text())
			if line == "" {
				continue
			}
			if !strings.HasPrefix(line, "{") {
				if stream.isOutput {
					return findings, nil, fmt.Errorf("unexpected non-JSON finding output")
				}
				if strings.Contains(line, "[ERR]") || strings.Contains(line, "[FTL]") {
					return findings, nil, fmt.Errorf("tool reported an error: %s", line)
				}
				continue
			}
			var event nucleiEvent
			if err := json.Unmarshal([]byte(line), &event); err != nil {
				return findings, nil, fmt.Errorf("invalid JSON line: %w", err)
			}
			if event.TemplateID != "" {
				if !slices.Contains(expectedIDs, event.TemplateID) || event.MatchedAt == "" {
					return findings, nil, fmt.Errorf("unexpected template ID or missing match location")
				}
				findings = append(findings, model.Finding{TemplateID: event.TemplateID, Name: event.Info.Name, Severity: event.Info.Severity, MatchedAt: event.MatchedAt})
				continue
			}
			if len(event.Requests) != 0 {
				stats := new(nucleiStats)
				fields := []struct {
					raw         json.RawMessage
					destination *int
				}{{event.Errors, &stats.Errors}, {event.Requests, &stats.Requests}, {event.Templates, &stats.Templates}, {event.Total, &stats.Total}}
				for _, field := range fields {
					value, err := strconv.Atoi(strings.Trim(string(field.raw), "\""))
					if err != nil || value < 0 {
						return findings, nil, fmt.Errorf("invalid or missing completion statistics")
					}
					*field.destination = value
				}
				latest = stats
			} else if stream.isOutput {
				return findings, nil, fmt.Errorf("unrecognized finding output")
			}
		}
		if err := lines.Err(); err != nil {
			return findings, nil, err
		}
	}
	if latest == nil || len(expectedIDs) == 0 || latest.Templates != len(expectedIDs) || latest.Total < 1 || latest.Requests < latest.Total || latest.Errors != 0 {
		return findings, nil, fmt.Errorf("no reliable completion evidence: expected templates must load and all requests must finish without errors")
	}
	return findings, latest, nil
}
