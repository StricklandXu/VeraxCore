// Package model contains the structured data shared by the application modules.
package model

import "time"

type ExecutionStatus string

const (
	ExecutionSuccess  ExecutionStatus = "success"
	ExecutionFailed   ExecutionStatus = "failed"
	ExecutionTimeout  ExecutionStatus = "timeout"
	ExecutionCanceled ExecutionStatus = "canceled"
)

type Verdict string

const (
	Compliant    Verdict = "compliant"
	NonCompliant Verdict = "non_compliant"
	Unknown      Verdict = "unknown"
)

type Target struct {
	URL       string `json:"url"`
	Host      string `json:"host"`
	AssetType string `json:"asset_type"`
}

type ToolRun struct {
	Tool       string          `json:"tool"`
	Status     ExecutionStatus `json:"status"`
	ExitCode   int             `json:"exit_code"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	Error      string          `json:"error,omitempty"`
	Stdout     string          `json:"stdout"`
	Stderr     string          `json:"stderr"`
}

type PortFact struct {
	Host     string `json:"host"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	State    string `json:"state"`
	Service  string `json:"service,omitempty"`
}

type Finding struct {
	TemplateID string `json:"template_id"`
	Name       string `json:"name"`
	Severity   string `json:"severity"`
	MatchedAt  string `json:"matched_at"`
}

type PortScan struct {
	Execution ToolRun    `json:"execution"`
	Ports     []PortFact `json:"ports"`
}

type VulnerabilityScan struct {
	Execution ToolRun   `json:"execution"`
	Findings  []Finding `json:"findings"`
}

type CheckKind string

const (
	PortClosed         CheckKind = "port_closed"
	TemplateNotMatched CheckKind = "template_not_matched"
)

type CheckRule struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Kind       CheckKind `json:"kind"`
	Port       int       `json:"port,omitempty"`
	TemplateID string    `json:"template_id,omitempty"`
}

type Profile struct {
	AssetType string `json:"asset_type"`
	Nmap      struct {
		Ports []int `json:"ports"`
	} `json:"nmap"`
	Nuclei struct {
		Templates []string `json:"templates"`
		Tags      []string `json:"tags"`
	} `json:"nuclei"`
	Checks []CheckRule `json:"checks"`
}

type CheckResult struct {
	RuleID   string  `json:"rule_id"`
	Name     string  `json:"name"`
	Verdict  Verdict `json:"verdict"`
	Expected string  `json:"expected"`
	Observed string  `json:"observed"`
	Reason   string  `json:"reason"`
}

type Report struct {
	ID         string            `json:"id"`
	Target     Target            `json:"target"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
	Status     string            `json:"status"` // completed or partial; independent of verdicts.
	Nmap       PortScan          `json:"nmap"`
	Nuclei     VulnerabilityScan `json:"nuclei"`
	Checks     []CheckResult     `json:"checks"`
}
