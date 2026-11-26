package threatrun

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"veraxcore/internal/jsoncheck"
	"veraxcore/internal/model"
	"veraxcore/internal/replay"
	"veraxcore/internal/threatreport"
)

const (
	localDemo         = "local_demo"
	captured          = "captured"
	unavailable       = "unavailable"
	legacyUnspecified = "legacy_unspecified"
)

type Provenance struct {
	Environment    string `json:"environment"`
	EvidenceOrigin string `json:"evidence_origin"`
	FaultMode      string `json:"fault_mode,omitempty"`
}

type ReplayedRun struct {
	Mode              string        `json:"mode"`
	TaskID            string        `json:"task_id"`
	RecordedRunStatus RunStatus     `json:"recorded_run_status"`
	Provenance        Provenance    `json:"provenance"`
	StoredOutcome     string        `json:"stored_outcome"`
	MatchesStored     bool          `json:"matches_stored"`
	VerifiedOriginals []EvidenceRef `json:"verified_originals"`
	Decision          Decision      `json:"decision"`
}

// Recompute verifies the step originals and reapplies the selected rule offline.
// The stored verdict is only used for comparison and provenance metadata.
func Recompute(run RunRecord) (ReplayedRun, error) {
	switch run.Status {
	case RunCompleted, RunPartial, RunFailed:
	default:
		return ReplayedRun{}, fmt.Errorf("task %q is not finished", run.ID)
	}
	if run.Decision == nil || len(run.Steps) == 0 {
		return ReplayedRun{}, fmt.Errorf("task %q has no archived step observations to replay", run.ID)
	}
	if err := validatePlan(run.Plan); err != nil {
		return ReplayedRun{}, err
	}
	if run.Status == RunCompleted && len(run.Steps) != len(run.Plan.Steps) {
		return ReplayedRun{}, fmt.Errorf("task %q is missing recorded steps", run.ID)
	}
	e := run.Endpoint
	entry := run.Plan.Entry
	if e.Host != loopback || e.Port < 1 || e.Port > 65535 || e.Port == 3306 ||
		e.Scheme != entry.Scheme || e.Method != entry.Method || e.Path != entry.Path {
		return ReplayedRun{}, fmt.Errorf("task %q has an invalid bound demo endpoint", run.ID)
	}
	provenance := Provenance{Environment: localDemo, EvidenceOrigin: legacyUnspecified}
	if run.Decision.Provenance != nil {
		provenance = *run.Decision.Provenance
	}
	records := make([]replay.Record, 0, len(run.Steps))
	originals := make([]EvidenceRef, 0, len(run.Steps))
	var tcp model.PortScan
	for i, step := range run.Steps {
		if i >= len(run.Plan.Steps) || step.Position != i+1 || step.ID != run.Plan.Steps[i].ID ||
			step.Source != run.Plan.Steps[i].Source || step.StartedAt.Before(run.StartedAt) ||
			step.FinishedAt.IsZero() || step.FinishedAt.Before(step.StartedAt) || step.FinishedAt.After(run.FinishedAt) ||
			(run.Status == RunCompleted && step.Status != StepSuccess) {
			return ReplayedRun{}, fmt.Errorf("task %q has an invalid recorded step at position %d", run.ID, i+1)
		}
		ref, raw, err := readOriginal(run.ID, step)
		if err != nil {
			return ReplayedRun{}, fmt.Errorf("task %q step %q: %w", run.ID, step.ID, err)
		}
		if step.Source == SourceTCP {
			tcp, err = verifyTCPOriginal(raw, run, step)
		} else {
			var observation httpObservation
			observation, err = verifyHTTPOriginal(raw, run, step)
			if err == nil {
				records = append(records, observation.replayRecord(run.Plan.Rule.ID, len(records)))
			}
		}
		if err != nil {
			return ReplayedRun{}, fmt.Errorf("task %q step %q: %w", run.ID, step.ID, err)
		}
		originals = append(originals, ref)
	}
	var decision Decision
	var err error
	if run.Plan.Rule.Kind == RuleTCP {
		decision, err = decideTCP(run.Plan.Rule, e.Port, tcp)
	} else {
		// Legacy P5 always wrote true; keep its replay flag without inferring origin.
		synthetic := provenance.FaultMode != "" || provenance.EvidenceOrigin == legacyUnspecified
		verdict := replay.EvaluateDemoHTTP(synthetic, records)
		decision, err = decideHTTP(withOriginalReferences(verdict, originals))
	}
	if err != nil {
		return ReplayedRun{}, err
	}
	recorded := run.Decision
	matches := decision.RuleID == recorded.RuleID && decision.Outcome == recorded.Outcome &&
		decision.ReasonCode == recorded.ReasonCode && decision.Reason == recorded.Reason &&
		decision.Expected == recorded.Expected && decision.Observed == recorded.Observed
	return ReplayedRun{Mode: "recomputed", TaskID: run.ID, RecordedRunStatus: run.Status, Provenance: provenance,
		StoredOutcome: recorded.Outcome, MatchesStored: matches, VerifiedOriginals: originals, Decision: decision}, nil
}

func readOriginal(taskID string, step StepRecord) (EvidenceRef, []byte, error) {
	if len(step.Evidence) != 1 || (step.Status != StepSuccess && step.Status != StepFailed) {
		return EvidenceRef{}, nil, fmt.Errorf("original evidence unavailable")
	}
	ref := step.Evidence[0]
	member := "http"
	if step.Source == SourceTCP {
		member = "observation"
	}
	if ref.Pointer != "#/"+member || ref.EvidenceID != taskID+"-"+step.Source ||
		filepath.Base(ref.Path) != step.Source+".json" || filepath.Base(filepath.Dir(ref.Path)) != taskID {
		return EvidenceRef{}, nil, fmt.Errorf("invalid original evidence reference")
	}
	info, err := os.Stat(ref.Path)
	if err != nil {
		return EvidenceRef{}, nil, fmt.Errorf("original evidence unavailable: %w", err)
	}
	const limit = 1 << 20
	if !info.Mode().IsRegular() || info.Size() > limit {
		return EvidenceRef{}, nil, fmt.Errorf("invalid original evidence file")
	}
	file, err := os.Open(ref.Path)
	if err != nil {
		return EvidenceRef{}, nil, fmt.Errorf("original evidence unavailable: %w", err)
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return EvidenceRef{}, nil, err
	}
	if len(raw) > limit || fmt.Sprintf("%x", sha256.Sum256(raw)) != ref.SHA256 {
		return EvidenceRef{}, nil, fmt.Errorf("original evidence SHA-256 mismatch")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return EvidenceRef{}, nil, fmt.Errorf("invalid original evidence JSON: %w", err)
	}
	if err := jsoncheck.RejectDuplicateKeys(raw); err != nil {
		return EvidenceRef{}, nil, fmt.Errorf("invalid original evidence JSON: %w", err)
	}
	payload := bytes.TrimSpace(fields[member])
	if len(payload) == 0 || payload[0] != '{' {
		return EvidenceRef{}, nil, fmt.Errorf("original evidence pointer %s does not resolve to an object", ref.Pointer)
	}
	return ref, raw, nil
}

func verifyHTTPOriginal(raw []byte, run RunRecord, step StepRecord) (httpObservation, error) {
	var observation httpObservation
	if err := json.Unmarshal(raw, &observation); err != nil {
		return observation, err
	}
	if observation.BatchID != run.ID || observation.Source != step.Source || observation.Endpoint != run.Endpoint ||
		observation.ObservedAt.Before(step.StartedAt) || observation.ObservedAt.After(step.FinishedAt) ||
		!matchesStepStatus(step.Status, observation.HTTP.ExecutionStatus) ||
		(step.Status == StepSuccess && observation.Peer != endpointAddress(run.Endpoint)) {
		return observation, fmt.Errorf("HTTP original does not match the recorded step")
	}
	return observation, nil
}

func verifyTCPOriginal(raw []byte, run RunRecord, step StepRecord) (model.PortScan, error) {
	var observation tcpObservation
	if err := json.Unmarshal(raw, &observation); err != nil {
		return model.PortScan{}, err
	}
	scan := observation.Scan
	if observation.BatchID != run.ID || observation.Endpoint != run.Endpoint || scan.Execution.Tool != SourceTCP ||
		scan.Execution.StartedAt.Before(step.StartedAt) || scan.Execution.FinishedAt.Before(scan.Execution.StartedAt) ||
		scan.Execution.FinishedAt.After(step.FinishedAt) || !matchesStepStatus(step.Status, scan.Execution.Status) ||
		(step.Status == StepSuccess && len(scan.Ports) != 1) {
		return model.PortScan{}, fmt.Errorf("TCP original does not match the recorded step")
	}
	for _, port := range scan.Ports {
		if port.Host != run.Endpoint.Host || port.Port != run.Endpoint.Port || port.Protocol != "tcp" ||
			(port.State == "open" && observation.Peer != endpointAddress(run.Endpoint)) {
			return model.PortScan{}, fmt.Errorf("TCP fact does not match the bound demo endpoint")
		}
	}
	return scan, nil
}

func matchesStepStatus(step StepStatus, observation model.ExecutionStatus) bool {
	if step == StepSuccess {
		return observation == model.ExecutionSuccess
	}
	return observation == model.ExecutionFailed || observation == model.ExecutionTimeout || observation == model.ExecutionCanceled
}

func withOriginalReferences(report replay.Report, originals []EvidenceRef) threatreport.Verdict {
	refs := make(map[string]EvidenceRef, len(originals))
	for _, ref := range originals {
		refs[ref.EvidenceID] = ref
	}
	result := threatreport.Verdict{Report: report,
		Evidence: make([]threatreport.EvidenceRef, 0, len(report.Evidence)),
		Excluded: make([]threatreport.ExcludedRef, 0, len(report.Excluded))}
	for _, item := range report.Evidence {
		ref := refs[item.EvidenceID]
		item.RawRef = ref.Pointer
		result.Evidence = append(result.Evidence, threatreport.EvidenceRef{
			Evidence: item, Archive: threatreport.ArchiveRef{Path: ref.Path, SHA256: ref.SHA256},
		})
	}
	for _, item := range report.Excluded {
		ref := refs[item.EvidenceID]
		item.RawRef = ref.Pointer
		result.Excluded = append(result.Excluded, threatreport.ExcludedRef{
			ExcludedEvidence: item, Archive: threatreport.ArchiveRef{Path: ref.Path, SHA256: ref.SHA256}, RecordPointer: "#",
		})
	}
	return result
}
