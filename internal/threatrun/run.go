package threatrun

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"veraxcore/internal/check"
	"veraxcore/internal/model"
	"veraxcore/internal/replay"
	"veraxcore/internal/threatreport"
)

// ValidateFault checks the one supported demo fault before opening storage.
func ValidateFault(plan Plan, fault string) error {
	if fault == "" || fault == SourceHTTPWire && plan.Fixture == FixtureHTTP {
		return nil
	}
	return fmt.Errorf("fault %q requires the planned http_wire observation", fault)
}

// Execute runs only the selected plan steps. The task ID also identifies its
// evidence directory, including originals from attempted but failed steps.
func Execute(ctx context.Context, store *Store, archiveRoot string, plan Plan, fault string) (RunRecord, error) {
	if err := ValidateFault(plan, fault); err != nil {
		return RunRecord{}, err
	}
	if err := validatePlan(plan); err != nil {
		return RunRecord{}, err
	}
	id := "p5-" + strings.ToLower(rand.Text())
	if err := store.Start(ctx, RunRecord{ID: id, Plan: plan, StartedAt: time.Now().UTC()}); err != nil {
		return RunRecord{}, err
	}
	// A canceled observation must still leave a truthful record in SQLite.
	persist := context.WithoutCancel(ctx)
	b := batch{id: id, directory: filepath.Join(archiveRoot, id), plan: plan}
	status, decision, problem := b.run(ctx, persist, store, fault)
	decision.Provenance = &Provenance{Environment: localDemo, EvidenceOrigin: unavailable, FaultMode: fault}
	if b.archived {
		decision.Provenance.EvidenceOrigin = captured
	}
	if err := store.Finish(persist, id, time.Now().UTC(), status, decision, problem); err != nil {
		return RunRecord{}, fmt.Errorf("task %s: %w (run error: %s)", id, err, problem)
	}
	return store.Get(persist, id)
}

func validatePlan(plan Plan) error {
	steps, err := plan.Rule.observations(plan.Entry, plan.Scenario.RequiredSources)
	if err != nil || !slices.Equal(steps, plan.Steps) || plan.Rule.Fixture != plan.Fixture ||
		(plan.Rule.Kind == RuleDebug && (plan.Fixture != FixtureHTTP || plan.Rule.ID != replay.DebugRuleID)) ||
		(plan.Rule.Kind == RuleTCP && plan.Fixture != FixtureTCP) {
		return fmt.Errorf("plan does not match the fixed demo observation contract")
	}
	return nil
}

type batch struct {
	id        string
	directory string
	plan      Plan
	endpoint  replay.Endpoint
	http      []replay.Record
	tcp       tcpObservation
	succeeded int
	archived  bool
}

func (b *batch) run(ctx, persist context.Context, store *Store, fault string) (RunStatus, Decision, string) {
	if err := ctx.Err(); err != nil {
		return b.cannotDecide(err)
	}
	if err := b.prepareDirectory(); err != nil {
		return b.cannotDecide(err)
	}
	demo, err := startFixtures()
	if err != nil {
		return b.cannotDecide(err)
	}
	defer demo.close()
	b.endpoint = demo.HTTP
	if b.plan.Fixture == FixtureTCP {
		b.endpoint = demo.TCP
	}
	if err := store.Bind(persist, b.id, b.endpoint); err != nil {
		return b.cannotDecide(err)
	}
	if _, _, err := b.archive("fixture.json", demo); err != nil {
		return b.cannotDecide(err)
	}

	var issue string
	for index, step := range b.plan.Steps {
		if err := ctx.Err(); err != nil {
			issue = err.Error()
			break
		}
		if err := b.executeStep(ctx, persist, store, index+1, step, fault == step.Source); err != nil {
			issue = err.Error()
			break
		}
	}
	decision, err := b.decide(fault != "")
	if err != nil {
		return b.cannotDecide(err)
	}
	status := RunCompleted
	switch {
	case b.succeeded == 0:
		status = RunFailed
	case b.succeeded != len(b.plan.Steps):
		status = RunPartial
	}
	return status, decision, issue
}

func (b *batch) prepareDirectory() error {
	if err := os.MkdirAll(filepath.Dir(b.directory), 0755); err != nil {
		return fmt.Errorf("create evidence root: %w", err)
	}
	if err := os.Mkdir(b.directory, 0755); err != nil {
		return fmt.Errorf("create batch evidence directory: %w", err)
	}
	return nil
}

func (b *batch) executeStep(ctx, persist context.Context, store *Store, position int, step Step, fault bool) error {
	result := StepRecord{Position: position, ID: step.ID, Source: step.Source, StartedAt: time.Now().UTC()}
	if err := store.StartStep(persist, b.id, result); err != nil {
		return err
	}
	observation, cancel := context.WithTimeout(ctx, observationTimeout)
	defer cancel()
	var sourceStatus model.ExecutionStatus
	var raw any
	pointer := "#/http"
	evidenceID := b.id + "-" + step.Source
	switch step.Source {
	case SourceHTTP, SourceHTTPWire:
		capture := observeHTTP(observation, b.id, step.Source, b.endpoint, fault)
		raw, sourceStatus, result.Error = capture, capture.HTTP.ExecutionStatus, capture.Error
		b.http = append(b.http, capture.replayRecord(b.plan.Rule.ID, len(b.http)))
	case SourceTCP:
		b.tcp = observeTCP(observation, b.id, b.endpoint)
		raw, sourceStatus, result.Error = b.tcp, b.tcp.Scan.Execution.Status, b.tcp.Scan.Execution.Error
		pointer = "#/observation"
	}
	result.Status = StepFailed
	ref, _, err := b.archive(step.Source+".json", raw)
	if err != nil {
		result.Status = StepMissing
		result.Error = err.Error()
		if step.Source == SourceTCP {
			b.tcp.Scan.Execution.Status, b.tcp.Scan.Execution.Error = model.ExecutionFailed, result.Error
		} else {
			b.http[len(b.http)-1].HTTP.ExecutionStatus = model.ExecutionFailed
		}
	} else {
		b.archived = true
		ref.Pointer, ref.EvidenceID = pointer, evidenceID
		result.Evidence = []EvidenceRef{ref}
		if sourceStatus == model.ExecutionSuccess {
			result.Status = StepSuccess
		}
	}
	result.FinishedAt = time.Now().UTC()
	if err := store.FinishStep(persist, b.id, result); err != nil {
		return err
	}
	if result.Status == StepSuccess {
		b.succeeded++
	}
	return nil
}

func (b *batch) decide(synthetic bool) (Decision, error) {
	if b.plan.Rule.Kind == RuleTCP {
		return decideTCP(b.plan.Rule, b.endpoint.Port, b.tcp.Scan)
	}
	if b.http == nil {
		b.http = []replay.Record{}
	}
	ref, raw, err := b.archive("replay.input.json", struct {
		Synthetic bool            `json:"synthetic"`
		Records   []replay.Record `json:"records"`
	}{synthetic, b.http})
	if err != nil {
		return Decision{}, err
	}
	result := replay.EvaluateDemoHTTP(synthetic, b.http)
	verdict := threatreport.WithReferences(result, ref.Path, raw)
	return decideHTTP(verdict)
}

func decideTCP(rule Rule, port int, scan model.PortScan) (Decision, error) {
	if scan.Execution.Status == "" {
		scan.Execution.Error = "未取得观测"
	}
	result := check.EvaluateTCPBaseline(model.CheckRule{ID: rule.ID, Name: rule.Name,
		Kind: model.PortClosed, Port: port}, scan)
	details, err := json.Marshal(result)
	return Decision{RuleID: result.RuleID, Outcome: string(result.Verdict), Reason: result.Reason,
		Expected: result.Expected, Observed: result.Observed, Details: details}, err
}

func decideHTTP(verdict threatreport.Verdict) (Decision, error) {
	details, err := json.Marshal(verdict)
	return Decision{RuleID: verdict.RuleID, Outcome: verdict.Outcome, ReasonCode: verdict.ReasonCode,
		Reason: verdict.Reason, Details: details}, err
}

func (b *batch) cannotDecide(err error) (RunStatus, Decision, string) {
	outcome := "INSUFFICIENT_EVIDENCE"
	if b.plan.Rule.Kind == RuleTCP {
		outcome = string(model.Unknown)
	}
	status := RunFailed
	if b.succeeded != 0 {
		status = RunPartial
	}
	return status, Decision{RuleID: b.plan.Rule.ID, Outcome: outcome, ReasonCode: "run_incomplete",
		Reason: "运行未能完成或保存裁决所需的证据。"}, err.Error()
}

func (b *batch) archive(name string, value any) (EvidenceRef, []byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return EvidenceRef{}, nil, err
	}
	raw = append(raw, '\n')
	file, err := os.CreateTemp(b.directory, ".capture-*")
	if err != nil {
		return EvidenceRef{}, nil, fmt.Errorf("archive %s: %w", name, err)
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(raw)
	closeErr := file.Close()
	path := filepath.Join(b.directory, name)
	for _, err := range []error{writeErr, closeErr} {
		if err != nil {
			return EvidenceRef{}, nil, fmt.Errorf("archive %s: %w", name, err)
		}
	}
	if err := os.Rename(file.Name(), path); err != nil {
		return EvidenceRef{}, nil, fmt.Errorf("archive %s: %w", name, err)
	}
	return EvidenceRef{Path: filepath.ToSlash(path), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}, raw, nil
}
