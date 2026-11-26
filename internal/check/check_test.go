package check

import (
	"testing"

	"veraxcore/internal/model"
)

func TestFailedOrAmbiguousEvidenceCannotPass(t *testing.T) {
	profile := model.Profile{Checks: []model.CheckRule{
		{ID: "port", Kind: model.PortClosed, Port: 3306},
		{ID: "debug", Kind: model.TemplateNotMatched, TemplateID: "demo"},
	}}
	ports := model.PortScan{
		Execution: model.ToolRun{Status: model.ExecutionSuccess},
		Ports:     []model.PortFact{{Protocol: "tcp", Port: 3306, State: "filtered"}},
	}
	vulnerabilities := model.VulnerabilityScan{Execution: model.ToolRun{Status: model.ExecutionTimeout}}
	for _, result := range Evaluate(profile, ports, vulnerabilities) {
		if result.Verdict != model.Unknown {
			t.Fatalf("invalid evidence passed: %+v", result)
		}
	}
	ports.Ports[0].State = "closed"
	ports.Execution.Status = model.ExecutionFailed
	if result := Evaluate(profile, ports, vulnerabilities)[0]; result.Verdict != model.Unknown {
		t.Fatal("partial facts from a failed scan must not pass")
	}
}
