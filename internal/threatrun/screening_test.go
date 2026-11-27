package threatrun

import (
	"path/filepath"
	"strings"
	"testing"
)

var (
	screeningModelPath = filepath.Join("..", "..", "testdata", "p7", "synthetic-screening-model.json")
	screeningRulesPath = filepath.Join("..", "..", "testdata", "p7", "synthetic-screening-rules.json")
)

func TestBuildPlanJointScreening(t *testing.T) {
	const (
		informationDisclosure = "共同归类为 STRIDE Information Disclosure"
		tampering             = "共同归类为 STRIDE Tampering"
		strideMismatch        = "STRIDE 类别不同"
		missingSTRIDEBasis    = "规则缺少有依据的 STRIDE 分类"
		legacySTRIDESkipped   = "旧规则未声明 STRIDE 分类"
		sharedT9001           = "共同关联 ATT&CK T9001"
		sharedT9002           = "共同关联 ATT&CK T9002"
		techniqueMismatch     = "没有共同的 ATT&CK 技术关联"
		unmappedRule          = "规则未映射"
		unmappedScenario      = "跳过 ATT&CK 筛选"
	)
	type expectedCandidate struct {
		id, decision, strideReason, attackReason string
	}
	for _, test := range []struct {
		scenario, selected string
		candidates         []expectedCandidate
	}{
		{"synthetic-baseline", "both", []expectedCandidate{
			{"both", "selected", informationDisclosure, sharedT9001},
			{"stride-only", "excluded", informationDisclosure, techniqueMismatch},
			{"attack-only", "excluded", strideMismatch, sharedT9001},
			{"unmapped", "excluded", informationDisclosure, unmappedRule},
			{"missing-stride-basis", "excluded", missingSTRIDEBasis, sharedT9001},
			{"legacy-no-stride", "eligible", legacySTRIDESkipped, sharedT9001},
		}},
		{"synthetic-change-stride", "attack-only", []expectedCandidate{
			{"both", "excluded", strideMismatch, sharedT9001},
			{"stride-only", "excluded", strideMismatch, techniqueMismatch},
			{"attack-only", "selected", tampering, sharedT9001},
			{"unmapped", "excluded", strideMismatch, unmappedRule},
			{"missing-stride-basis", "excluded", missingSTRIDEBasis, sharedT9001},
			{"legacy-no-stride", "eligible", legacySTRIDESkipped, sharedT9001},
		}},
		{"synthetic-change-attack", "stride-only", []expectedCandidate{
			{"both", "excluded", informationDisclosure, techniqueMismatch},
			{"stride-only", "selected", informationDisclosure, sharedT9002},
			{"attack-only", "excluded", strideMismatch, techniqueMismatch},
			{"unmapped", "excluded", informationDisclosure, unmappedRule},
			{"missing-stride-basis", "excluded", missingSTRIDEBasis, techniqueMismatch},
			{"legacy-no-stride", "excluded", legacySTRIDESkipped, techniqueMismatch},
		}},
		{"synthetic-attack-unmapped", "both", []expectedCandidate{
			{"both", "selected", informationDisclosure, unmappedScenario},
			{"stride-only", "eligible", informationDisclosure, unmappedScenario},
			{"attack-only", "excluded", strideMismatch, unmappedScenario},
			{"unmapped", "eligible", informationDisclosure, unmappedScenario},
			{"missing-stride-basis", "excluded", missingSTRIDEBasis, unmappedScenario},
			{"legacy-no-stride", "eligible", legacySTRIDESkipped, unmappedScenario},
		}},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			plan, err := BuildPlan(screeningModelPath, screeningRulesPath, test.scenario)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Rule.ID != test.selected || len(plan.Candidates) != len(test.candidates) {
				t.Fatalf("selected %q among %d candidates, want %q among %d", plan.Rule.ID, len(plan.Candidates), test.selected, len(test.candidates))
			}
			for i, want := range test.candidates {
				got := plan.Candidates[i]
				t.Logf("%s %s: %s", got.Rule.ID, got.Decision, got.Reason)
				if got.Rule.ID != want.id || got.Decision != want.decision ||
					!strings.Contains(got.Reason, want.strideReason) || !strings.Contains(got.Reason, want.attackReason) {
					t.Errorf("candidate %d = %+v, want %+v", i, got, want)
				}
			}
		})
	}
}

func TestBuildPlanReportsExcludedCandidateReasons(t *testing.T) {
	var config modelConfig
	if err := readConfig(screeningModelPath, &config); err != nil {
		t.Fatal(err)
	}
	scenario := &config.Scenarios[0]
	scenario.CandidateRuleIDs = []string{"stride-only", "attack-only", "missing-stride-basis"}
	_, err := BuildPlan(writeConfig(t, config), screeningRulesPath, scenario.ID)
	if err == nil || !strings.Contains(err.Error(), "no applicable rule after STRIDE and ATT&CK filtering") {
		t.Fatalf("expected all candidates to be excluded, got %v", err)
	}
	for _, text := range []string{"stride-only:", "attack-only:", "missing-stride-basis:", "STRIDE 类别不同", "没有共同的 ATT&CK 技术关联", "规则缺少有依据的 STRIDE 分类"} {
		if !strings.Contains(err.Error(), text) {
			t.Errorf("diagnostic lacks %q: %v", text, err)
		}
	}
	t.Log(err)
}

func TestBuildPlanRejectsMissingTechniqueBasis(t *testing.T) {
	var rules ruleConfig
	if err := readConfig(screeningRulesPath, &rules); err != nil {
		t.Fatal(err)
	}
	rules.Rules[0].ATTACK.Techniques[0].Rationale = ""
	_, err := BuildPlan(screeningModelPath, writeConfig(t, rules), "synthetic-baseline")
	if err == nil || !strings.Contains(err.Error(), `rule "both": invalid, duplicate or unjustified ATT&CK technique "T9001"`) {
		t.Fatalf("expected missing technique basis to be rejected, got %v", err)
	}
	t.Log(err)
}
