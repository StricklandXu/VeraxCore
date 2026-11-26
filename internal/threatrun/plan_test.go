package threatrun

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var (
	demoModelPath = filepath.Join("..", "..", "configs", "p5-demo-threat-model.json")
	demoRulesPath = filepath.Join("..", "..", "configs", "p5-rules.json")
)

func TestBuildPlanUsesModelLinks(t *testing.T) {
	for _, test := range []struct {
		scenario, fixture, rule string
		sources                 []string
	}{
		{"debug-content-exposure", FixtureHTTP, "web-debug-not-exposed", []string{SourceHTTP, SourceHTTPWire}},
		{"unexpected-tcp-port-open", FixtureTCP, "demo-reserved-tcp-port-closed", []string{SourceTCP}},
	} {
		t.Run(test.scenario, func(t *testing.T) {
			plan, err := BuildPlan(demoModelPath, demoRulesPath, test.scenario)
			if err != nil {
				t.Fatal(err)
			}
			var sources []string
			for _, step := range plan.Steps {
				sources = append(sources, step.Source)
			}
			if plan.Fixture != test.fixture || plan.Rule.ID != test.rule || !slices.Equal(sources, test.sources) {
				t.Fatalf("unexpected execution plan: %+v", plan)
			}
			if plan.Entry.ID != plan.Scenario.EntryID || plan.Scenario.ATTACK.Status != "unmapped" {
				t.Fatalf("unexpected model binding: %+v", plan)
			}
		})
	}

	var config modelConfig
	if err := readConfig(demoModelPath, &config); err != nil {
		t.Fatal(err)
	}
	const renamed = "renamed-demo-scenario"
	config.Scenarios[0].ID = renamed
	plan, err := BuildPlan(writeConfig(t, config), demoRulesPath, renamed)
	if err != nil || plan.Rule.ID != "web-debug-not-exposed" {
		t.Fatalf("renaming a scenario with the same rule links should preserve its selection: %+v, %v", plan, err)
	}
}

func TestBuildPlanRejectsInvalidAssociationOrEntry(t *testing.T) {
	if _, err := BuildPlan(demoModelPath, demoRulesPath, "unknown"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown scenario: %v", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*modelConfig)
		want   string
	}{
		{"empty association", func(config *modelConfig) {
			config.Scenarios[0].CandidateRuleIDs = nil
		}, "no associated candidate rules"},
		{"wrong rule for entry", func(config *modelConfig) {
			config.Scenarios[0].CandidateRuleIDs = config.Scenarios[1].CandidateRuleIDs
		}, "does not match rule"},
		{"out of scope", func(config *modelConfig) {
			config.Entries[0].HostScope = "external"
		}, "requires host_scope"},
		{"arbitrary path", func(config *modelConfig) {
			config.Entries[0].Path = "/other"
		}, "does not match rule"},
		{"missing evidence source", func(config *modelConfig) {
			config.Scenarios[0].RequiredSources = []string{SourceHTTP}
		}, "evidence requirements do not match"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var config modelConfig
			if err := readConfig(demoModelPath, &config); err != nil {
				t.Fatal(err)
			}
			test.mutate(&config)
			_, err := BuildPlan(writeConfig(t, config), demoRulesPath, config.Scenarios[0].ID)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q in error: %v", test.want, err)
			}
		})
	}
}

func TestBuildPlanFiltersMappedCandidates(t *testing.T) {
	var config modelConfig
	if err := readConfig(demoModelPath, &config); err != nil {
		t.Fatal(err)
	}
	var rules ruleConfig
	if err := readConfig(demoRulesPath, &rules); err != nil {
		t.Fatal(err)
	}

	// This fictional technique is used only to exercise the filtering path.
	mapping := ATTACKMapping{
		Status: "mapped", Rationale: "synthetic filter test",
		Techniques: []Technique{{ID: "T9999", Rationale: "synthetic shared association"}},
	}
	scenario := &config.Scenarios[1]
	scenario.ATTACK = mapping
	if _, err := BuildPlan(writeConfig(t, config), demoRulesPath, scenario.ID); err == nil ||
		!strings.Contains(err.Error(), "no applicable rule") {
		t.Fatalf("expected no applicable rule error: %v", err)
	}

	mapped := rules.Rules[1]
	mapped.ID = "mapped-filter-test-rule"
	mapped.ATTACK = mapping
	rules.Rules = append(rules.Rules, mapped)
	scenario.CandidateRuleIDs = append(scenario.CandidateRuleIDs, mapped.ID)
	plan, err := BuildPlan(writeConfig(t, config), writeConfig(t, rules), scenario.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rule.ID != mapped.ID || len(plan.Candidates) != 2 || plan.Candidates[0].Decision != "excluded" ||
		plan.Candidates[1].Decision != "selected" {
		t.Fatalf("unexpected candidate decisions: %+v", plan)
	}
}

func writeConfig(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
