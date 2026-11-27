// Package threatrun plans and records read-only observations of its built-in demo.
package threatrun

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"veraxcore/internal/jsoncheck"
	"veraxcore/internal/replay"
	"veraxcore/internal/threatreport"
)

const (
	RuleDebug = "debug_marker_absent"
	RuleTCP   = "port_closed"

	FixtureHTTP = "demo-debug-http"
	FixtureTCP  = "demo-reserved-tcp"

	SourceHTTP     = "http"
	SourceHTTPWire = "http_wire"
	SourceTCP      = "tcp_listener"
)

type Plan struct {
	Asset           threatreport.Asset `json:"asset"`
	Entry           threatreport.Entry `json:"entry"`
	Fixture         string             `json:"fixture"`
	Scenario        Scenario           `json:"scenario"`
	Candidates      []Candidate        `json:"candidates"`
	Rule            Rule               `json:"rule"`
	SelectionReason string             `json:"selection_reason"`
	Steps           []Step             `json:"steps"`
}

type Scenario struct {
	threatreport.Scenario
	STRIDE           Classification `json:"stride"`
	ATTACK           ATTACKMapping  `json:"attack"`
	CandidateRuleIDs []string       `json:"candidate_rule_ids"`
	RequiredSources  []string       `json:"required_sources"`
}

type Classification struct {
	Category  string `json:"category,omitempty"`
	Rationale string `json:"rationale"`
}

type ATTACKMapping struct {
	Status     string      `json:"status"`
	Rationale  string      `json:"rationale"`
	Techniques []Technique `json:"techniques,omitempty"`
}

type Technique struct {
	ID        string `json:"id"`
	Rationale string `json:"rationale"`
}

type Rule struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Kind    string          `json:"kind"`
	Fixture string          `json:"fixture"`
	STRIDE  *Classification `json:"stride,omitempty"`
	ATTACK  ATTACKMapping   `json:"attack"`
}

type Candidate struct {
	Rule     Rule   `json:"rule"`
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type Step struct {
	ID                  string `json:"id"`
	Source              string `json:"source"`
	Description         string `json:"description"`
	EvidenceRequirement string `json:"evidence_requirement"`
}

type modelConfig struct {
	Asset     threatreport.Asset   `json:"asset"`
	Entries   []threatreport.Entry `json:"entries"`
	Scenarios []Scenario           `json:"scenarios"`
}

type ruleConfig struct {
	Rules []Rule `json:"rules"`
}

// BuildPlan reads and validates configuration without reserving a listener or writing storage.
func BuildPlan(modelPath, rulesPath, scenarioID string) (Plan, error) {
	var config modelConfig
	if err := readConfig(modelPath, &config); err != nil {
		return Plan{}, fmt.Errorf("read threat model: %w", err)
	}
	scenario, entry, err := config.selectScenario(scenarioID)
	if err != nil {
		return Plan{}, err
	}
	var rules ruleConfig
	if err := readConfig(rulesPath, &rules); err != nil {
		return Plan{}, fmt.Errorf("read demo rules: %w", err)
	}
	catalog, err := rules.index()
	if err != nil {
		return Plan{}, err
	}

	plan := Plan{Asset: config.Asset, Entry: entry, Scenario: scenario}
	seen := make(map[string]bool)
	for _, id := range scenario.CandidateRuleIDs {
		rule, ok := catalog[id]
		if !ok || seen[id] {
			return Plan{}, fmt.Errorf("scenario %q references an unknown or duplicate rule %q", scenarioID, id)
		}
		seen[id] = true
		steps, err := rule.observations(entry, scenario.RequiredSources)
		if err != nil {
			return Plan{}, err
		}
		strideMatch, strideReason := scenario.STRIDE.match(rule.STRIDE)
		attackMatch, attackReason := scenario.ATTACK.match(rule.ATTACK)
		match := strideMatch && attackMatch
		rationale := "规则与场景显式关联，入口和证据匹配。" + strideReason + attackReason
		candidate := Candidate{Rule: rule, Decision: "excluded", Reason: rationale}
		if match && plan.Rule.ID == "" {
			candidate.Decision = "selected"
			plan.Rule, plan.Fixture, plan.Steps = rule, rule.Fixture, steps
			plan.SelectionReason = rationale + " 按配置次序选择首个适用规则。"
		} else if match {
			candidate.Decision = "eligible"
			candidate.Reason += " 配置中已有更早的适用规则。"
		}
		plan.Candidates = append(plan.Candidates, candidate)
	}
	if plan.Rule.ID == "" {
		reasons := make([]string, 0, len(plan.Candidates))
		for _, candidate := range plan.Candidates {
			reasons = append(reasons, fmt.Sprintf("%s: %s", candidate.Rule.ID, candidate.Reason))
		}
		return Plan{}, fmt.Errorf("scenario %q has no applicable rule after STRIDE and ATT&CK filtering: %s",
			scenarioID, strings.Join(reasons, " "))
	}
	return plan, nil
}

func (config modelConfig) selectScenario(id string) (Scenario, threatreport.Entry, error) {
	var selected Scenario
	scenarios := make(map[string]bool)
	for _, scenario := range config.Scenarios {
		if !validID(scenario.ID) || scenarios[scenario.ID] {
			return Scenario{}, threatreport.Entry{}, fmt.Errorf("scenario IDs must be nonempty and unique")
		}
		scenarios[scenario.ID] = true
		if scenario.ID == id {
			selected = scenario
		}
	}
	if selected.ID == "" {
		return Scenario{}, threatreport.Entry{}, fmt.Errorf("scenario %q not found in threat model", id)
	}
	if len(selected.CandidateRuleIDs) == 0 {
		return Scenario{}, threatreport.Entry{}, fmt.Errorf("scenario %q has no associated candidate rules", id)
	}
	if selected.CheckID != "" {
		return Scenario{}, threatreport.Entry{}, fmt.Errorf("scenario %q must use candidate_rule_ids for rule association", id)
	}
	if strings.TrimSpace(selected.STRIDE.Rationale) == "" {
		return Scenario{}, threatreport.Entry{}, fmt.Errorf("scenario %q requires a STRIDE rationale", id)
	}
	if err := selected.ATTACK.validate(); err != nil {
		return Scenario{}, threatreport.Entry{}, fmt.Errorf("scenario %q: %w", id, err)
	}

	var selectedEntry threatreport.Entry
	entries := make(map[string]bool)
	for _, entry := range config.Entries {
		if !validID(entry.ID) || entries[entry.ID] {
			return Scenario{}, threatreport.Entry{}, fmt.Errorf("entry IDs must be nonempty and unique")
		}
		entries[entry.ID] = true
		if entry.ID == selected.EntryID {
			selectedEntry = entry
		}
	}
	if err := threatreport.ValidateContext(config.Asset, selectedEntry, selected.Scenario); err != nil {
		return Scenario{}, threatreport.Entry{}, err
	}
	return selected, selectedEntry, nil
}

func (config ruleConfig) index() (map[string]Rule, error) {
	rules := make(map[string]Rule, len(config.Rules))
	for _, rule := range config.Rules {
		if !validID(rule.ID) || strings.TrimSpace(rule.Name) == "" || rules[rule.ID].ID != "" {
			return nil, fmt.Errorf("rule IDs and names must be nonempty; IDs must be unique")
		}
		if err := rule.ATTACK.validate(); err != nil {
			return nil, fmt.Errorf("rule %q: %w", rule.ID, err)
		}
		switch {
		case rule.Kind == RuleDebug && rule.ID == replay.DebugRuleID && rule.Fixture == FixtureHTTP,
			rule.Kind == RuleTCP && rule.Fixture == FixtureTCP:
			rules[rule.ID] = rule
		default:
			return nil, fmt.Errorf("rule %q uses an unsupported kind or demo fixture", rule.ID)
		}
	}
	return rules, nil
}

func (rule Rule) observations(entry threatreport.Entry, requiredSources []string) ([]Step, error) {
	var steps []Step
	switch {
	case rule.Kind == RuleDebug && entry.Scheme == "http" && entry.Method == "GET" && entry.Path == "/debug":
		steps = []Step{
			{
				ID: "read-debug-http", Source: SourceHTTP,
				Description:         "使用 HTTP 客户端对本批次的内置回环演示执行 GET /debug。",
				EvidenceRequirement: "保留状态码与完整正文，记录是否重定向，供核对固定调试标记。",
			},
			{
				ID: "read-debug-http-wire", Source: SourceHTTPWire,
				Description:         "通过独立连接读取同一演示入口的 HTTP 响应。",
				EvidenceRequirement: "保留独立读取的状态码与完整正文，记录是否重定向；两个来源须为同一入口、同一批次且相隔不超过 30 秒。",
			},
		}
	case rule.Kind == RuleTCP && entry.Scheme == "tcp" && entry.Method == "OBSERVE" && entry.Path == "reserved-port":
		steps = []Step{
			{
				ID: "observe-reserved-tcp", Source: SourceTCP,
				Description:         "观测本批次内置回环演示所预留的实验监听端口。",
				EvidenceRequirement: "保留实际端口与 TCP 状态，由端口应关闭基线判定。",
			},
		}
	default:
		return nil, fmt.Errorf("entry %q does not match rule %q", entry.ID, rule.ID)
	}
	if len(requiredSources) != len(steps) {
		return nil, fmt.Errorf("scenario evidence requirements do not match rule %q", rule.ID)
	}
	for _, step := range steps {
		if !slices.Contains(requiredSources, step.Source) {
			return nil, fmt.Errorf("scenario evidence requirements for rule %q must include %q", rule.ID, step.Source)
		}
	}
	return steps, nil
}

var techniqueID = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

func (classification Classification) match(rule *Classification) (bool, string) {
	category := strings.TrimSpace(classification.Category)
	switch {
	case category == "":
		return true, "场景尚无 STRIDE 分类，跳过 STRIDE 筛选。"
	case rule == nil:
		return true, "旧规则未声明 STRIDE 分类，跳过 STRIDE 筛选。"
	case strings.TrimSpace(rule.Category) == "" || strings.TrimSpace(rule.Rationale) == "":
		return false, "规则缺少有依据的 STRIDE 分类。"
	case strings.TrimSpace(rule.Category) != category:
		return false, fmt.Sprintf("STRIDE 类别不同，场景为 %s，规则为 %s。", category, strings.TrimSpace(rule.Category))
	default:
		return true, fmt.Sprintf("规则与场景共同归类为 STRIDE %s，双方均有分类依据。", category)
	}
}

func (mapping ATTACKMapping) validate() error {
	if strings.TrimSpace(mapping.Rationale) == "" {
		return fmt.Errorf("ATT&CK mapping requires a rationale")
	}
	switch mapping.Status {
	case "unmapped":
		if len(mapping.Techniques) != 0 {
			return fmt.Errorf("unmapped ATT&CK mapping cannot specify techniques")
		}
	case "mapped":
		if len(mapping.Techniques) == 0 {
			return fmt.Errorf("mapped ATT&CK mapping requires techniques with rationale")
		}
		seen := make(map[string]bool)
		for _, technique := range mapping.Techniques {
			if !techniqueID.MatchString(technique.ID) || seen[technique.ID] || strings.TrimSpace(technique.Rationale) == "" {
				return fmt.Errorf("invalid, duplicate or unjustified ATT&CK technique %q", technique.ID)
			}
			seen[technique.ID] = true
		}
	default:
		return fmt.Errorf("unsupported ATT&CK mapping status %q", mapping.Status)
	}
	return nil
}

func (mapping ATTACKMapping) match(rule ATTACKMapping) (bool, string) {
	if mapping.Status == "unmapped" {
		return true, "场景的 ATT&CK 状态为未映射，跳过 ATT&CK 筛选。"
	}
	if rule.Status == "unmapped" {
		return false, "场景要求共同的 ATT&CK 技术关联，规则未映射。"
	}
	for _, scenarioTechnique := range mapping.Techniques {
		for _, ruleTechnique := range rule.Techniques {
			if scenarioTechnique.ID == ruleTechnique.ID {
				return true, fmt.Sprintf("规则与场景共同关联 ATT&CK %s，双方均有技术依据。", scenarioTechnique.ID)
			}
		}
	}
	return false, "规则与场景没有共同的 ATT&CK 技术关联。"
}

func validID(id string) bool {
	return id != "" && id == strings.TrimSpace(id)
}

func readConfig(path string, target any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := jsoncheck.CheckLowercaseKeys(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return fmt.Errorf("expected exactly one JSON object")
	}
	return nil
}
