// Package check compares expected conditions with valid, structured observations.
package check

import (
	"fmt"

	"veraxcore/internal/model"
)

// Evaluate is a pure function: it does not execute tools or access persistence.
func Evaluate(profile model.Profile, ports model.PortScan, vulnerabilities model.VulnerabilityScan) []model.CheckResult {
	results := make([]model.CheckResult, 0, len(profile.Checks))
	for _, rule := range profile.Checks {
		result := model.CheckResult{RuleID: rule.ID, Name: rule.Name, Verdict: model.Unknown}
		switch rule.Kind {
		case model.PortClosed:
			result = evaluateTCPBaseline(rule, ports, "Nmap")
		case model.TemplateNotMatched:
			result.Expected = rule.TemplateID + " not matched"
			if vulnerabilities.Execution.Status != model.ExecutionSuccess {
				result.Reason = "Nuclei 未成功完成：" + vulnerabilities.Execution.Error
				break
			}
			result.Verdict, result.Observed, result.Reason = model.Compliant, "no match", "本次选定检查正常完成且未命中"
			for _, finding := range vulnerabilities.Findings {
				if finding.TemplateID == rule.TemplateID {
					result.Verdict, result.Observed, result.Reason = model.NonCompliant, finding.MatchedAt, "本次检查命中了不应暴露的页面"
					break
				}
			}
		default:
			result.Reason = "不支持的规则类型"
		}
		results = append(results, result)
	}
	return results
}

// EvaluateTCPBaseline interprets a fixed TCP observation independently of its collector.
func EvaluateTCPBaseline(rule model.CheckRule, ports model.PortScan) model.CheckResult {
	return evaluateTCPBaseline(rule, ports, "TCP 观测")
}

func evaluateTCPBaseline(rule model.CheckRule, ports model.PortScan, collector string) model.CheckResult {
	result := model.CheckResult{RuleID: rule.ID, Name: rule.Name, Verdict: model.Unknown,
		Expected: fmt.Sprintf("TCP %d closed", rule.Port)}
	if ports.Execution.Status != model.ExecutionSuccess {
		result.Reason = collector + " 未成功完成：" + ports.Execution.Error
		return result
	}
	result.Reason = "没有足够的端口状态证据"
	for _, fact := range ports.Ports {
		if fact.Port != rule.Port || fact.Protocol != "tcp" {
			continue
		}
		result.Observed = fact.State
		switch fact.State {
		case "closed":
			result.Verdict, result.Reason = model.Compliant, "已明确观察到端口关闭"
		case "open":
			result.Verdict, result.Reason = model.NonCompliant, "已观察到不应开放的端口"
		default:
			result.Reason = "当前状态不足以确认端口开放或关闭"
		}
		break
	}
	return result
}
