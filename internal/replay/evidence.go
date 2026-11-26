package replay

import (
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"veraxcore/internal/demofixture"
	"veraxcore/internal/model"
	"veraxcore/internal/scanner"
)

const (
	nucleiSource   = "nuclei"
	httpSource     = "http"
	httpWireSource = "http_wire"
	templateID     = "veraxcore-debug-exposure"
	templatePath   = "templates/demo-debug.yaml"
	debugMarker    = demofixture.DebugMarker
)

type Endpoint struct {
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Method string `json:"method"`
	Path   string `json:"path"`
}

type NucleiPlan struct {
	TemplateID   string   `json:"template_id"`
	TemplatePath string   `json:"template_path"`
	Endpoint     Endpoint `json:"endpoint"`
}

type NucleiArchive struct {
	Plan            NucleiPlan            `json:"plan"`
	ExecutionStatus model.ExecutionStatus `json:"execution_status"`
	ExitCode        *int                  `json:"exit_code"`
	Stdout          *string               `json:"stdout"`
	Stderr          *string               `json:"stderr"`
}

type HTTPArchive struct {
	ExecutionStatus model.ExecutionStatus `json:"execution_status"`
	StatusCode      int                   `json:"status_code"`
	Body            *string               `json:"body"`
	BodyComplete    bool                  `json:"body_complete"`
	Redirected      *bool                 `json:"redirected"`
}

func (record Record) observe(index, sourceCount, idCount int, companion string) (string, observation, Explanation) {
	var empty observation
	archiveName := record.Source
	if archiveName == httpWireSource {
		archiveName = httpSource
	}
	expectedRef := "#/records/" + strconv.Itoa(index) + "/" + archiveName
	switch {
	case record.Source != companion && record.Source != httpSource:
		if companion == httpWireSource {
			return "", empty, Explanation{"unsupported_source", "来源必须是 http 或 http_wire。"}
		}
		return "", empty, Explanation{"unsupported_source", "来源必须是 nuclei 或 http。"}
	case record.RawRef != expectedRef:
		return "", empty, Explanation{"invalid_raw_ref", "原始记录引用必须为 " + expectedRef + "。"}
	case record.Source == nucleiSource && record.Nuclei == nil,
		archiveName == httpSource && record.HTTP == nil:
		return "", empty, Explanation{"raw_ref_archive_missing", "原始记录引用 " + expectedRef + " 对应的存档不存在或为 null。"}
	case sourceCount > 1:
		return "", empty, Explanation{"duplicate_source", "同一来源存在多条记录，无法确定应采纳哪一条。"}
	case strings.TrimSpace(record.EvidenceID) == "" || strings.TrimSpace(record.BatchID) == "":
		return "", empty, Explanation{"missing_metadata", "缺少证据 ID 或观测批次 ID。"}
	case idCount > 1:
		return "", empty, Explanation{"duplicate_evidence_id", "证据 ID 与另一记录重复。"}
	case record.RuleID != DebugRuleID:
		return "", empty, Explanation{"wrong_rule", "核查项必须是 web-debug-not-exposed。"}
	}
	observedAt, err := time.Parse(time.RFC3339, record.ObservedAt)
	if err != nil {
		return "", empty, Explanation{"invalid_observed_at", "观测时间须为含时区的 RFC3339 时间。"}
	}
	endpoint := record.Endpoint.normalized()
	if !endpoint.isDebugEntry() {
		return "", empty, Explanation{"endpoint_out_of_scope", "实际入口须为带主机和有效端口的 HTTP(S) GET /debug。"}
	}
	observed := observation{record.BatchID, endpoint, observedAt}
	switch {
	case record.Source == nucleiSource && record.Nuclei != nil && record.HTTP == nil:
		polarity, exclusion := record.Nuclei.classify(endpoint)
		return polarity, observed, exclusion
	case archiveName == httpSource && record.HTTP != nil && record.Nuclei == nil:
		polarity, exclusion := record.HTTP.classify()
		return polarity, observed, exclusion
	default:
		return "", empty, Explanation{"invalid_source_archive", "记录必须且只能包含与来源对应的存档。"}
	}
}

func (archive NucleiArchive) classify(endpoint Endpoint) (string, Explanation) {
	if archive.Plan.TemplateID != templateID || archive.Plan.TemplatePath != templatePath ||
		archive.Plan.Endpoint.normalized() != endpoint {
		return "", Explanation{"nuclei_plan_mismatch", "Nuclei 计划中的固定模板或请求入口与观测记录不符。"}
	}
	if archive.ExecutionStatus != model.ExecutionSuccess || archive.ExitCode == nil || *archive.ExitCode != 0 {
		return "", Explanation{"nuclei_execution_incomplete", "Nuclei 缺少成功执行状态或退出码 0。"}
	}
	if archive.Stdout == nil || archive.Stderr == nil {
		return "", Explanation{"nuclei_streams_missing", "Nuclei 缺少 stdout 或 stderr 存档。"}
	}
	findings, err := scanner.ParseNucleiSingleRequestOutput(*archive.Stdout, *archive.Stderr, templateID)
	if err != nil {
		return "", Explanation{"nuclei_output_unverified", "无法验证 Nuclei 命中或单请求完成证据。 " + err.Error()}
	}
	for _, finding := range findings {
		if !endpoint.matchesURL(finding.MatchedAt) {
			return "", Explanation{"nuclei_match_endpoint_mismatch", "Nuclei 的 matched-at 与实际观测入口不符。"}
		}
	}
	if len(findings) == 0 {
		return negative, Explanation{}
	}
	return positive, Explanation{}
}

func (archive HTTPArchive) classify() (string, Explanation) {
	switch {
	case archive.ExecutionStatus != model.ExecutionSuccess:
		return "", Explanation{"http_execution_incomplete", "HTTP 观测未成功完成。"}
	case archive.Redirected == nil:
		return "", Explanation{"http_redirect_state_missing", "HTTP 存档缺少是否跟随重定向的记录。"}
	case *archive.Redirected || archive.StatusCode >= 300 && archive.StatusCode < 400:
		return "", Explanation{"http_redirect", "HTTP 观测收到或跟随了重定向。"}
	case !archive.BodyComplete || archive.Body == nil:
		return "", Explanation{"http_body_incomplete", "HTTP 存档缺少完整响应正文。"}
	case archive.StatusCode != 200 && archive.StatusCode != 404:
		return "", Explanation{"http_status_out_of_scope", "HTTP 状态码须为 200 或 404。"}
	}
	if !strings.Contains(*archive.Body, debugMarker) {
		return negative, Explanation{}
	}
	if archive.StatusCode == 200 {
		return positive, Explanation{}
	}
	return "", Explanation{"http_unclassified_response", "HTTP 404 正文包含演示标记，无法归入约定的正证或反证。"}
}

func (endpoint Endpoint) normalized() Endpoint {
	endpoint.Scheme = strings.ToLower(endpoint.Scheme)
	endpoint.Host = strings.ToLower(endpoint.Host)
	if addr, err := netip.ParseAddr(endpoint.Host); err == nil && addr.Zone() == "" {
		endpoint.Host = addr.String()
	}
	return endpoint
}

func (endpoint Endpoint) isDebugEntry() bool {
	if (endpoint.Scheme != "http" && endpoint.Scheme != "https") || endpoint.Port < 1 || endpoint.Port > 65535 ||
		endpoint.Method != "GET" || endpoint.Path != "/debug" || endpoint.Host == "" {
		return false
	}
	if addr, err := netip.ParseAddr(endpoint.Host); err == nil {
		return addr.Zone() == ""
	}
	return !strings.ContainsAny(endpoint.Host, ":/\\?#@[]%") &&
		!strings.ContainsFunc(endpoint.Host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

func (endpoint Endpoint) matchesURL(raw string) bool {
	location, err := url.Parse(raw)
	if err != nil || location.Host == "" || location.User != nil || location.ForceQuery || location.RawQuery != "" ||
		strings.Contains(raw, "#") || strings.HasSuffix(location.Host, ":") {
		return false
	}
	port := 80
	if location.Scheme == "https" {
		port = 443
	}
	if explicit := location.Port(); explicit != "" {
		port, err = strconv.Atoi(explicit)
		if err != nil {
			return false
		}
	}
	matched := Endpoint{location.Scheme, location.Hostname(), port, "GET", location.EscapedPath()}
	return endpoint == matched.normalized()
}
