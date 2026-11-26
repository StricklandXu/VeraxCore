package threatreport

import (
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"

	"veraxcore/internal/jsoncheck"
	"veraxcore/internal/replay"
)

type Asset struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Entry struct {
	ID        string `json:"id"`
	AssetID   string `json:"asset_id"`
	HostScope string `json:"host_scope"`
	Scheme    string `json:"scheme"`
	Method    string `json:"method"`
	Path      string `json:"path"`
}

type Scenario struct {
	ID                 string `json:"id"`
	EntryID            string `json:"entry_id"`
	Description        string `json:"description"`
	AccessPrecondition string `json:"access_precondition"`
	ExpectedState      string `json:"expected_state"`
	Rationale          string `json:"rationale"`
	EvidenceScope      string `json:"evidence_scope"`
	CheckID            string `json:"check_id,omitempty"`
}

type threatModel struct {
	Asset    Asset    `json:"asset"`
	Entry    Entry    `json:"entry"`
	Scenario Scenario `json:"scenario"`
}

func readModel(path, scenarioID string) (threatModel, error) {
	file, err := os.Open(path)
	if err != nil {
		return threatModel{}, fmt.Errorf("read threat model: %w", err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return threatModel{}, fmt.Errorf("invalid threat model JSON: %w", err)
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return threatModel{}, fmt.Errorf("expected one threat model JSON object")
	}
	if err := jsoncheck.RejectDuplicateKeys(raw); err != nil {
		return threatModel{}, fmt.Errorf("invalid threat model JSON: %w", err)
	}
	if err := validateModelFields(raw); err != nil {
		return threatModel{}, fmt.Errorf("invalid threat model JSON: %w", err)
	}
	var model threatModel
	if err := json.Unmarshal(raw, &model); err != nil {
		return threatModel{}, fmt.Errorf("invalid threat model JSON: %w", err)
	}

	selected := model.Scenario
	switch {
	case selected.ID == "" || selected.ID != scenarioID:
		return threatModel{}, fmt.Errorf("scenario %q not found in threat model", scenarioID)
	case strings.TrimSpace(selected.CheckID) == "":
		return threatModel{}, fmt.Errorf("scenario %q has no associated check", scenarioID)
	case selected.CheckID != replay.DebugRuleID:
		return threatModel{}, fmt.Errorf("scenario %q associates unsupported check %q", scenarioID, selected.CheckID)
	}
	if err := ValidateContext(model.Asset, model.Entry, selected); err != nil {
		return threatModel{}, err
	}
	return model, nil
}

// ValidateContext checks the shared asset, loopback entry and threat scenario fields.
// Callers validate rule association and the supported observation mechanism separately.
func ValidateContext(asset Asset, entry Entry, selected Scenario) error {
	switch {
	case entry.ID == "" || selected.EntryID != entry.ID:
		return fmt.Errorf("scenario %q does not reference the model entry", selected.ID)
	case asset.ID == "" || entry.AssetID != asset.ID:
		return fmt.Errorf("entry %q does not reference the model asset", entry.ID)
	case strings.TrimSpace(asset.Name) == "":
		return fmt.Errorf("asset %q requires a name", asset.ID)
	case entry.HostScope != "loopback":
		return fmt.Errorf("entry %q requires host_scope %q", entry.ID, "loopback")
	case entry.Scheme == "" || entry.Method == "" || entry.Path == "":
		return fmt.Errorf("entry %q requires scheme, method and path", entry.ID)
	case strings.TrimSpace(selected.Description) == "" || strings.TrimSpace(selected.AccessPrecondition) == "" ||
		strings.TrimSpace(selected.ExpectedState) == "" || strings.TrimSpace(selected.Rationale) == "" ||
		strings.TrimSpace(selected.EvidenceScope) == "":
		return fmt.Errorf("scenario %q requires description, access_precondition, expected_state, rationale and evidence_scope", selected.ID)
	}
	return nil
}

// validateModelFields checks exact field names after duplicates have been ruled out.
func validateModelFields(raw json.RawMessage) error {
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sections); err != nil || sections == nil {
		return fmt.Errorf("expected a JSON object at $")
	}
	fieldsBySection := map[string][]string{
		"asset":    {"id", "name"},
		"entry":    {"id", "asset_id", "host_scope", "scheme", "method", "path"},
		"scenario": {"id", "entry_id", "description", "access_precondition", "expected_state", "rationale", "evidence_scope", "check_id"},
	}
	for section, value := range sections {
		allowed, ok := fieldsBySection[section]
		if !ok {
			return fmt.Errorf("unknown field %q at $", section)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(value, &fields); err != nil || fields == nil {
			return fmt.Errorf("expected a JSON object at $.%s", section)
		}
		for name := range fields {
			if !slices.Contains(allowed, name) {
				return fmt.Errorf("unknown field %q at $.%s", name, section)
			}
		}
	}
	return nil
}

type Binding struct {
	BatchID  string          `json:"batch_id"`
	Endpoint replay.Endpoint `json:"endpoint"`
}

func (entry Entry) bind(records []replay.Record) ([]Binding, error) {
	if len(records) == 0 {
		return nil, fmt.Errorf("archive has no records to bind to model entry %q", entry.ID)
	}
	bindings := make([]Binding, 0, len(records))
	seen := make(map[Binding]bool)
	for index, record := range records {
		endpoint := record.Endpoint
		addr, err := netip.ParseAddr(endpoint.Host)
		if err != nil || addr.Zone() != "" || !addr.IsLoopback() ||
			!strings.EqualFold(endpoint.Scheme, entry.Scheme) || endpoint.Method != entry.Method ||
			endpoint.Path != entry.Path || endpoint.Port < 1 || endpoint.Port > 65535 {
			return nil, fmt.Errorf("archive endpoint mismatch at records[%d].endpoint: entry %q requires %s %s over %s on a loopback address with a valid port; got %+v",
				index, entry.ID, entry.Method, entry.Path, entry.Scheme, endpoint)
		}
		bound := Binding{BatchID: record.BatchID, Endpoint: endpoint}
		if !seen[bound] {
			bindings = append(bindings, bound)
			seen[bound] = true
		}
	}
	return bindings, nil
}
