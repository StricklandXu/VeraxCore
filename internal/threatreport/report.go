// Package threatreport applies the demo threat model to a saved replay archive.
package threatreport

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"

	"veraxcore/internal/replay"
)

type Report struct {
	Asset    Asset      `json:"asset"`
	Entry    BoundEntry `json:"entry"`
	Scenario Scenario   `json:"scenario"`
	Verdict  Verdict    `json:"verdict"`
}

type BoundEntry struct {
	Entry
	Bindings []Binding `json:"archive_bindings"`
}

type Verdict struct {
	replay.Report
	Evidence []EvidenceRef `json:"evidence"`
	Excluded []ExcludedRef `json:"excluded_evidence"`
}

type ArchiveRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type EvidenceRef struct {
	replay.Evidence
	Archive ArchiveRef `json:"archive"`
}

type ExcludedRef struct {
	replay.ExcludedEvidence
	Archive       ArchiveRef `json:"archive"`
	RecordPointer string     `json:"record_pointer"`
}

// Generate validates the model and archive before evaluating saved observations.
// It reads local files and does not run collectors or write to storage.
func Generate(modelPath, scenarioID, archivePath string) (Report, error) {
	model, err := readModel(modelPath, scenarioID)
	if err != nil {
		return Report{}, err
	}
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		return Report{}, fmt.Errorf("read replay archive: %w", err)
	}
	synthetic, records, err := replay.ReadInput(bytes.NewReader(raw))
	if err != nil {
		return Report{}, fmt.Errorf("invalid replay JSON: %w", err)
	}
	bindings, err := model.Entry.bind(records)
	if err != nil {
		return Report{}, err
	}
	verdict := replay.Evaluate(synthetic, records)
	return Report{
		Asset:    model.Asset,
		Entry:    BoundEntry{Entry: model.Entry, Bindings: bindings},
		Scenario: model.Scenario,
		Verdict:  WithReferences(verdict, archivePath, raw),
	}, nil
}

// WithReferences binds replay decisions to the exact bytes of their archive.
func WithReferences(verdict replay.Report, path string, raw []byte) Verdict {
	archive := ArchiveRef{Path: filepath.ToSlash(path), SHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	result := Verdict{
		Report:   verdict,
		Evidence: make([]EvidenceRef, 0, len(verdict.Evidence)),
		Excluded: make([]ExcludedRef, 0, len(verdict.Excluded)),
	}
	for _, evidence := range verdict.Evidence {
		result.Evidence = append(result.Evidence, EvidenceRef{Evidence: evidence, Archive: archive})
	}
	for _, excluded := range verdict.Excluded {
		// A rejected raw_ref may be wrong or absent; the enclosing record is locatable.
		result.Excluded = append(result.Excluded, ExcludedRef{
			ExcludedEvidence: excluded,
			Archive:          archive,
			RecordPointer:    fmt.Sprintf("#/records/%d", excluded.RecordIndex),
		})
	}
	return result
}
