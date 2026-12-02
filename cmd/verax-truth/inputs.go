package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"veraxcore/internal/demofixture"
	"veraxcore/internal/jsoncheck"
	"veraxcore/internal/replay"
)

const (
	referenceCommit = "9f98cf3523f395570fb747374c782f922a82b8a9"
	fixedSource     = "http"
	companionSource = "nuclei"
	demo            = "DEMO"
	synthetic       = "SYNTHETIC"
	positive        = "POSITIVE"
	negative        = "NEGATIVE"
	unknown         = "UNKNOWN"
)

type manifest struct {
	ReferenceCommit string   `json:"reference_commit"`
	RuleID          string   `json:"rule_id"`
	SingleSource    string   `json:"single_source"`
	Samples         []sample `json:"samples"`
}

type sample struct {
	ID            string      `json:"id"`
	Kind          string      `json:"kind"`
	Truth         string      `json:"truth"`
	OriginalBatch string      `json:"original_batch"`
	ArchiveSHA256 string      `json:"archive_sha256"`
	ArchivePath   string      `json:"archive_path,omitempty"`
	TruthBasis    string      `json:"truth_basis"`
	TruthWitness  *frozenFile `json:"truth_witness,omitempty"`
	DerivedFrom   string      `json:"derived_from,omitempty"`
	Mutation      string      `json:"mutation,omitempty"`
}

type frozenFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type integrityCheck struct {
	FrozenSHA256 string `json:"frozen_sha256"`
	SHA256Before string `json:"sha256_before"`
	SHA256After  string `json:"sha256_after,omitempty"`
	Error        string `json:"error,omitempty"`
}

type preparedSample struct {
	sample
	data []byte
}

var (
	sampleID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	digest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func loadManifest(data []byte) (manifest, error) {
	var input manifest
	if err := jsoncheck.CheckLowercaseKeys(data); err != nil {
		return input, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return input, err
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return input, fmt.Errorf("expected exactly one frozen manifest object")
	}
	if input.ReferenceCommit != referenceCommit || input.RuleID != replay.DebugRuleID ||
		input.SingleSource != fixedSource || len(input.Samples) == 0 {
		return input, fmt.Errorf("manifest must use the reference commit, fixed replay rule and HTTP source with at least one sample")
	}
	seen := make(map[string]sample)
	for _, item := range input.Samples {
		if !sampleID.MatchString(item.ID) || seen[item.ID].ID != "" || !digest.MatchString(item.ArchiveSHA256) ||
			strings.TrimSpace(item.OriginalBatch) == "" || strings.TrimSpace(item.TruthBasis) == "" {
			return input, fmt.Errorf("invalid or duplicate sample %q", item.ID)
		}
		if item.Kind != demo && item.Kind != synthetic || item.Truth != positive && item.Truth != negative && item.Truth != unknown ||
			(item.ArchivePath == "") == (item.Mutation == "") {
			return input, fmt.Errorf("sample %s has invalid kind, truth or archive specification", item.ID)
		}
		if item.DerivedFrom != "" {
			parent := seen[item.DerivedFrom]
			if parent.Kind != demo || item.Kind != synthetic || parent.Truth != item.Truth ||
				parent.OriginalBatch != item.OriginalBatch || item.TruthWitness != nil {
				return input, fmt.Errorf("sample %s must inherit truth and batch from an earlier demo sample", item.ID)
			}
		} else if item.Mutation != "" || (item.Truth != unknown && item.TruthWitness == nil) {
			return input, fmt.Errorf("sample %s needs an independent witness or a declared parent", item.ID)
		}
		if witness := item.TruthWitness; witness != nil &&
			(witness.Path == "" || witness.Path == item.ArchivePath || !digest.MatchString(witness.SHA256)) {
			return input, fmt.Errorf("sample %s has an invalid truth witness", item.ID)
		}
		seen[item.ID] = item
	}
	return input, nil
}

func prepareSamples(items []sample, dir string, checks map[string]integrityCheck) ([]preparedSample, error) {
	prepared := make([]preparedSample, 0, len(items))
	parents := make(map[string][]byte)
	for _, item := range items {
		if item.TruthWitness != nil {
			if _, err := readFrozen(*item.TruthWitness, checks); err != nil {
				return nil, fmt.Errorf("%s truth witness: %w", item.ID, err)
			}
		}
		if item.Mutation != "" {
			data, err := deriveArchive(parents[item.DerivedFrom], item.Mutation)
			if err != nil {
				return nil, fmt.Errorf("derive %s: %w", item.ID, err)
			}
			if got := sha(data); got != item.ArchiveSHA256 {
				return nil, fmt.Errorf("derived %s SHA-256 %s does not match frozen %s", item.ID, got, item.ArchiveSHA256)
			}
			item.ArchivePath = filepath.ToSlash(filepath.Join(dir, "derived", item.ID+".json"))
			if err := os.MkdirAll(filepath.Dir(item.ArchivePath), 0755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(item.ArchivePath, data, 0644); err != nil {
				return nil, err
			}
		}
		data, err := readFrozen(frozenFile{item.ArchivePath, item.ArchiveSHA256}, checks)
		if err != nil {
			return nil, fmt.Errorf("sample %s: %w", item.ID, err)
		}
		if item.Kind == demo {
			parents[item.ID] = data
		}
		prepared = append(prepared, preparedSample{item, data})
	}
	return prepared, nil
}

func deriveArchive(data []byte, mutation string) ([]byte, error) {
	wasSynthetic, records, err := replay.ReadInput(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	if wasSynthetic || len(records) != 2 || records[0].Source != companionSource ||
		records[1].Source != fixedSource || records[1].HTTP == nil {
		return nil, fmt.Errorf("expected a demo archive with Nuclei followed by direct HTTP")
	}
	switch mutation {
	case "drop_http":
		records = records[:1]
	case "drop_nuclei":
		records = records[1:]
	case "http_negative":
		body := "404 page not found\n"
		records[1].HTTP.StatusCode = 404
		records[1].HTTP.Body = &body
	case "http_positive":
		body := demofixture.DebugMarker + "\n"
		records[1].HTTP.StatusCode = 200
		records[1].HTTP.Body = &body
	default:
		return nil, fmt.Errorf("unknown synthetic mutation %q", mutation)
	}
	for index := range records {
		records[index].RawRef = "#/records/" + strconv.Itoa(index) + "/" + records[index].Source
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetIndent("", "  ")
	err = encoder.Encode(struct {
		Synthetic bool            `json:"synthetic"`
		Records   []replay.Record `json:"records"`
	}{true, records})
	return output.Bytes(), err
}

func readFrozen(file frozenFile, checks map[string]integrityCheck) ([]byte, error) {
	data, err := os.ReadFile(file.Path)
	if err != nil {
		return nil, err
	}
	actual := sha(data)
	if actual != file.SHA256 {
		return nil, fmt.Errorf("%s SHA-256 %s does not match frozen %s", file.Path, actual, file.SHA256)
	}
	checks[file.Path] = integrityCheck{FrozenSHA256: file.SHA256, SHA256Before: actual}
	return data, nil
}

func verifyAfter(checks map[string]integrityCheck) bool {
	intact := true
	for path, check := range checks {
		data, err := os.ReadFile(path)
		if err != nil {
			check.Error = err.Error()
		} else {
			check.SHA256After = sha(data)
			if check.SHA256After != check.FrozenSHA256 {
				check.Error = "input SHA-256 changed during evaluation"
			}
		}
		intact = intact && check.Error == ""
		checks[path] = check
	}
	return intact
}

func sha(data []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
