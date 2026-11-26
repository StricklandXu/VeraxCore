package replay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"veraxcore/internal/jsoncheck"
)

// ReadInput decodes an archive while preserving the meaning of its raw references.
func ReadInput(input io.Reader) (bool, []Record, error) {
	decoder := json.NewDecoder(input)
	// Keep the original member names until duplicates have been checked.
	var raw json.RawMessage
	if err := decoder.Decode(&raw); err != nil {
		return false, nil, err
	}
	if err := jsoncheck.RejectDuplicateKeys(raw); err != nil {
		return false, nil, err
	}
	// JSON Pointer member names are case-sensitive. Read records by the exact key.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return false, nil, err
	}
	if len(fields) != 2 || fields["synthetic"] == nil || fields["records"] == nil ||
		decoder.Decode(new(json.RawMessage)) != io.EOF {
		return false, nil, fmt.Errorf("expected one replay object with a synthetic boolean and a records array")
	}
	var synthetic *bool
	if err := json.Unmarshal(fields["synthetic"], &synthetic); err != nil || synthetic == nil {
		return false, nil, fmt.Errorf("synthetic must be a boolean")
	}
	var rawRecords []json.RawMessage
	if err := json.Unmarshal(fields["records"], &rawRecords); err != nil || rawRecords == nil {
		return false, nil, fmt.Errorf("records must be an array")
	}
	records := make([]Record, len(rawRecords))
	for index, raw := range rawRecords {
		record, err := readRecord(raw)
		if err != nil {
			return false, nil, fmt.Errorf("records[%d]: %w", index, err)
		}
		records[index] = record
	}
	return *synthetic, records, nil
}

func readRecord(raw json.RawMessage) (Record, error) {
	// Decode metadata with the existing schema. Select source archives separately
	// so encoding/json's case-insensitive struct matching cannot substitute one.
	var decoded struct {
		Record
		Nuclei json.RawMessage `json:"nuclei"`
		HTTP   json.RawMessage `json:"http"`
	}
	if err := decodeStrict(raw, &decoded); err != nil {
		return Record{}, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return Record{}, err
	}
	if payload := fields["nuclei"]; payload != nil {
		if err := decodeStrict(payload, &decoded.Record.Nuclei); err != nil {
			return Record{}, err
		}
	}
	if payload := fields["http"]; payload != nil {
		if err := decodeStrict(payload, &decoded.Record.HTTP); err != nil {
			return Record{}, err
		}
	}
	return decoded.Record, nil
}

func decodeStrict(raw json.RawMessage, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target)
}
