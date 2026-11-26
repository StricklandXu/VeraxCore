package replay

import (
	"encoding/json"
	"testing"
)

func TestReadRecordUsesExactArchiveMember(t *testing.T) {
	record, err := readRecord(json.RawMessage(`{"source":"http","HTTP":{"status_code":200}}`))
	if err != nil || record.HTTP != nil {
		t.Fatalf("case-mismatched archive resolved: %+v, error=%v", record, err)
	}
	record, err = readRecord(json.RawMessage(`{"source":"http","http":{"status_code":404},"HTTP":{"status_code":200}}`))
	if err != nil || record.HTTP == nil || record.HTTP.StatusCode != 404 {
		t.Fatalf("canonical archive not selected: %+v, error=%v", record, err)
	}
}
