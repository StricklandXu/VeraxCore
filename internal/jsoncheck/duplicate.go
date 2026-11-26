package jsoncheck

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// RejectDuplicateKeys checks every object in a single raw JSON value.
func RejectDuplicateKeys(raw []byte) error {
	return checkKeys(raw, false)
}

// CheckLowercaseKeys also requires lowercase object member names. This keeps
// case-insensitive struct decoding from silently replacing a canonical field.
func CheckLowercaseKeys(raw []byte) error {
	return checkKeys(raw, true)
}

func checkKeys(raw []byte, lowercase bool) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	return readKeys(decoder, lowercase)
}

func readKeys(decoder *json.Decoder, lowercase bool) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	opening, ok := token.(json.Delim)
	if !ok || (opening != '{' && opening != '[') {
		return nil
	}

	var keys map[string]struct{}
	if opening == '{' {
		keys = make(map[string]struct{})
	}
	for decoder.More() {
		if opening == '{' {
			name, err := decoder.Token()
			if err != nil {
				return err
			}
			key := name.(string) // A JSON object member name is always a string.
			if lowercase && strings.ToLower(key) != key {
				return fmt.Errorf("unexpected key %q: field names must be lowercase", key)
			}
			if _, found := keys[key]; found {
				return fmt.Errorf("duplicate key %q", key)
			}
			keys[key] = struct{}{}
		}
		if err := readKeys(decoder, lowercase); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}
