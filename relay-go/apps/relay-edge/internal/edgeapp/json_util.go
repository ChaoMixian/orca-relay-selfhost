package edgeapp

// Strict JSON helpers for the schemas the Worker validates with zod.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

var errSchema = errors.New("schema")

func decodeObject(raw []byte, allowed ...string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, errSchema
	}
	if decoder.More() {
		return nil, errSchema
	}
	known := make(map[string]struct{}, len(allowed))
	for _, name := range allowed {
		known[name] = struct{}{}
	}
	if len(known) > 0 {
		for name := range object {
			if _, ok := known[name]; !ok {
				return nil, fmt.Errorf("%w: unknown field %s", errSchema, name)
			}
		}
	}
	return object, nil
}

func rawString(raw json.RawMessage) (string, error) {
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", errSchema
	}
	return value, nil
}

func rawInt(raw json.RawMessage) (int64, error) {
	var number json.Number
	if err := json.Unmarshal(raw, &number); err != nil {
		return 0, errSchema
	}
	text := number.String()
	if strings.ContainsAny(text, ".eE") {
		return 0, errSchema
	}
	value, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, errSchema
	}
	return value, nil
}

func rawBool(raw json.RawMessage) (bool, error) {
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, errSchema
	}
	return value, nil
}

func isNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func requireString(object map[string]json.RawMessage, name string, validate func(string) error) (string, error) {
	raw, ok := object[name]
	if !ok {
		return "", errSchema
	}
	value, err := rawString(raw)
	if err != nil {
		return "", err
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return "", err
		}
	}
	return value, nil
}

func optionalString(object map[string]json.RawMessage, name string, validate func(string) error) (*string, error) {
	raw, ok := object[name]
	if !ok {
		return nil, nil
	}
	value, err := rawString(raw)
	if err != nil {
		return nil, err
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return nil, err
		}
	}
	return &value, nil
}

func optionalInt(object map[string]json.RawMessage, name string, validate func(int64) error) (*int64, error) {
	raw, ok := object[name]
	if !ok {
		return nil, nil
	}
	value, err := rawInt(raw)
	if err != nil {
		return nil, err
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return nil, err
		}
	}
	return &value, nil
}

func requireInt(object map[string]json.RawMessage, name string, validate func(int64) error) (int64, error) {
	raw, ok := object[name]
	if !ok {
		return 0, errSchema
	}
	value, err := rawInt(raw)
	if err != nil {
		return 0, err
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return 0, err
		}
	}
	return value, nil
}

func requiredObject(object map[string]json.RawMessage, name string) (map[string]json.RawMessage, error) {
	raw, ok := object[name]
	if !ok {
		return nil, errSchema
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var nested map[string]json.RawMessage
	if err := decoder.Decode(&nested); err != nil || nested == nil {
		return nil, errSchema
	}
	return nested, nil
}

func requiredArray(object map[string]json.RawMessage, name string, max int) ([]json.RawMessage, error) {
	raw, ok := object[name]
	if !ok {
		return nil, errSchema
	}
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil || values == nil {
		return nil, errSchema
	}
	if len(values) > max {
		return nil, errSchema
	}
	return values, nil
}

func lengthBetween(min, max int) func(string) error {
	return func(value string) error {
		length := utf16Length(value)
		if length < min || length > max {
			return errSchema
		}
		return nil
	}
}

func minLength(min int) func(string) error { return lengthBetween(min, math.MaxInt32) }

func maxLength(max int) func(string) error { return lengthBetween(0, max) }

func pattern(re *regexp.Regexp) func(string) error {
	return func(value string) error {
		if !re.MatchString(value) {
			return errSchema
		}
		return nil
	}
}

func nonNegative(value int64) error {
	if value < 0 {
		return errSchema
	}
	return nil
}

func positive(value int64) error {
	if value <= 0 {
		return errSchema
	}
	return nil
}

func oneOf(values ...string) func(string) error {
	return func(value string) error {
		for _, candidate := range values {
			if candidate == value {
				return nil
			}
		}
		return errSchema
	}
}

// utf16Length approximates JavaScript's String.length for bounded schema
// lengths.
func utf16Length(value string) int {
	length := 0
	for _, r := range value {
		if r > 0xffff {
			length += 2
		} else {
			length++
		}
	}
	return length
}

// jsonRaw is the raw-message alias used by frame dispatch.
type jsonRaw = json.RawMessage

func jsonUnmarshal(data []byte, target any) error { return json.Unmarshal(data, target) }

func jsonUnmarshalObject(data []byte, out *map[string]json.RawMessage) error {
	return json.Unmarshal(data, out)
}

func jsonMarshal(value any) ([]byte, error) { return json.Marshal(value) }
