package relayapp

// Strict JSON decoding and the request schemas app.ts validates with zod.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var (
	relayHostIDPattern           = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)
	uuidPattern                  = regexp.MustCompile(`^([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}|00000000-0000-0000-0000-000000000000|ffffffff-ffff-ffff-ffff-ffffffffffff)$`)
	cellIDPattern                = regexp.MustCompile(`^.{1,128}$`)
	admissionAttemptIDPattern    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
	sha256Pattern                = regexp.MustCompile(`^[a-f0-9]{64}$`)
	commitPattern                = regexp.MustCompile(`^[a-f0-9]{40}$`)
	objectGenerationPattern      = regexp.MustCompile(`^[1-9][0-9]{0,30}$`)
	planObjectNamePattern        = regexp.MustCompile(`^terraform/state/relay-fence-plans/(?:staging|production)/[0-9a-f-]{36}\.tfplan$`)
	requestReasonPattern         = regexp.MustCompile(`^orca-relay-fence/[0-9a-f]{8}-[0-9a-f-]{27}$`)
	terraformStateLineagePattern = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
)

const maxJSONSafeInteger = int64(1<<53 - 1)

// jsonObject is a strict object view of one JSON body.
type jsonObject map[string]json.RawMessage

func decodeJSONObject(raw []byte) (jsonObject, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var object map[string]json.RawMessage
	if err := decoder.Decode(&object); err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("expected object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != nil && err.Error() != "EOF" {
		return nil, err
	}
	return object, nil
}

func (o jsonObject) rejectUnknown(allowed ...string) error {
	known := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		known[key] = struct{}{}
	}
	var unknown []string
	for key := range o {
		if _, ok := known[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("unrecognized key(s): %s", strings.Join(unknown, ", "))
	}
	return nil
}

func (o jsonObject) has(key string) bool {
	_, ok := o[key]
	return ok
}

func (o jsonObject) requiredRaw(key string) (json.RawMessage, error) {
	value, ok := o[key]
	if !ok {
		return nil, fmt.Errorf("%s: required", key)
	}
	return value, nil
}

func (o jsonObject) optionalRaw(key string) (json.RawMessage, bool) {
	value, ok := o[key]
	return value, ok
}

func isJSONNull(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "null"
}

func parseStringValue(raw json.RawMessage) (string, error) {
	if isJSONNull(raw) {
		return "", errors.New("expected string, received null")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", errors.New("expected string")
	}
	return value, nil
}

func parseBoolValue(raw json.RawMessage) (bool, error) {
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, errors.New("expected boolean")
	}
	return value, nil
}

func parseNumberValue(raw json.RawMessage) (float64, error) {
	if isJSONNull(raw) {
		return 0, errors.New("expected number, received null")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var number json.Number
	if err := decoder.Decode(&number); err != nil {
		return 0, errors.New("expected number")
	}
	value, err := number.Float64()
	if err != nil {
		return 0, errors.New("expected number")
	}
	return value, nil
}

func parseIntValue(raw json.RawMessage) (int64, error) {
	value, err := parseNumberValue(raw)
	if err != nil {
		return 0, err
	}
	if value != float64(int64(value)) {
		return 0, errors.New("expected integer")
	}
	return int64(value), nil
}

func parseUUID(raw json.RawMessage) (string, error) {
	value, err := parseStringValue(raw)
	if err != nil {
		return "", err
	}
	if !uuidPattern.MatchString(value) {
		return "", errors.New("invalid UUID")
	}
	return value, nil
}

func parseRelayHostID(raw json.RawMessage) (string, error) {
	value, err := parseStringValue(raw)
	if err != nil {
		return "", err
	}
	if !relayHostIDPattern.MatchString(value) {
		return "", errors.New("invalid relayHostId")
	}
	return value, nil
}

func parseIntRange(raw json.RawMessage, minimum, maximum int64) (int64, error) {
	value, err := parseIntValue(raw)
	if err != nil {
		return 0, err
	}
	if value < minimum || value > maximum {
		return 0, fmt.Errorf("out of range %d..%d", minimum, maximum)
	}
	return value, nil
}

func parseStringLength(raw json.RawMessage, minimum, maximum int) (string, error) {
	value, err := parseStringValue(raw)
	if err != nil {
		return "", err
	}
	length := len([]rune(value))
	if length < minimum || length > maximum {
		return "", fmt.Errorf("length out of range %d..%d", minimum, maximum)
	}
	return value, nil
}

// resolveJSONField reads a required typed field from a strict object.
func (o jsonObject) requiredString(key string, validate func(string) error) (string, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return "", err
	}
	value, err := parseStringValue(raw)
	if err != nil {
		return "", fmt.Errorf("%s: %w", key, err)
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return "", fmt.Errorf("%s: %w", key, err)
		}
	}
	return value, nil
}

func (o jsonObject) requiredInt(key string, minimum, maximum int64) (int64, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return 0, err
	}
	value, err := parseIntRange(raw, minimum, maximum)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return value, nil
}

func (o jsonObject) requiredBool(key string) (bool, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return false, err
	}
	value, err := parseBoolValue(raw)
	if err != nil {
		return false, fmt.Errorf("%s: %w", key, err)
	}
	return value, nil
}

func (o jsonObject) optionalInt(key string, minimum, maximum int64) (int64, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return 0, false, nil
	}
	value, err := parseIntRange(raw, minimum, maximum)
	if err != nil {
		return 0, false, fmt.Errorf("%s: %w", key, err)
	}
	return value, true, nil
}

func (o jsonObject) optionalBool(key string) (bool, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return false, false, nil
	}
	value, err := parseBoolValue(raw)
	if err != nil {
		return false, false, fmt.Errorf("%s: %w", key, err)
	}
	return value, true, nil
}

func (o jsonObject) optionalString(key string, validate func(string) error) (string, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return "", false, nil
	}
	value, err := parseStringValue(raw)
	if err != nil {
		return "", false, fmt.Errorf("%s: %w", key, err)
	}
	if validate != nil {
		if err := validate(value); err != nil {
			return "", false, fmt.Errorf("%s: %w", key, err)
		}
	}
	return value, true, nil
}

func nonNegativeInt(value string) error {
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 0 || parsed > maxJSONSafeInteger {
		return errors.New("expected a non-negative integer")
	}
	return nil
}

func nonNegativeDecimal(value string) error {
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil || parsed < 0 {
		return errors.New("expected a non-negative number")
	}
	return nil
}

func validCellID(value string) error {
	if len(value) == 0 || len(value) > 128 {
		return errors.New("invalid cell id")
	}
	return nil
}

// isCanonicalRelayOrigin mirrors isCanonicalRelayOrigin.
func isCanonicalRelayOrigin(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Host == "" {
		return false
	}
	loopback := parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "localhost" ||
		parsed.Hostname() == "::1" || parsed.Hostname() == "[::1]"
	return parsed.Scheme+"://"+parsed.Host == value &&
		(parsed.Path == "" || parsed.Path == "/") &&
		(parsed.Scheme == "https" || (loopback && parsed.Scheme == "http"))
}

func canonicalOrigin(value string) error {
	if !isCanonicalRelayOrigin(value) {
		return errors.New("must be a canonical HTTPS origin")
	}
	return nil
}

func parseURLMax2048(raw json.RawMessage) (string, error) {
	value, err := parseStringValue(raw)
	if err != nil {
		return "", err
	}
	if len([]rune(value)) > 2048 {
		return "", errors.New("url too long")
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", errors.New("invalid url")
	}
	return value, nil
}
