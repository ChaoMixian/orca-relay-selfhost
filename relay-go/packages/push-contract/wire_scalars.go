package pushcontract

// Port of cloud/packages/push-contract/src/wire-scalars.ts.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
)

// MaxSafeInteger mirrors Number.MAX_SAFE_INTEGER.
const MaxSafeInteger int64 = 9007199254740991

// Regexps mirroring the zod string schemas. Go's regexp (RE2) has no
// non-capturing groups, so the TS `(?:...)` groups are written as capturing
// groups; the matched language is identical.
var (
	// SessionTokenSchema mirrors the 43-character base64url (32-byte) schema.
	SessionTokenSchema = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// Base6432ByteSchema mirrors the padded base64 32-byte schema.
	Base6432ByteSchema = regexp.MustCompile(`^([A-Za-z0-9+/]{4}){10}[A-Za-z0-9+/]{3}=$`)
	// Base64Raw24ByteSchema mirrors the unpadded base64 24-byte schema.
	Base64Raw24ByteSchema = regexp.MustCompile(`^([A-Za-z0-9+/]{4}){8}$`)
	// PushHostFingerprintSchema mirrors the 16-character fingerprint schema.
	PushHostFingerprintSchema = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)
)

// BoundedCiphertextSchema mirrors the bounded padded-base64 ciphertext schema.
var BoundedCiphertextSchema = regexp.MustCompile(`^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)

const (
	// OpaqueIDMinLength and OpaqueIDMaxLength mirror OpaqueIdSchema.
	OpaqueIDMinLength = 1
	OpaqueIDMaxLength = 128
)

// ValidSessionToken reports whether value matches the 43-char base64url schema.
func ValidSessionToken(value string) bool { return SessionTokenSchema.MatchString(value) }

// ValidBase6432Byte reports whether value matches the padded base64 32-byte schema.
func ValidBase6432Byte(value string) bool { return Base6432ByteSchema.MatchString(value) }

// ValidBase64Raw24Byte reports whether value matches the unpadded base64 24-byte schema.
func ValidBase64Raw24Byte(value string) bool { return Base64Raw24ByteSchema.MatchString(value) }

// ValidPushHostFingerprint reports whether value matches the 16-char fingerprint schema.
func ValidPushHostFingerprint(value string) bool {
	return PushHostFingerprintSchema.MatchString(value)
}

// ValidOpaqueID reports whether value matches the 1..128-character opaque id schema.
func ValidOpaqueID(value string) bool {
	n := utf16Length(value)
	return n >= OpaqueIDMinLength && n <= OpaqueIDMaxLength
}

// ValidEpochMs reports whether value matches the epoch-milliseconds schema.
func ValidEpochMs(value int64) bool { return value >= 0 && value <= MaxSafeInteger }

// ValidSequence reports whether value matches the sequence schema.
func ValidSequence(value int64) bool { return value >= 0 && value <= MaxSafeInteger }

func validateBoundedCiphertext(value string) error {
	n := utf16Length(value)
	if n < 1 || n > 16*1024 || !BoundedCiphertextSchema.MatchString(value) {
		return errors.New("invalid ciphertext")
	}
	return nil
}

// ---- JSON helpers -----------------------------------------------------------

// jsonObject is a lazily validated JSON object whose values remain raw.
type jsonObject map[string]json.RawMessage

// orderedJSONObject keeps the source key order, which JSON.stringify preserves
// and the notification fingerprint depends on.
type orderedJSONObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func decodeJSONObject(raw []byte) (jsonObject, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("expected object, received null")
	}
	return jsonObject(m), nil
}

func decodeOrderedJSONObject(raw []byte) (*orderedJSONObject, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	token, err := dec.Token()
	if err != nil {
		return nil, err
	}
	open, ok := token.(json.Delim)
	if !ok || open != '{' {
		return nil, errors.New("expected object")
	}
	object := &orderedJSONObject{values: map[string]json.RawMessage{}}
	for dec.More() {
		keyToken, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, errors.New("expected object key")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		if _, duplicate := object.values[key]; !duplicate {
			object.keys = append(object.keys, key)
		}
		object.values[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, err
	}
	return object, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra json.RawMessage
	err := dec.Decode(&extra)
	if err == io.EOF {
		return nil
	}
	if err == nil {
		return errors.New("unexpected trailing JSON value")
	}
	return err
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func (o jsonObject) rejectUnknown(allowed ...string) error {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allowedSet[key] = struct{}{}
	}
	unknown := make([]string, 0)
	for key := range o {
		if _, ok := allowedSet[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return fmt.Errorf("unrecognized key(s): %s", strings.Join(unknown, ", "))
}

func (o *orderedJSONObject) rejectUnknown(allowed ...string) error {
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, key := range allowed {
		allowedSet[key] = struct{}{}
	}
	unknown := make([]string, 0)
	for _, key := range o.keys {
		if _, ok := allowedSet[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	return fmt.Errorf("unrecognized key(s): %s", strings.Join(unknown, ", "))
}

func (o jsonObject) has(key string) bool {
	_, ok := o[key]
	return ok
}

func (o *orderedJSONObject) has(key string) bool {
	_, ok := o.values[key]
	return ok
}

func (o jsonObject) requiredRaw(key string) (json.RawMessage, error) {
	value, ok := o[key]
	if !ok {
		return nil, fmt.Errorf("%s: required", key)
	}
	return value, nil
}

func (o *orderedJSONObject) requiredRaw(key string) (json.RawMessage, error) {
	value, ok := o.values[key]
	if !ok {
		return nil, fmt.Errorf("%s: required", key)
	}
	return value, nil
}

func (o jsonObject) optionalRaw(key string) (json.RawMessage, bool) {
	value, ok := o[key]
	return value, ok
}

func (o *orderedJSONObject) optionalRaw(key string) (json.RawMessage, bool) {
	value, ok := o.values[key]
	return value, ok
}

func (o jsonObject) requiredString(key string, check func(string) error) (string, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return "", err
	}
	return parseStringValue(raw, withFieldName(key, check))
}

func (o *orderedJSONObject) requiredString(key string, check func(string) error) (string, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return "", err
	}
	return parseStringValue(raw, withFieldName(key, check))
}

func (o jsonObject) optionalString(key string, check func(string) error) (string, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return "", false, nil
	}
	value, err := parseStringValue(raw, withFieldName(key, check))
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (o *orderedJSONObject) optionalString(key string, check func(string) error) (string, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return "", false, nil
	}
	value, err := parseStringValue(raw, withFieldName(key, check))
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func (o jsonObject) requiredNumber(key string) (float64, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return 0, err
	}
	return parseNumberValue(raw, key)
}

func (o *orderedJSONObject) requiredNumber(key string) (float64, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return 0, err
	}
	return parseNumberValue(raw, key)
}

func (o jsonObject) requiredInt(key string, check func(int64) error) (int64, error) {
	return requiredIntFrom(o, key, check)
}

func (o *orderedJSONObject) requiredInt(key string, check func(int64) error) (int64, error) {
	return requiredIntFrom(o, key, check)
}

type rawObject interface {
	requiredRaw(key string) (json.RawMessage, error)
	optionalRaw(key string) (json.RawMessage, bool)
	requiredNumber(key string) (float64, error)
}

func requiredIntFrom(o rawObject, key string, check func(int64) error) (int64, error) {
	f, err := o.requiredNumber(key)
	if err != nil {
		return 0, err
	}
	i, ok := intFromNumber(f)
	if !ok {
		return 0, fmt.Errorf("%s: expected integer", key)
	}
	if check != nil {
		if err := check(i); err != nil {
			return 0, fmt.Errorf("%s: %w", key, err)
		}
	}
	return i, nil
}

func (o jsonObject) optionalInt(key string, check func(int64) error) (int64, bool, error) {
	return optionalIntFrom(o, key, check)
}

func (o *orderedJSONObject) optionalInt(key string, check func(int64) error) (int64, bool, error) {
	return optionalIntFrom(o, key, check)
}

func optionalIntFrom(o rawObject, key string, check func(int64) error) (int64, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return 0, false, nil
	}
	f, err := parseNumberValue(raw, key)
	if err != nil {
		return 0, false, err
	}
	i, ok := intFromNumber(f)
	if !ok {
		return 0, false, fmt.Errorf("%s: expected integer", key)
	}
	if check != nil {
		if err := check(i); err != nil {
			return 0, false, fmt.Errorf("%s: %w", key, err)
		}
	}
	return i, true, nil
}

func (o jsonObject) requiredBool(key string) (bool, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return false, err
	}
	return parseBoolValue(raw, key)
}

func (o *orderedJSONObject) requiredBool(key string) (bool, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return false, err
	}
	return parseBoolValue(raw, key)
}

func (o jsonObject) optionalBool(key string) (bool, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return false, false, nil
	}
	value, err := parseBoolValue(raw, key)
	if err != nil {
		return false, false, err
	}
	return value, true, nil
}

func (o *orderedJSONObject) optionalBool(key string) (bool, bool, error) {
	raw, ok := o.optionalRaw(key)
	if !ok {
		return false, false, nil
	}
	value, err := parseBoolValue(raw, key)
	if err != nil {
		return false, false, err
	}
	return value, true, nil
}

func (o jsonObject) requiredArray(key string, minLength, maxLength int) ([]json.RawMessage, error) {
	return requiredArrayFrom(o, key, minLength, maxLength)
}

func (o *orderedJSONObject) requiredArray(key string, minLength, maxLength int) ([]json.RawMessage, error) {
	return requiredArrayFrom(o, key, minLength, maxLength)
}

func requiredArrayFrom(o rawObject, key string, minLength, maxLength int) ([]json.RawMessage, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return nil, err
	}
	values, err := decodeJSONArray(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	if len(values) < minLength {
		return nil, fmt.Errorf("%s: expected at least %d item(s)", key, minLength)
	}
	if maxLength >= 0 && len(values) > maxLength {
		return nil, fmt.Errorf("%s: expected at most %d item(s)", key, maxLength)
	}
	return values, nil
}

func decodeJSONArray(raw []byte) ([]json.RawMessage, error) {
	if isJSONNull(raw) {
		return nil, errors.New("expected array, received null")
	}
	var values []json.RawMessage
	if err := json.Unmarshal(raw, &values); err != nil {
		return nil, err
	}
	if values == nil {
		values = []json.RawMessage{}
	}
	return values, nil
}

func withFieldName(key string, check func(string) error) func(string) error {
	return func(value string) error {
		if check == nil {
			return nil
		}
		if err := check(value); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		return nil
	}
}

func parseStringValue(raw []byte, check func(string) error) (string, error) {
	if isJSONNull(raw) {
		return "", errors.New("expected string, received null")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", errors.New("expected string")
	}
	if check != nil {
		if err := check(value); err != nil {
			return "", err
		}
	}
	return value, nil
}

func parseIntValue(raw []byte, check func(int64) error) (int64, error) {
	f, err := parseNumberValue(raw, "")
	if err != nil {
		return 0, err
	}
	i, ok := intFromNumber(f)
	if !ok {
		return 0, errors.New("expected integer")
	}
	if check != nil {
		if err := check(i); err != nil {
			return 0, err
		}
	}
	return i, nil
}

func parseNumberValue(raw []byte, key string) (float64, error) {
	prefix := ""
	if key != "" {
		prefix = key + ": "
	}
	if isJSONNull(raw) {
		return 0, errors.New(prefix + "expected number, received null")
	}
	trimmed := bytes.TrimSpace(raw)
	// json.Unmarshal accepts quoted numeric strings into json.Number, which
	// zod does not; require a JSON number token.
	if len(trimmed) == 0 || (trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9')) {
		return 0, errors.New(prefix + "expected number")
	}
	var number json.Number
	if err := json.Unmarshal(trimmed, &number); err != nil {
		return 0, errors.New(prefix + "expected number")
	}
	value, err := number.Float64()
	if err != nil {
		return 0, fmt.Errorf("%snumber out of range", prefix)
	}
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return 0, fmt.Errorf("%snumber out of range", prefix)
	}
	return value, nil
}

func parseBoolValue(raw []byte, key string) (bool, error) {
	if isJSONNull(raw) {
		return false, fmt.Errorf("%sexpected boolean, received null", key+": ")
	}
	var value bool
	if err := json.Unmarshal(raw, &value); err != nil {
		return false, fmt.Errorf("%sexpected boolean", key+": ")
	}
	return value, nil
}

// intFromNumber mirrors Number.isInteger plus the int64 representable range.
func intFromNumber(value float64) (int64, bool) {
	if math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value {
		return 0, false
	}
	const int64Limit = float64(1 << 63)
	if value < -int64Limit || value >= int64Limit {
		return 0, false
	}
	return int64(value), true
}

func utf16Length(value string) int {
	n := 0
	for _, r := range value {
		if r > 0xFFFF {
			n += 2
		} else {
			n++
		}
	}
	return n
}
