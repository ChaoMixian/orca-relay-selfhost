package relaycontract

// Port of cloud/packages/relay-contract/src/wire-scalars.ts.
//
// The zod schemas become exported validators/parsers. To keep the exported
// surface recognisable, each schema has a same-named regexp (where the schema
// is a regexp) plus parse/validate helpers. Object schemas are parsed by the
// Parse<Name> functions in the other files, which reject unknown keys, wrong
// JSON types and missing required fields the way z.object(...).strict() does.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MaxSafeInteger mirrors Number.MAX_SAFE_INTEGER.
const MaxSafeInteger int64 = 9007199254740991

// Regexps mirroring the zod string schemas. Go's regexp (RE2) lacks
// non-capturing groups, so the TS `(?:...)` groups are written as capturing
// groups; the matched language is identical.
var (
	// Base64Url32ByteSchema mirrors the 43-character base64url (32-byte) schema.
	Base64Url32ByteSchema = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// Base64Url24ByteSchema mirrors the 32-character base64url (24-byte) schema.
	Base64Url24ByteSchema = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
	// Base6432ByteSchema mirrors the padded base64 32-byte schema.
	Base6432ByteSchema = regexp.MustCompile(`^([A-Za-z0-9+/]{4}){10}[A-Za-z0-9+/]{3}=$`)
	// Base64Raw24ByteSchema mirrors the unpadded base64 24-byte schema.
	Base64Raw24ByteSchema = regexp.MustCompile(`^([A-Za-z0-9+/]{4}){8}$`)
	// RelayHostIDSchema mirrors the 16-character relay host id schema.
	RelayHostIDSchema = regexp.MustCompile(`^[A-Za-z0-9_-]{16}$`)
)

// BoundedCiphertextSchema mirrors the bounded padded-base64 ciphertext schema
// (1..16384 UTF-16 code units, canonical padded base64).
var BoundedCiphertextSchema = regexp.MustCompile(`^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)

const (
	// OpaqueIDMinLength and OpaqueIDMaxLength mirror OpaqueIdSchema.
	OpaqueIDMinLength = 1
	OpaqueIDMaxLength = 128
	// PositiveDurationMsMax mirrors the 24h cap on PositiveDurationMsSchema.
	PositiveDurationMsMax int64 = 24 * 60 * 60 * 1000
	// CanonicalOriginMaxLength mirrors the 2048-character cap.
	CanonicalOriginMaxLength = 2048
)

// ---- schema validators ------------------------------------------------------

// ValidBase64Url32Byte reports whether value matches the 43-char base64url schema.
func ValidBase64Url32Byte(value string) bool {
	return Base64Url32ByteSchema.MatchString(value)
}

// ParseBase64Url32Byte validates a JSON string against the 43-char base64url schema.
func ParseBase64Url32Byte(raw []byte) (string, error) {
	return parseStringValue(raw, func(value string) error {
		if !ValidBase64Url32Byte(value) {
			return errors.New("invalid base64url 32-byte string")
		}
		return nil
	})
}

// ValidBase64Url24Byte reports whether value matches the 32-char base64url schema.
func ValidBase64Url24Byte(value string) bool {
	return Base64Url24ByteSchema.MatchString(value)
}

// ParseBase64Url24Byte validates a JSON string against the 32-char base64url schema.
func ParseBase64Url24Byte(raw []byte) (string, error) {
	return parseStringValue(raw, func(value string) error {
		if !ValidBase64Url24Byte(value) {
			return errors.New("invalid base64url 24-byte string")
		}
		return nil
	})
}

// ValidBase6432Byte reports whether value matches the padded base64 32-byte schema.
func ValidBase6432Byte(value string) bool {
	return Base6432ByteSchema.MatchString(value)
}

// ParseBase6432Byte validates a JSON string against the padded base64 32-byte schema.
func ParseBase6432Byte(raw []byte) (string, error) {
	return parseStringValue(raw, func(value string) error {
		if !ValidBase6432Byte(value) {
			return errors.New("invalid base64 32-byte string")
		}
		return nil
	})
}

// ValidBase64Raw24Byte reports whether value matches the unpadded base64 24-byte schema.
func ValidBase64Raw24Byte(value string) bool {
	return Base64Raw24ByteSchema.MatchString(value)
}

// ParseBase64Raw24Byte validates a JSON string against the unpadded base64 24-byte schema.
func ParseBase64Raw24Byte(raw []byte) (string, error) {
	return parseStringValue(raw, func(value string) error {
		if !ValidBase64Raw24Byte(value) {
			return errors.New("invalid raw base64 24-byte string")
		}
		return nil
	})
}

// ValidRelayHostID reports whether value matches the 16-char relay host id schema.
func ValidRelayHostID(value string) bool {
	return RelayHostIDSchema.MatchString(value)
}

// ParseRelayHostID validates a JSON string against the relay host id schema.
func ParseRelayHostID(raw []byte) (string, error) {
	return parseStringValue(raw, validateRelayHostID)
}

// ValidOpaqueID reports whether value matches the 1..128-character opaque id schema.
func ValidOpaqueID(value string) bool {
	n := utf16Length(value)
	return n >= OpaqueIDMinLength && n <= OpaqueIDMaxLength
}

// ParseOpaqueID validates a JSON string against the opaque id schema.
func ParseOpaqueID(raw []byte) (string, error) {
	return parseStringValue(raw, validateOpaqueID)
}

// ValidEpochMs reports whether value matches the epoch-milliseconds schema.
func ValidEpochMs(value int64) bool {
	return value >= 0 && value <= MaxSafeInteger
}

// ParseEpochMs validates a JSON number against the epoch-milliseconds schema.
func ParseEpochMs(raw []byte) (int64, error) {
	return parseIntValue(raw, validateEpochMs)
}

// ValidGeneration reports whether value matches the generation schema.
func ValidGeneration(value int64) bool {
	return value >= 0 && value <= MaxSafeInteger
}

// ParseGeneration validates a JSON number against the generation schema.
func ParseGeneration(raw []byte) (int64, error) {
	return parseIntValue(raw, validateGeneration)
}

// ValidPositiveDurationMs reports whether value matches the positive-duration schema.
func ValidPositiveDurationMs(value int64) bool {
	return value > 0 && value <= PositiveDurationMsMax
}

// ParsePositiveDurationMs validates a JSON number against the positive-duration schema.
func ParsePositiveDurationMs(raw []byte) (int64, error) {
	return parseIntValue(raw, validatePositiveDurationMs)
}

// ValidCanonicalHTTPSOrigin reports whether value is a canonical HTTPS origin.
func ValidCanonicalHTTPSOrigin(value string) bool {
	return utf16Length(value) <= CanonicalOriginMaxLength && isCanonicalOrigin(value, true)
}

// ParseCanonicalHTTPSOrigin validates a JSON string against the canonical HTTPS origin schema.
func ParseCanonicalHTTPSOrigin(raw []byte) (string, error) {
	return parseStringValue(raw, func(value string) error {
		if !ValidCanonicalHTTPSOrigin(value) {
			return errors.New("must be a canonical HTTPS origin")
		}
		return nil
	})
}

func validateRelayHostID(value string) error {
	if !ValidRelayHostID(value) {
		return errors.New("invalid relay host id")
	}
	return nil
}

func validateOpaqueID(value string) error {
	if !ValidOpaqueID(value) {
		return errors.New("invalid opaque id")
	}
	return nil
}

func validateEpochMs(value int64) error {
	if !ValidEpochMs(value) {
		return errors.New("invalid epoch milliseconds")
	}
	return nil
}

func validateGeneration(value int64) error {
	if !ValidGeneration(value) {
		return errors.New("invalid generation")
	}
	return nil
}

func validatePositiveDurationMs(value int64) error {
	if !ValidPositiveDurationMs(value) {
		return errors.New("invalid duration")
	}
	return nil
}

func validateBoundedCiphertext(value string) error {
	n := utf16Length(value)
	if n < 1 || n > 16*1024 || !BoundedCiphertextSchema.MatchString(value) {
		return errors.New("invalid ciphertext")
	}
	return nil
}

// isCanonicalOrigin mirrors `new URL(value)` + `url.origin === value`
// (https only when httpsOnly is true). The URL parser in Node lowercases the
// scheme and host and strips default ports, so a canonical value must already
// be lowercase with no default port.
func isCanonicalOrigin(value string, httpsOnly bool) bool {
	if value == "" {
		return false
	}
	u, err := url.Parse(value)
	if err != nil {
		return false
	}
	if u.Scheme != "https" && !(httpsOnly == false && u.Scheme == "http") {
		return false
	}
	if u.Host == "" || u.Opaque != "" || u.User != nil {
		return false
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.Contains(value, "#") {
		return false
	}
	// Node lowercases the scheme while parsing, so an uppercase scheme in the
	// input does not equal the resulting origin.
	if !strings.HasPrefix(value, u.Scheme+"://") {
		return false
	}
	return isCanonicalHost(u.Scheme, u.Host)
}

func isCanonicalHost(scheme, host string) bool {
	if strings.ToLower(host) != host {
		return false
	}
	if strings.HasPrefix(host, "[") {
		end := strings.Index(host, "]")
		if end < 0 {
			return false
		}
		inside := host[1:end]
		if inside == "" {
			return false
		}
		for _, c := range inside {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c == ':' || c == '.') {
				return false
			}
		}
		// WHATWG serializes IPv6 addresses canonically, so a non-compressed or
		// otherwise normalized literal does not equal the resulting origin.
		ip := net.ParseIP(inside)
		if ip == nil || canonicalIPv6Text(ip) != inside {
			return false
		}
		rest := host[end+1:]
		if rest == "" {
			return true
		}
		if rest[0] != ':' {
			return false
		}
		return isCanonicalPort(scheme, rest[1:])
	}
	hostPart := host
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		hostPart = host[:i]
		if !isCanonicalPort(scheme, host[i+1:]) {
			return false
		}
	}
	if hostPart == "" {
		return false
	}
	for _, c := range hostPart {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	// A host whose last label is numeric is parsed by WHATWG as an IPv4
	// address (including 127.1 and 0x7f forms); only the canonical dotted quad
	// survives the origin round-trip.
	checkPart := hostPart
	if strings.HasSuffix(checkPart, ".") {
		checkPart = strings.TrimSuffix(checkPart, ".")
	}
	labels := strings.Split(checkPart, ".")
	if isNumericHostLabel(labels[len(labels)-1]) {
		// A single trailing dot on an IPv4-looking host is dropped by the URL
		// parser, so it cannot round-trip to the original value.
		if checkPart != hostPart {
			return false
		}
		return isCanonicalIPv4(hostPart)
	}
	return true
}

func isNumericHostLabel(label string) bool {
	if label == "" {
		return false
	}
	lower := strings.ToLower(label)
	if strings.HasPrefix(lower, "0x") {
		rest := lower[2:]
		if rest == "" {
			return false
		}
		for _, c := range rest {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
		return true
	}
	for _, c := range label {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isCanonicalIPv4(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return false
	}
	for _, part := range parts {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// canonicalIPv6Text implements the WHATWG IPv6 serializer (RFC 5952 with the
// longest zero run compressed, lower-case hex).
func canonicalIPv6Text(ip net.IP) string {
	bytes := ip.To16()
	if bytes == nil {
		return ""
	}
	var groups [8]uint16
	for i := range 8 {
		groups[i] = binary.BigEndian.Uint16(bytes[i*2:])
	}
	bestStart, bestLength := -1, 0
	for i := 0; i < 8; {
		if groups[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && groups[j] == 0 {
			j++
		}
		if j-i > bestLength {
			bestStart, bestLength = i, j-i
		}
		i = j
	}
	if bestLength < 2 {
		bestStart = -1
	}
	var builder strings.Builder
	i := 0
	for i < 8 {
		if i == bestStart {
			builder.WriteString("::")
			i += bestLength
			continue
		}
		if builder.Len() > 0 && !strings.HasSuffix(builder.String(), ":") {
			builder.WriteString(":")
		}
		builder.WriteString(strconv.FormatUint(uint64(groups[i]), 16))
		i++
	}
	return builder.String()
}

func isCanonicalPort(scheme, port string) bool {
	if port == "" {
		return false
	}
	if len(port) > 1 && port[0] == '0' {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return false
	}
	if scheme == "https" && n == 443 {
		return false
	}
	if scheme == "http" && n == 80 {
		return false
	}
	return true
}

// ---- JSON helpers -----------------------------------------------------------

// jsonObject is a lazily validated JSON object whose values remain raw.
type jsonObject map[string]json.RawMessage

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

func (o jsonObject) requiredString(key string, check func(string) error) (string, error) {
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

func (o jsonObject) requiredNumber(key string) (float64, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return 0, err
	}
	return parseNumberValue(raw, key)
}

func (o jsonObject) requiredInt(key string, check func(int64) error) (int64, error) {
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

func (o jsonObject) requiredObject(key string) (jsonObject, error) {
	raw, err := o.requiredRaw(key)
	if err != nil {
		return nil, err
	}
	obj, err := decodeJSONObject(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return obj, nil
}

func (o jsonObject) requiredArray(key string, minLength, maxLength int) ([]json.RawMessage, error) {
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
