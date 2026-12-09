package config

// Helpers mirroring the zod schema coercions and default/preprocess rules in
// cloud/apps/relay/src/config.ts.

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/relay-contract"
)

type intConstraint struct {
	min    int
	max    int
	hasMin bool
	hasMax bool
}

func atLeast(min int) intConstraint { return intConstraint{min: min, hasMin: true} }
func between(min, max int) intConstraint {
	return intConstraint{min: min, max: max, hasMin: true, hasMax: true}
}

type envParser struct {
	env map[string]string
	err error
}

func (p *envParser) fail(format string, args ...any) {
	if p.err == nil {
		p.err = fmt.Errorf(format, args...)
	}
}

func (p *envParser) value(key string) (string, bool) {
	value, present := p.env[key]
	return value, present
}

func (p *envParser) required(key string) string {
	value, present := p.env[key]
	if !present {
		p.fail("%s is required", key)
	}
	return value
}

func (p *envParser) withDefault(key, fallback string) string {
	if value, present := p.env[key]; present {
		return value
	}
	return fallback
}

func (p *envParser) optional(key string) (string, bool) {
	return p.value(key)
}

// optionalNonEmpty applies z.preprocess((value) => value === ” ? undefined : value, ...optional()).
func (p *envParser) optionalNonEmpty(key string) (string, bool) {
	value, present := p.value(key)
	if !present || value == "" {
		return "", false
	}
	return value, true
}

func (p *envParser) stringLength(key, value string, min, max int) string {
	length := utf16Length(value)
	if length < min || (max >= 0 && length > max) {
		if max < 0 {
			p.fail("%s must be at least %d characters", key, min)
		} else {
			p.fail("%s must be between %d and %d characters", key, min, max)
		}
	}
	return value
}

func (p *envParser) email(key, value string) string {
	// zod's practical email regex uses lookaheads, which RE2 lacks: reject the
	// leading dot and doubled dots explicitly, then match the rest.
	if strings.HasPrefix(value, ".") || strings.Contains(value, "..") ||
		!zodEmailPattern.MatchString(value) {
		p.fail("%s must be an email address", key)
	}
	return value
}

func (p *envParser) url(key, value string) string {
	if !isZodURL(value) {
		p.fail("%s must be a URL", key)
	}
	return value
}

func (p *envParser) requiredURL(key string) string {
	return p.url(key, p.required(key))
}

func (p *envParser) optionalURL(key string) (string, bool) {
	value, present := p.value(key)
	if !present {
		return "", false
	}
	return p.url(key, value), true
}

func (p *envParser) optionalNonEmptyURL(key string) (string, bool) {
	value, present := p.optionalNonEmpty(key)
	if !present {
		return "", false
	}
	return p.url(key, value), true
}

func (p *envParser) requiredEmail(key string) string {
	return p.email(key, p.required(key))
}

func (p *envParser) optionalEmail(key string) (string, bool) {
	value, present := p.value(key)
	if !present {
		return "", false
	}
	return p.email(key, value), true
}

func (p *envParser) optionalNonEmptyEmail(key string) (string, bool) {
	value, present := p.optionalNonEmpty(key)
	if !present {
		return "", false
	}
	return p.email(key, value), true
}

func (p *envParser) booleanWithDefault(key string, fallback bool) bool {
	value, present := p.env[key]
	if !present {
		return fallback
	}
	switch value {
	case "true":
		return true
	case "false":
		return false
	default:
		p.fail(`%s must be "true" or "false"`, key)
		return fallback
	}
}

// numberWithDefault mirrors z.coerce.number(): a missing value takes the
// fallback, while an empty or whitespace-only value coerces to zero and is then
// range checked like any other number.
func (p *envParser) numberWithDefault(key string, fallback int, constraint intConstraint) int {
	value, present := p.env[key]
	if !present {
		return fallback
	}
	return p.integer(key, value, constraint)
}

// optionalNumber treats a missing value as undefined. Empty values still
// coerce to zero unless emptyIsUndefined is set (readiness grace and edge
// export skip have that preprocess; connection bounds do not).
func (p *envParser) optionalNumber(
	key string,
	constraint intConstraint,
	emptyIsUndefined bool,
) (int, bool) {
	value, present := p.env[key]
	if !present || (emptyIsUndefined && value == "") {
		return 0, false
	}
	return p.integer(key, value, constraint), true
}

func (p *envParser) integer(key, raw string, constraint intConstraint) int {
	number, ok := jsNumber(raw)
	if !ok || math.IsNaN(number) || math.IsInf(number, 0) {
		p.fail("%s must be a number", key)
		return 0
	}
	if math.Trunc(number) != number {
		p.fail("%s must be an integer", key)
		return 0
	}
	if number < math.MinInt64 || number > math.MaxInt64 {
		p.fail("%s is out of range", key)
		return 0
	}
	integer := int(number)
	if constraint.hasMin && integer < constraint.min {
		if constraint.hasMax {
			p.fail("%s must be between %d and %d", key, constraint.min, constraint.max)
		} else {
			p.fail("%s must be at least %d", key, constraint.min)
		}
		return integer
	}
	if constraint.hasMax && integer > constraint.max {
		if constraint.hasMin {
			p.fail("%s must be between %d and %d", key, constraint.min, constraint.max)
		} else {
			p.fail("%s must be at most %d", key, constraint.max)
		}
	}
	return integer
}

// jsNumber mirrors Number(value) for the strings Node puts in process.env.
func jsNumber(raw string) (float64, bool) {
	value := jsTrim(raw)
	if value == "" {
		return 0, true
	}
	switch value {
	case "Infinity", "+Infinity":
		return math.Inf(1), true
	case "-Infinity":
		return math.Inf(-1), true
	}
	if len(value) > 2 && value[0] == '0' {
		base := 0
		switch value[1] {
		case 'x', 'X':
			base = 16
		case 'b', 'B':
			base = 2
		case 'o', 'O':
			base = 8
		}
		if base != 0 {
			number, err := strconv.ParseUint(value[2:], base, 64)
			if err != nil {
				return 0, false
			}
			return float64(number), true
		}
	}
	if !jsDecimalPattern.MatchString(value) {
		return 0, false
	}
	number, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0, false
	}
	return number, true
}

var (
	jsDecimalPattern = regexp.MustCompile(`^[+-]?(?:(?:[0-9]+(?:\.[0-9]*)?)|(?:\.[0-9]+))(?:[eE][+-]?[0-9]+)?$`)
	// The zod v4 practical email regex, minus its two lookaheads (checked above).
	zodEmailPattern = regexp.MustCompile(`^([A-Za-z0-9_'+\-.]*)[A-Za-z0-9_+-]@([A-Za-z0-9][A-Za-z0-9-]*\.)+[A-Za-z]{2,}$`)
)

// jsTrim mirrors String.prototype.trim's ECMAScript whitespace set.
func jsTrim(value string) string {
	return strings.TrimFunc(value, func(r rune) bool {
		switch r {
		case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\ufeff':
			return true
		}
		// Zs and the remaining ECMAScript whitespace/line terminators.
		return r == '\u1680' || r == '\u2000' || r == '\u2001' || r == '\u2002' ||
			r == '\u2003' || r == '\u2004' || r == '\u2005' || r == '\u2006' ||
			r == '\u2007' || r == '\u2008' || r == '\u2009' || r == '\u200a' ||
			r == '\u2028' || r == '\u2029' || r == '\u202f' || r == '\u205f' ||
			r == '\u3000'
	})
}

func isZodURL(value string) bool {
	// new URL() trims leading/trailing C0 controls and spaces.
	trimmed := strings.TrimFunc(value, func(r rune) bool { return r <= ' ' })
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	switch scheme {
	case "http", "https", "ws", "wss", "ftp", "file":
		if parsed.Host == "" && scheme != "file" {
			return false
		}
	}
	return true
}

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

// canonicalOrigin ports canonicalOrigin(): the value must be exactly a URL
// origin (no path, query, fragment, credentials or default port), and HTTPS
// unless it addresses loopback development over HTTP.
func canonicalOrigin(value, name string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Opaque != "" {
		return "", fmt.Errorf("%s must be an origin", name)
	}
	scheme := strings.ToLower(parsed.Scheme)
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", fmt.Errorf("%s must be an origin", name)
	}
	// The URL parser canonicalizes IPv6 literals (compressed, lowercase);
	// reconstructing the origin from the raw text rejects anything else.
	if strings.Contains(hostname, ":") {
		if address := net.ParseIP(hostname); address != nil {
			hostname = address.String()
		}
	}
	port := parsed.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	host := hostname
	if strings.Contains(hostname, ":") {
		host = "[" + hostname + "]"
	}
	if port != "" {
		host += ":" + port
	}
	origin := scheme + "://" + host
	if origin != value || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("%s must be an origin", name)
	}
	loopback := hostname == "127.0.0.1" || hostname == "localhost" || hostname == "::1"
	if scheme != "https" && !(loopback && scheme == "http") {
		return "", fmt.Errorf("%s must use HTTPS outside loopback development", name)
	}
	return value, nil
}

// decodeJSONValue decodes with json.Number so integer checks see the literal.
func decodeJSONValue(raw string) (any, error) {
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("unexpected trailing JSON")
		}
		return nil, err
	}
	return value, nil
}

func jsonInteger(value any) (int, bool) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, ok := jsNumber(number.String())
	if !ok || math.IsNaN(parsed) || math.IsInf(parsed, 0) || math.Trunc(parsed) != parsed {
		return 0, false
	}
	if parsed < math.MinInt || parsed > math.MaxInt {
		return 0, false
	}
	return int(parsed), true
}

func maxUnobservedBound() int {
	return int(relaycontract.RELAY_MAX_CELL_CONNECTION_UNOBSERVED_BOUND)
}
