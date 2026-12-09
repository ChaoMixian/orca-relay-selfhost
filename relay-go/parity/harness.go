// Package parity contains the differential harness that compares the Go
// relay-auth server against the TypeScript reference implementation and
// against golden fixtures recorded from that reference.
//
// The harness deliberately only speaks HTTP: both servers are started as real
// processes on loopback ports, requests are replayed identically, and the
// status line, relevant headers and a normalised body are compared.
package parity

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Step is one HTTP request in a scenario. The fields are templates: values in
// double braces are substituted from the scenario variables, which include
// values captured from earlier responses in the same scenario.
type Step struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	// Captures maps a variable name to an extraction expression evaluated on
	// the raw response: "json:<key>", "header:Location" or
	// "location.query.<param>".
	Captures map[string]string `json:"captures,omitempty"`
}

// Scenario is a named sequence of steps executed against one server mode.
type Scenario struct {
	Name  string `json:"name"`
	Mode  string `json:"mode"`
	Steps []Step `json:"steps"`
}

// Observation is the normalised, comparable view of one HTTP response.
type Observation struct {
	Status  int               `json:"status"`
	Headers map[string]string `json:"headers"`
	Body    any               `json:"body"`
}

// Fixture is the recorded transcript of every scenario against the reference.
type Fixture struct {
	Reference string                   `json:"reference"`
	Note      string                   `json:"note"`
	Scenarios map[string][]Observation `json:"scenarios"`
}

// RawResponse is the untouched response, used for capture extraction before
// normalisation strips random values.
type RawResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

var (
	uuidRe           = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	opaque43Re       = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	userCodeRe       = regexp.MustCompile(`^[A-Z0-9]{4}-[A-Z0-9]{5}$`)
	jwtRe            = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
	inStringUUID     = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	inStringToken    = regexp.MustCompile(`[A-Za-z0-9_-]{43}`)
	inStringCode     = regexp.MustCompile(`[A-Z0-9]{4}-[A-Z0-9]{4}`)
	loopbackOriginRe = regexp.MustCompile(`https?://(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]+)?`)
)

// Timestamp-valued JSON keys whose values differ run to run.
var timestampKeys = map[string]bool{
	"expiresAt":   true,
	"linkedAt":    true,
	"refreshedAt": true,
	"iat":         true,
	"exp":         true,
}

// Headers that carry behavioural meaning for these endpoints.
var comparedHeaders = []string{
	"cache-control",
	"content-type",
	"location",
	"referrer-policy",
	"content-security-policy",
	"www-authenticate",
	"allow",
}

// Substitute replaces {{name}} templates using vars.
func Substitute(text string, vars map[string]string) string {
	for key, value := range vars {
		text = strings.ReplaceAll(text, "{{"+key+"}}", value)
	}
	return text
}

// Execute runs a scenario against baseURL and returns the normalised transcript.
func Execute(client *http.Client, baseURL string, sc Scenario, vars map[string]string) ([]Observation, error) {
	observations := make([]Observation, 0, len(sc.Steps))
	for _, step := range sc.Steps {
		method := step.Method
		if method == "" {
			method = http.MethodGet
		}
		target := baseURL + Substitute(step.Path, vars)
		var body io.Reader
		if step.Body != "" {
			body = strings.NewReader(Substitute(step.Body, vars))
		}
		request, err := http.NewRequest(method, target, body)
		if err != nil {
			return nil, fmt.Errorf("%s: build request: %w", step.Name, err)
		}
		for key, value := range step.Headers {
			request.Header.Set(key, Substitute(value, vars))
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", step.Name, err)
		}
		data, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: read body: %w", step.Name, err)
		}
		raw := RawResponse{Status: response.StatusCode, Header: response.Header, Body: data}
		for name, expression := range step.Captures {
			value, err := extract(raw, expression)
			if err != nil {
				return nil, fmt.Errorf("%s: capture %s: %w", step.Name, name, err)
			}
			vars[name] = value
		}
		observations = append(observations, Normalize(baseURL, raw))
	}
	return observations, nil
}

func extract(raw RawResponse, expression string) (string, error) {
	switch {
	case strings.HasPrefix(expression, "json:"):
		path := strings.Split(strings.TrimPrefix(expression, "json:"), ".")
		var value any
		if err := json.Unmarshal(raw.Body, &value); err != nil {
			return "", fmt.Errorf("response is not JSON: %w", err)
		}
		for _, key := range path {
			object, ok := value.(map[string]any)
			if !ok {
				return "", fmt.Errorf("%q is not an object while reading %q", key, expression)
			}
			value, ok = object[key]
			if !ok {
				return "", fmt.Errorf("missing %q in %s", key, expression)
			}
		}
		text, ok := value.(string)
		if !ok {
			return "", fmt.Errorf("%q is not a string", expression)
		}
		return text, nil
	case expression == "header:Location":
		return raw.Header.Get("Location"), nil
	case strings.HasPrefix(expression, "location.query."):
		param := strings.TrimPrefix(expression, "location.query.")
		parsed, err := url.Parse(raw.Header.Get("Location"))
		if err != nil {
			return "", err
		}
		value := parsed.Query().Get(param)
		if value == "" {
			return "", fmt.Errorf("missing query parameter %q in %q", param, raw.Header.Get("Location"))
		}
		return value, nil
	}
	return "", fmt.Errorf("unsupported capture expression %q", expression)
}

// Normalize produces the comparable form of a response. All random material
// (tokens, keys, timestamps, ids) is replaced by stable placeholders, and the
// server's own origin is replaced with <issuer> so that servers on different
// loopback ports compare equal.
func Normalize(baseURL string, raw RawResponse) Observation {
	headers := make(map[string]string, len(comparedHeaders))
	for _, key := range comparedHeaders {
		value := raw.Header.Get(key)
		if value == "" {
			continue
		}
		if key == "location" {
			value = normalizeLocation(baseURL, value)
		}
		headers[key] = value
	}
	var body any
	contentType := raw.Header.Get("Content-Type")
	if strings.Contains(contentType, "application/json") && len(raw.Body) > 0 {
		var parsed any
		if err := json.Unmarshal(raw.Body, &parsed); err == nil {
			parsed, _ = normalizeValue(baseURL, parsed)
			body = parsed
		} else {
			body = normalizeString(baseURL, string(raw.Body))
		}
	} else {
		body = normalizeString(baseURL, string(raw.Body))
	}
	return Observation{Status: raw.Status, Headers: headers, Body: body}
}

func normalizeLocation(baseURL, location string) string {
	location = loopbackOriginRe.ReplaceAllString(location, "<origin>")
	if baseURL != "" {
		location = strings.ReplaceAll(location, baseURL, "<origin>")
	}
	index := strings.IndexByte(location, '?')
	if index < 0 {
		return location
	}
	base, rawQuery := location[:index], location[index+1:]
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return location
	}
	for key, list := range values {
		switch key {
		case "code", "state", "nonce", "code_challenge", "request":
			for item := range list {
				list[item] = "<" + key + ">"
			}
		default:
			for item, value := range list {
				value = loopbackOriginRe.ReplaceAllString(value, "<origin>")
				if baseURL != "" {
					value = strings.ReplaceAll(value, baseURL, "<origin>")
				}
				list[item] = value
			}
		}
		values[key] = list
	}
	return base + "?" + values.Encode()
}

func normalizeValue(baseURL string, value any) (any, error) {
	switch typed := value.(type) {
	case nil, bool:
		return typed, nil
	case float64:
		return typed, nil
	case string:
		if jwtRe.MatchString(typed) {
			if decoded, ok := decodeJWT(typed); ok {
				return decoded, nil
			}
		}
		return normalizeString(baseURL, typed), nil
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index], _ = normalizeValue(baseURL, item)
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			if timestampKeys[key] {
				if _, numeric := item.(float64); numeric {
					out[key] = "<timestamp>"
					continue
				}
			}
			out[key], _ = normalizeValue(baseURL, item)
		}
		return out, nil
	default:
		return typed, nil
	}
}

func decodeJWT(token string) (any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	decode := func(segment string) (any, bool) {
		data, err := base64.RawURLEncoding.DecodeString(segment)
		if err != nil {
			return nil, false
		}
		var value any
		if err := json.Unmarshal(data, &value); err != nil {
			return nil, false
		}
		return value, true
	}
	header, ok := decode(parts[0])
	if !ok {
		return nil, false
	}
	payload, ok := decode(parts[1])
	if !ok {
		return nil, false
	}
	if object, ok := header.(map[string]any); ok {
		delete(object, "kid")
		// Both implementations emit ES256; the optional typ header is not part
		// of the relay-token contract and differs between JWT libraries.
		delete(object, "typ")
	}
	header, _ = normalizeValue("", header)
	payload, _ = normalizeValue("", payload)
	return map[string]any{"jwt_header": header, "jwt_payload": payload}, true
}

func normalizeString(baseURL, value string) string {
	value = loopbackOriginRe.ReplaceAllString(value, "<origin>")
	if baseURL != "" {
		value = strings.ReplaceAll(value, baseURL, "<origin>")
	}
	value = inStringUUID.ReplaceAllString(value, "<uuid>")
	value = inStringToken.ReplaceAllString(value, "<token>")
	value = inStringCode.ReplaceAllString(value, "<user_code>")
	return value
}

// Canonical marshals an observation for stable comparison and storage.
func Canonical(value any) ([]byte, error) {
	return json.MarshalIndent(value, "", "  ")
}

// Diff compares two observations and returns human-readable differences.
func Diff(want, got Observation) []string {
	wantJSON, _ := json.Marshal(want)
	gotJSON, _ := json.Marshal(got)
	var wantTree, gotTree any
	json.Unmarshal(wantJSON, &wantTree)
	json.Unmarshal(gotJSON, &gotTree)
	var diffs []string
	diffValue("$", wantTree, gotTree, &diffs)
	sort.Strings(diffs)
	return diffs
}

func diffValue(path string, want, got any, diffs *[]string) {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			*diffs = append(*diffs, fmt.Sprintf("%s: want object, got %T", path, got))
			return
		}
		keys := map[string]bool{}
		for key := range w {
			keys[key] = true
		}
		for key := range g {
			keys[key] = true
		}
		sorted := make([]string, 0, len(keys))
		for key := range keys {
			sorted = append(sorted, key)
		}
		sort.Strings(sorted)
		for _, key := range sorted {
			wantItem, inWant := w[key]
			gotItem, inGot := g[key]
			if !inWant {
				*diffs = append(*diffs, fmt.Sprintf("%s.%s: unexpected value %v", path, key, gotItem))
				continue
			}
			if !inGot {
				*diffs = append(*diffs, fmt.Sprintf("%s.%s: missing (want %v)", path, key, wantItem))
				continue
			}
			diffValue(path+"."+key, wantItem, gotItem, diffs)
		}
	case []any:
		g, ok := got.([]any)
		if !ok {
			*diffs = append(*diffs, fmt.Sprintf("%s: want array, got %T", path, got))
			return
		}
		if len(w) != len(g) {
			*diffs = append(*diffs, fmt.Sprintf("%s: want %d items, got %d", path, len(w), len(g)))
		}
		for index := 0; index < len(w) && index < len(g); index++ {
			diffValue(fmt.Sprintf("%s[%d]", path, index), w[index], g[index], diffs)
		}
	default:
		if fmt.Sprint(want) != fmt.Sprint(got) {
			*diffs = append(*diffs, fmt.Sprintf("%s: want %v, got %v", path, want, got))
		}
	}
}

// CompactJSON returns a single-line representation for diagnostics.
func CompactJSON(value any) string {
	data, err := json.Marshal(value)
	if err != nil {
		return fmt.Sprint(value)
	}
	var buffer bytes.Buffer
	if err := json.Compact(&buffer, data); err != nil {
		return string(data)
	}
	return buffer.String()
}
