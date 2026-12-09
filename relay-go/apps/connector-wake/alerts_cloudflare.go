package main

// Port of cloud/apps/relay-edge/src/alerts-cloudflare.ts, used by the wake
// alerts for the cloudflare-errors rule.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	graphqlURL        = "https://api.cloudflare.com/client/v4/graphql"
	defaultScriptName = "orca-relay-edge"
)

var okStatuses = map[string]struct{}{
	"success":                    {},
	"clientDisconnected":         {},
	"responseStreamDisconnected": {},
}

type cfGroup struct {
	Sum struct {
		Requests float64 `json:"requests"`
	} `json:"sum"`
	Dimensions struct {
		Status      string `json:"status"`
		NamespaceID string `json:"namespaceId"`
		Type        string `json:"type"`
	} `json:"dimensions"`
}

func workersFragment(alias, window string) string {
	return alias + `:workersInvocationsAdaptive(limit:50,filter:{scriptName:$script,` + window + `}){sum{requests} dimensions{status}}`
}

func objectsFragment(alias, window string) string {
	return alias + `:durableObjectsInvocationsAdaptiveGroups(limit:200,filter:{namespaceId_in:$ns,` + window + `}){sum{requests} dimensions{namespaceId type status}}`
}

// CloudflareQuery is the GraphQL query for both windows.
func CloudflareQuery(withObjects bool) string {
	now := "datetime_geq:$s0,datetime_lt:$e0"
	before := "datetime_geq:$s1,datetime_lt:$e1"
	parts := []string{workersFragment("w0", now), workersFragment("w1", before)}
	if withObjects {
		parts = append(parts, objectsFragment("o0", now), objectsFragment("o1", before))
	}
	// Only the configured namespaces, so other objects on the account never use
	// up the group limit.
	ns := ""
	if withObjects {
		ns = ",$ns:[String!]!"
	}
	return `query($a:String!,$script:String!,$s0:Time!,$e0:Time!,$s1:Time!,$e1:Time!` + ns +
		`){viewer{accounts(filter:{accountTag:$a}){` + strings.Join(parts, " ") + `}}}`
}

// CloudflareErrorsOptions: SkipHibernationErrors means a throwing hibernated
// WebSocket event still counts as an invocation, not an error.
type CloudflareErrorsOptions struct {
	SkipHibernationErrors bool
}

func tally(groups []cfGroup, namespaces map[string]struct{}, options CloudflareErrorsOptions) Counts {
	invocations := 0.0
	errors := 0.0
	for _, group := range groups {
		if namespaces != nil {
			if _, known := namespaces[group.Dimensions.NamespaceID]; !known {
				continue
			}
		}
		requests := group.Sum.Requests
		invocations += requests
		if options.SkipHibernationErrors && group.Dimensions.Type == "hibernation" {
			continue
		}
		if _, ok := okStatuses[group.Dimensions.Status]; !ok {
			errors += requests
		}
	}
	return Counts{"cf_invocations": invocations, "cf_errors": errors}
}

const (
	cfMaxField = 200
	cfMaxText  = 500
)

// Clean bounds and scrubs Cloudflare's error text (it can echo the account id
// and token).
func Clean(value any, secrets []string, max int) *string {
	var text string
	switch typed := value.(type) {
	case string:
		text = typed
	case float64:
		text = strconv.FormatFloat(typed, 'f', -1, 64)
	case json.Number:
		text = typed.String()
	case int:
		text = strconv.Itoa(typed)
	case int64:
		text = strconv.FormatInt(typed, 10)
	default:
		return nil
	}
	for _, secret := range secrets {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "[redacted]")
		}
	}
	if len([]rune(text)) > max {
		runes := []rune(text)
		text = string(runes[:max-1]) + "…"
	}
	return &text
}

type cfErrorDetail struct {
	Message *string  `json:"message,omitempty"`
	Path    []string `json:"path,omitempty"`
	Code    *string  `json:"code,omitempty"`
}

// readFailed logs one line per failed read, every run: the hourly warning
// alone loses the reason. It never throws, so the original failure is always
// what the caller sees.
func readFailed(env *AlertsEnv, reason, script string, status int, startedMs int64, secrets []string, errorsValue any) error {
	list, _ := errorsValue.([]any)
	if len(list) > 5 {
		list = list[:5]
	}
	detail := make([]cfErrorDetail, 0, len(list))
	for _, entry := range list {
		item, _ := entry.(map[string]any)
		detailItem := cfErrorDetail{Message: Clean(item["message"], secrets, cfMaxField)}
		if path, ok := item["path"].([]any); ok {
			if len(path) > 10 {
				path = path[:10]
			}
			parts := make([]string, 0, len(path))
			for _, part := range path {
				cleaned := Clean(part, secrets, 64)
				if cleaned == nil {
					parts = append(parts, "?")
				} else {
					parts = append(parts, *cleaned)
				}
			}
			detailItem.Path = parts
		}
		if extensions, ok := item["extensions"].(map[string]any); ok {
			detailItem.Code = Clean(extensions["code"], secrets, 64)
		}
		detail = append(detail, detailItem)
	}
	payload, _ := json.Marshal(map[string]any{
		"reason":     reason,
		"script":     script,
		"status":     status,
		"durationMs": time.Now().UnixMilli() - startedMs,
		"errors":     detail,
	})
	env.logger().Printf("cloudflare analytics read failed %s", payload)
	pieces := make([]string, 0, len(detail))
	for _, item := range detail {
		parts := make([]string, 0, 2)
		if item.Code != nil && *item.Code != "" {
			parts = append(parts, *item.Code)
		}
		if item.Message != nil && *item.Message != "" {
			parts = append(parts, *item.Message)
		}
		if len(parts) > 0 {
			pieces = append(pieces, strings.Join(parts, ": "))
		}
	}
	text := ""
	if len(pieces) > 0 {
		if cleaned := Clean(strings.Join(pieces, "; "), nil, cfMaxText); cleaned != nil {
			text = *cleaned
		}
	}
	if text != "" {
		return fmt.Errorf("%s: %s", reason, text)
	}
	return fmt.Errorf("%s", reason)
}

func addCounts(a, b Counts) Counts {
	return Counts{
		"cf_invocations": a["cf_invocations"] + b["cf_invocations"],
		"cf_errors":      a["cf_errors"] + b["cf_errors"],
	}
}

// CloudflareErrors reads [current window, previous window], with the same
// ingestion lag as the Analytics Engine queries. configured=false when the rule
// is not configured; an error means the API could not be read.
func CloudflareErrors(env *AlertsEnv, windowMin, lagMin int, nowMs time.Time, options CloudflareErrorsOptions) (counts [2]Counts, configured bool, err error) {
	// The Analytics Engine read token also carries Account Analytics: Read
	// when CF_GRAPHQL_USE_AE_TOKEN=1.
	token := env.CFGraphQLToken
	if token == "" && env.CFGraphQLUseAEToken == "1" {
		token = env.AEReadToken
	}
	if token == "" {
		return counts, false, nil
	}
	var namespaceIDs []string
	for _, id := range strings.Split(env.CFDoNamespaceIDs, ",") {
		id = strings.TrimSpace(id)
		if id != "" {
			namespaceIDs = append(namespaceIDs, id)
		}
	}
	var namespaces map[string]struct{}
	if len(namespaceIDs) > 0 {
		namespaces = map[string]struct{}{}
		for _, id := range namespaceIDs {
			namespaces[id] = struct{}{}
		}
	}
	at := func(minutes int) string {
		return nowMs.Add(-time.Duration(minutes) * time.Minute).UTC().Format("2006-01-02T15:04:05.000Z")
	}
	script := env.CFScriptName
	if script == "" {
		script = defaultScriptName
	}
	startedMs := time.Now().UnixMilli()
	secrets := make([]string, 0, 2)
	if token != "" {
		secrets = append(secrets, token)
	}
	if env.AccountID != "" {
		secrets = append(secrets, env.AccountID)
	}
	variables := map[string]any{
		"a":      env.AccountID,
		"script": script,
		"s0":     at(windowMin + lagMin),
		"e0":     at(lagMin),
		"s1":     at(2*windowMin + lagMin),
		"e1":     at(windowMin + lagMin),
	}
	if namespaces != nil {
		variables["ns"] = namespaceIDs
	}
	requestBody, _ := json.Marshal(map[string]any{
		"query":     CloudflareQuery(namespaces != nil),
		"variables": variables,
	})
	request, requestErr := http.NewRequest(http.MethodPost, graphqlURL, bytes.NewReader(requestBody))
	if requestErr != nil {
		return counts, true, requestErr
	}
	request.Header.Set("authorization", "Bearer "+token)
	request.Header.Set("content-type", "application/json")
	response, requestErr := env.httpClient().Do(request)
	if requestErr != nil {
		return counts, true, requestErr
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		return counts, true, readFailed(env, fmt.Sprintf("cloudflare analytics query failed: %d", response.StatusCode), script, response.StatusCode, startedMs, secrets, nil)
	}
	var body struct {
		Data struct {
			Viewer struct {
				Accounts []map[string]json.RawMessage `json:"accounts"`
			} `json:"viewer"`
		} `json:"data"`
		Errors json.RawMessage `json:"errors"`
	}
	if decodeErr := json.NewDecoder(response.Body).Decode(&body); decodeErr != nil {
		return counts, true, decodeErr
	}
	var errorsValue any
	errorsPresent := false
	if len(body.Errors) > 0 {
		if unmarshalErr := json.Unmarshal(body.Errors, &errorsValue); unmarshalErr == nil {
			if list, ok := errorsValue.([]any); ok && len(list) > 0 {
				errorsPresent = true
			}
		}
	}
	if errorsPresent || len(body.Data.Viewer.Accounts) == 0 {
		return counts, true, readFailed(env, "cloudflare analytics query returned errors", script, response.StatusCode, startedMs, secrets, errorsValue)
	}
	account := body.Data.Viewer.Accounts[0]
	decodeGroups := func(alias string) []cfGroup {
		raw, ok := account[alias]
		if !ok {
			return nil
		}
		var groups []cfGroup
		_ = json.Unmarshal(raw, &groups)
		return groups
	}
	now := tally(decodeGroups("w0"), nil, options)
	if namespaces != nil {
		now = addCounts(now, tally(decodeGroups("o0"), namespaces, options))
	}
	before := tally(decodeGroups("w1"), nil, options)
	if namespaces != nil {
		before = addCounts(before, tally(decodeGroups("o1"), namespaces, options))
	}
	return [2]Counts{now, before}, true, nil
}
