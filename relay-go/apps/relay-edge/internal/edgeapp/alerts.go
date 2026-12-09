package edgeapp

// Port of cloud/apps/relay-edge/src/alerts.ts, alerts-rules.ts,
// alerts-cloudflare.ts and alerts-probe.ts.
//
// This is the separate alerts Worker (wrangler.alerts.jsonc). In Go it is a
// package API a cron runner can call; Evaluation performs the same Analytics
// Engine SQL read, webhook posts and synthetic probes.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AlertsEnv is the alerts Worker's vars and secrets.
type AlertsEnv struct {
	AccountID           string
	Dataset             string
	Environment         string
	AEReadToken         string
	AlertWebhookURL     string
	MinVolume           string
	EdgeProbeURL        string
	ReconnectSurgeMin   string
	CFGraphQLToken      string
	CFGraphQLUseAEToken string
	CFScriptName        string
	CFDONamespaceIDs    string
	CFErrorsMin         string
	CFErrorsPct         string
	HTTP                *http.Client
	// AnalyticsURL overrides the Analytics Engine SQL endpoint (tests).
	AnalyticsURL string
	// GraphQLURL overrides Cloudflare's GraphQL endpoint.
	GraphQLURL string
}

func (env AlertsEnv) client() *http.Client {
	if env.HTTP != nil {
		return env.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Thresholds is the parsed alert thresholds.
type Thresholds struct {
	MinVolume   float64
	SurgeMin    float64
	CFErrorsMin float64
	CFErrorsPct float64
}

func positiveEnv(value string, fallback float64) float64 {
	if value == "" {
		return fallback
	}
	parsed, err := strconv.ParseFloat(value, 64)
	if err != nil || parsed < 0 {
		return fallback
	}
	return parsed
}

// AlertThresholds mirrors thresholds.
func AlertThresholds(env AlertsEnv) Thresholds {
	return Thresholds{
		MinVolume: positiveEnv(env.MinVolume, 200), SurgeMin: positiveEnv(env.ReconnectSurgeMin, 50),
		CFErrorsMin: positiveEnv(env.CFErrorsMin, 20), CFErrorsPct: positiveEnv(env.CFErrorsPct, 1),
	}
}

// WINDOW_MIN is the alert window.
const WINDOW_MIN = 15

const (
	adminFailuresMin = 3
	lowVolume4401Min = 5
)

// ADMIN_SUCCESS_LABELS are the answers the director expects.
var ADMIN_SUCCESS_LABELS = []string{
	"assign:applied", "assign:unchanged", "export:exported", "export:busy",
	"erase:erased", "erase:busy", "erase:mismatch", "drain:drained", "drain:idle",
}

// Counts is one window's counters.
type Counts map[string]float64

// AlertRule is one rule with its message.
type AlertRule struct {
	ID       string
	Describe func(Counts) string
	Breach   func(Counts, Thresholds, Counts) bool
}

func pct(a, b float64) float64 {
	if b > 0 {
		return 100 * a / b
	}
	return 0
}

func hellos(counts Counts) float64 { return counts["phone_open"] + counts["control_active"] }

// AlertsSQL builds the per-window count query.
func AlertsSQL(dataset string, fromMin, toMin int) string {
	labels := make([]string, 0, len(ADMIN_SUCCESS_LABELS))
	for _, label := range ADMIN_SUCCESS_LABELS {
		labels = append(labels, "'"+label+"'")
	}
	return fmt.Sprintf(`
SELECT
  sumIf(_sample_interval, blob1 = 'phone_open') AS phone_open,
  sumIf(_sample_interval, blob1 = 'control_active') AS control_active,
  sumIf(_sample_interval, blob1 = 'control_active' AND blob2 IN ('new', 'rebind')) AS reconnects,
  sumIf(_sample_interval, blob1 = 'refuse' AND endsWith(blob2, ':4401')) AS refuse_4401,
  sumIf(_sample_interval, blob1 = 'refuse' AND (endsWith(blob2, ':4429') OR endsWith(blob2, ':4503'))) AS refuse_busy,
  sumIf(_sample_interval, blob1 = 'control_close') AS control_close,
  sumIf(_sample_interval, blob1 = 'db_op') AS db_ops,
  sumIf(_sample_interval, blob1 = 'db_op' AND blob2 != 'ok') AS db_failures,
  sumIf(_sample_interval, blob1 = 'admin' AND blob2 NOT IN (%s)) AS admin_failures,
  sum(_sample_interval) AS events
FROM %s
WHERE timestamp > NOW() - INTERVAL '%d' MINUTE AND timestamp <= NOW() - INTERVAL '%d' MINUTE
FORMAT JSON`, strings.Join(labels, ", "), dataset, fromMin, toMin)
}

// AlertsDBP95SQL is the database latency query.
func AlertsDBP95SQL(dataset string, fromMin, toMin int) string {
	return fmt.Sprintf(`
SELECT quantileExactWeighted(0.95)(double1, _sample_interval) AS db_p95_ms
FROM %s
WHERE blob1 = 'db_op' AND timestamp > NOW() - INTERVAL '%d' MINUTE AND timestamp <= NOW() - INTERVAL '%d' MINUTE
FORMAT JSON`, dataset, fromMin, toMin)
}

// ALERT_RULES mirrors RULES.
var ALERT_RULES = []AlertRule{
	{
		ID: "auth-refusals",
		Breach: func(c Counts, t Thresholds, _ Counts) bool {
			return hellos(c) >= t.MinVolume && pct(c["refuse_4401"], hellos(c)) > 0.5
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("4401 refusals %v = %.2f%% of hellos", c["refuse_4401"], pct(c["refuse_4401"], hellos(c)))
		},
	},
	{
		ID: "busy-refusals",
		Breach: func(c Counts, t Thresholds, _ Counts) bool {
			return hellos(c) >= t.MinVolume && pct(c["refuse_busy"], hellos(c)) > 5
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("4429/4503 refusals %v = %.1f%% of hellos", c["refuse_busy"], pct(c["refuse_busy"], hellos(c)))
		},
	},
	{
		ID: "database",
		Breach: func(c Counts, _ Thresholds, _ Counts) bool {
			return c["db_ops"] >= 20 && (pct(c["db_failures"], c["db_ops"]) > 1 || c["db_p95_ms"] > 300)
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("database failures %.1f%% of %v ops, p95 %d ms", pct(c["db_failures"], c["db_ops"]), c["db_ops"], int(c["db_p95_ms"]+0.5))
		},
	},
	{
		ID: "mass-drop",
		Breach: func(c Counts, t Thresholds, prior Counts) bool {
			return c["control_close"] >= t.MinVolume && c["control_close"] > 3*maxFloat(1, prior["control_close"])
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("control closes %v in %d min, over 3x the previous window", c["control_close"], WINDOW_MIN)
		},
	},
	{
		ID: "reconnect-surge",
		Breach: func(c Counts, t Thresholds, prior Counts) bool {
			return c["reconnects"] >= maxFloat(3*prior["reconnects"], t.SurgeMin)
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("control hellos %v in %d min, at least 3x the previous window", c["reconnects"], WINDOW_MIN)
		},
	},
	{
		ID:     "admin-failures",
		Breach: func(c Counts, _ Thresholds, _ Counts) bool { return c["admin_failures"] >= adminFailuresMin },
		Describe: func(c Counts) string {
			return fmt.Sprintf("%v failed admin calls in %d min", c["admin_failures"], WINDOW_MIN)
		},
	},
	{
		ID: "auth-refusals-low-volume",
		Breach: func(c Counts, t Thresholds, _ Counts) bool {
			return hellos(c) < t.MinVolume && c["refuse_4401"] >= lowVolume4401Min
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("4401 refusals %v in %d min at low volume (%v hellos)", c["refuse_4401"], WINDOW_MIN, hellos(c))
		},
	},
	{
		ID: "silent",
		Breach: func(c Counts, t Thresholds, prior Counts) bool {
			return prior["events"] >= t.MinVolume && c["events"] == 0
		},
		Describe: func(Counts) string { return fmt.Sprintf("no edge events in %d min", WINDOW_MIN) },
	},
	{
		ID: "cloudflare-errors",
		Breach: func(c Counts, t Thresholds, _ Counts) bool {
			return c["cf_errors"] > t.CFErrorsMin && pct(c["cf_errors"], c["cf_invocations"]) > t.CFErrorsPct
		},
		Describe: func(c Counts) string {
			return fmt.Sprintf("Worker/Durable Object errors %v = %.1f%% of %v invocations in %d min", c["cf_errors"], pct(c["cf_errors"], c["cf_invocations"]), c["cf_invocations"], WINDOW_MIN)
		},
	},
}

// breachesBefore evaluates a rule against the previous window the way the TS
// does when it omits that comparison window: prior-window rules never breach.
func breachesBefore(rule AlertRule, before Counts, limits Thresholds) bool {
	switch rule.ID {
	case "mass-drop", "reconnect-surge", "silent":
		return false
	}
	return rule.Breach(before, limits, Counts{})
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// EvaluateAlerts runs one scheduled evaluation.
func EvaluateAlerts(ctx context.Context, env AlertsEnv, scheduledTime int64) []string {
	if env.AEReadToken == "" || env.AlertWebhookURL == "" {
		return []string{}
	}
	limits := AlertThresholds(env)
	probeAlerts := alertProbes(ctx, env)
	for _, text := range probeAlerts {
		_ = postAlert(ctx, env, text)
	}
	now, before, err := alertWindows(ctx, env)
	if err != nil {
		text := "alerts cannot read metrics: " + err.Error()
		_ = postAlert(ctx, env, text)
		return append(probeAlerts, text)
	}
	hourly := time.UnixMilli(scheduledTime).UTC().Minute() < 5
	unreadable := withCloudflare(ctx, env, now, before, hourly)
	fired := []string{}
	if unreadable != "" {
		fired = append(fired, unreadable)
	}
	for _, rule := range ALERT_RULES {
		if !rule.Breach(now, limits, before) {
			continue
		}
		started := !breachesBefore(rule, before, limits)
		if started || hourly {
			prefix := "STILL FIRING"
			if started {
				prefix = "FIRING"
			}
			fired = append(fired, prefix+" "+rule.ID+": "+rule.Describe(now))
		}
	}
	for _, text := range fired {
		_ = postAlert(ctx, env, text)
	}
	return append(probeAlerts, fired...)
}

func alertWindows(ctx context.Context, env AlertsEnv) (Counts, Counts, error) {
	const lag = 2
	type result struct {
		counts Counts
		err    error
	}
	first := make(chan result, 1)
	second := make(chan result, 1)
	go func() {
		counts, err := alertWindow(ctx, env, WINDOW_MIN+lag, lag)
		first <- result{counts, err}
	}()
	go func() {
		counts, err := alertWindow(ctx, env, 2*WINDOW_MIN+lag, WINDOW_MIN+lag)
		second <- result{counts, err}
	}()
	a, b := <-first, <-second
	if a.err != nil {
		return nil, nil, a.err
	}
	if b.err != nil {
		return nil, nil, b.err
	}
	return a.counts, b.counts, nil
}

func alertWindow(ctx context.Context, env AlertsEnv, fromMin, toMin int) (Counts, error) {
	countsCh := make(chan resultCounts, 1)
	latencyCh := make(chan resultCounts, 1)
	go func() {
		value, err := analyticsQuery(ctx, env, AlertsSQL(env.Dataset, fromMin, toMin))
		countsCh <- resultCounts{value, err}
	}()
	go func() {
		value, err := analyticsQuery(ctx, env, AlertsDBP95SQL(env.Dataset, fromMin, toMin))
		latencyCh <- resultCounts{value, err}
	}()
	counts := <-countsCh
	if counts.err != nil {
		return nil, counts.err
	}
	latency := <-latencyCh
	if latency.err != nil {
		return nil, latency.err
	}
	for key, value := range latency.counts {
		counts.counts[key] = value
	}
	return counts.counts, nil
}

type resultCounts struct {
	counts Counts
	err    error
}

func analyticsQuery(ctx context.Context, env AlertsEnv, sqlText string) (Counts, error) {
	endpoint := env.AnalyticsURL
	if endpoint == "" {
		endpoint = "https://api.cloudflare.com/client/v4/accounts/" + env.AccountID + "/analytics_engine/sql"
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(sqlText))
	if err != nil {
		return nil, err
	}
	request.Header.Set("authorization", "Bearer "+env.AEReadToken)
	response, err := env.client().Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("analytics query failed: %d", response.StatusCode)
	}
	var body struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return nil, err
	}
	out := Counts{}
	if len(body.Data) > 0 {
		for key, value := range body.Data[0] {
			number, _ := strconv.ParseFloat(fmt.Sprint(value), 64)
			out[key] = number
		}
	}
	return out, nil
}

func postAlert(ctx context.Context, env AlertsEnv, text string) error {
	payload, _ := json.Marshal(map[string]string{"text": "[relay-edge " + env.Environment + "] " + text})
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, env.AlertWebhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("content-type", "application/json")
	response, err := env.client().Do(request)
	if err != nil {
		return err
	}
	_ = response.Body.Close()
	return nil
}

// ---------------- probes ----------------

const (
	PROBE_TIMEOUT_MS     = 5_000
	OBJECT_PROBE_SLOW_MS = 2_000
)

// ProbeEdge checks an unauthenticated control upgrade answers 401.
func ProbeEdge(ctx context.Context, baseURL string) string {
	return probeUnauthenticatedUpgrade(ctx, strings.TrimRight(baseURL, "/")+"/v1/host/control", "control")
}

// alertProbeTransport disables HTTP/2: an Upgrade handshake is HTTP/1.1, and
// net/http refuses to send it over h2.
func alertProbeTransport() *http.Transport {
	return &http.Transport{
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
}

func probeUnauthenticatedUpgrade(ctx context.Context, target, what string) string {
	started := nowMs()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "unauthenticated " + what + " upgrade failed: " + err.Error()
	}
	request.Header.Set("upgrade", "websocket")
	request.Header.Set("connection", "Upgrade")
	request.Header.Set("sec-websocket-version", "13")
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	request.Header.Set("sec-websocket-key", base64.StdEncoding.EncodeToString(key))
	client := &http.Client{Timeout: PROBE_TIMEOUT_MS * time.Millisecond, Transport: alertProbeTransport()}
	response, err := client.Do(request)
	if err != nil {
		return "unauthenticated " + what + " upgrade failed: " + err.Error()
	}
	defer response.Body.Close()
	elapsed := nowMs() - started
	if response.StatusCode != http.StatusUnauthorized {
		return fmt.Sprintf("unauthenticated %s upgrade got %d, expected 401", what, response.StatusCode)
	}
	if elapsed > PROBE_TIMEOUT_MS {
		return fmt.Sprintf("unauthenticated %s upgrade took %d ms", what, elapsed)
	}
	return ""
}

// ProbeObject checks the canary object health route.
func ProbeObject(ctx context.Context, baseURL string) string {
	started := nowMs()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/__health/object", nil)
	if err != nil {
		return "object health check failed: " + err.Error()
	}
	client := &http.Client{Timeout: PROBE_TIMEOUT_MS * time.Millisecond, Transport: alertProbeTransport()}
	response, err := client.Do(request)
	if err != nil {
		return "object health check failed: " + err.Error()
	}
	defer response.Body.Close()
	var body struct {
		OK bool `json:"ok"`
	}
	_ = json.NewDecoder(response.Body).Decode(&body)
	elapsed := nowMs() - started
	if response.StatusCode != http.StatusOK || !body.OK {
		return fmt.Sprintf("object health check got %d, expected 200", response.StatusCode)
	}
	if elapsed > OBJECT_PROBE_SLOW_MS {
		return fmt.Sprintf("object health check took %d ms", elapsed)
	}
	return ""
}

func alertProbes(ctx context.Context, env AlertsEnv) []string {
	if env.EdgeProbeURL == "" {
		return []string{}
	}
	edge := make(chan string, 1)
	object := make(chan string, 1)
	go func() { edge <- ProbeEdge(ctx, env.EdgeProbeURL) }()
	go func() { object <- ProbeObject(ctx, env.EdgeProbeURL) }()
	out := []string{}
	if message := <-edge; message != "" {
		out = append(out, "FIRING edge-probe: "+message)
	}
	if message := <-object; message != "" {
		out = append(out, "FIRING object-probe: "+message)
	}
	return out
}

// ---------------- Cloudflare GraphQL (the cloudflare-errors rule) ----------------

const graphqlURL = "https://api.cloudflare.com/client/v4/graphql"

// DEFAULT_SCRIPT_NAME is the Worker script queried by default.
const DEFAULT_SCRIPT_NAME = "orca-relay-edge"

var okStatuses = map[string]struct{}{"success": {}, "clientDisconnected": {}, "responseStreamDisconnected": {}}

type graphqlGroup struct {
	Sum *struct {
		Requests float64 `json:"requests"`
	} `json:"sum"`
	Dimensions *struct {
		Status      string `json:"status"`
		NamespaceID string `json:"namespaceId"`
		Type        string `json:"type"`
	} `json:"dimensions"`
}

func workersQuery(alias, window string) string {
	return alias + ":workersInvocationsAdaptive(limit:50,filter:{scriptName:$script," + window + "}){sum{requests} dimensions{status}}"
}

func objectsQuery(alias, window string) string {
	return alias + ":durableObjectsInvocationsAdaptiveGroups(limit:200,filter:{namespaceId_in:$ns," + window + "}){sum{requests} dimensions{namespaceId type status}}"
}

// CloudflareQuery builds the GraphQL document.
func CloudflareQuery(withObjects bool) string {
	current := "datetime_geq:$s0,datetime_lt:$e0"
	before := "datetime_geq:$s1,datetime_lt:$e1"
	parts := []string{workersQuery("w0", current), workersQuery("w1", before)}
	if withObjects {
		parts = append(parts, objectsQuery("o0", current), objectsQuery("o1", before))
	}
	namespace := ""
	if withObjects {
		namespace = ",$ns:[String!]!"
	}
	return fmt.Sprintf("query($a:String!,$script:String!,$s0:Time!,$e0:Time!,$s1:Time!,$e1:Time!%s){viewer{accounts(filter:{accountTag:$a}){%s}}}", namespace, strings.Join(parts, " "))
}

func tallyGroups(groups []graphqlGroup, namespaces map[string]struct{}, skipHibernation bool) Counts {
	invocations := 0.0
	errors := 0.0
	for _, group := range groups {
		if namespaces != nil && group.Dimensions != nil {
			if _, ok := namespaces[group.Dimensions.NamespaceID]; !ok {
				continue
			}
		}
		requests := 0.0
		if group.Sum != nil {
			requests = group.Sum.Requests
		}
		invocations += requests
		if skipHibernation && group.Dimensions != nil && group.Dimensions.Type == "hibernation" {
			continue
		}
		status := ""
		if group.Dimensions != nil {
			status = group.Dimensions.Status
		}
		if _, ok := okStatuses[status]; !ok {
			errors += requests
		}
	}
	return Counts{"cf_invocations": invocations, "cf_errors": errors}
}

// CloudflareErrors reads both windows; nil when the rule is not configured.
type CloudflareErrorsOptions struct{ SkipHibernationErrors bool }

func CloudflareErrors(ctx context.Context, env AlertsEnv, windowMin, lagMin int, nowMsValue int64, options CloudflareErrorsOptions) ([2]Counts, bool, error) {
	token := env.CFGraphQLToken
	if token == "" && env.CFGraphQLUseAEToken == "1" {
		token = env.AEReadToken
	}
	if token == "" {
		return [2]Counts{}, false, nil
	}
	namespaceIDs := []string{}
	for _, id := range strings.Split(env.CFDONamespaceIDs, ",") {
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
		return time.UnixMilli(nowMsValue - int64(minutes)*60_000).UTC().Format(time.RFC3339Nano)
	}
	script := env.CFScriptName
	if script == "" {
		script = DEFAULT_SCRIPT_NAME
	}
	variables := map[string]any{
		"a": env.AccountID, "script": script, "s0": at(windowMin + lagMin), "e0": at(lagMin),
		"s1": at(2*windowMin + lagMin), "e1": at(windowMin + lagMin),
	}
	if namespaces != nil {
		variables["ns"] = namespaceIDs
	}
	payload, _ := json.Marshal(map[string]any{"query": CloudflareQuery(namespaces != nil), "variables": variables})
	endpoint := env.GraphQLURL
	if endpoint == "" {
		endpoint = graphqlURL
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return [2]Counts{}, false, err
	}
	request.Header.Set("authorization", "Bearer "+token)
	request.Header.Set("content-type", "application/json")
	response, err := env.client().Do(request)
	if err != nil {
		return [2]Counts{}, false, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return [2]Counts{}, false, fmt.Errorf("cloudflare analytics query failed: %d", response.StatusCode)
	}
	var body struct {
		Data struct {
			Viewer struct {
				Accounts []map[string]json.RawMessage `json:"accounts"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := json.NewDecoder(response.Body).Decode(&body); err != nil {
		return [2]Counts{}, false, err
	}
	if len(body.Errors) > 0 || len(body.Data.Viewer.Accounts) == 0 {
		return [2]Counts{}, false, fmt.Errorf("cloudflare analytics query returned errors")
	}
	account := body.Data.Viewer.Accounts[0]
	read := func(name string) []graphqlGroup {
		raw, ok := account[name]
		if !ok {
			return nil
		}
		var groups []graphqlGroup
		_ = json.Unmarshal(raw, &groups)
		return groups
	}
	tally := func(name string, withNamespaces bool) Counts {
		if withNamespaces && namespaces != nil {
			return tallyGroups(read(name), namespaces, options.SkipHibernationErrors)
		}
		return tallyGroups(read(name), nil, false)
	}
	combine := func(a, b Counts) Counts {
		return Counts{"cf_invocations": a["cf_invocations"] + b["cf_invocations"], "cf_errors": a["cf_errors"] + b["cf_errors"]}
	}
	withObjects := namespaces != nil
	object0 := Counts{}
	object1 := Counts{}
	if withObjects {
		object0 = tally("o0", true)
		object1 = tally("o1", true)
	}
	return [2]Counts{combine(tally("w0", false), object0), combine(tally("w1", false), object1)}, true, nil
}

func withCloudflare(ctx context.Context, env AlertsEnv, now, before Counts, hourly bool) string {
	counts, configured, err := CloudflareErrors(ctx, env, WINDOW_MIN, 2, nowMs(), CloudflareErrorsOptions{})
	if !configured {
		return ""
	}
	if err != nil {
		if hourly {
			return "alerts cannot read Cloudflare analytics: " + err.Error()
		}
		return ""
	}
	for key, value := range counts[0] {
		now[key] = value
	}
	for key, value := range counts[1] {
		before[key] = value
	}
	return ""
}

// SanitizeURL is used by diagnostics that must not echo secrets.
func SanitizeURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return parsed.Redacted()
}
