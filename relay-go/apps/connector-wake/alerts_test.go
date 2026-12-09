package main

// Port of cloud/apps/connector-wake/test/alerts.test.ts: the wake alerts
// against a stubbed Analytics Engine, GraphQL API and wake Worker.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

var healthy = Counts{
	"socket_open":        400,
	"refuse_401":         3,
	"refuse_country":     0,
	"keys_unavailable":   0,
	"object_unavailable": 0,
	"admin_failures":     0,
	"wakes":              1000,
	"wake_no_socket":     10,
	"wake_error":         0,
	"events":             3000,
	"reconnects":         380,
	"reconnects_late":    5,
	"drops":              60,
	"replaced":           50,
}

func baseAlertsEnv() *AlertsEnv {
	return &AlertsEnv{
		AccountID:           "acct",
		Dataset:             "orca_connector_wake_test",
		Environment:         "test",
		AEReadToken:         "token",
		AlertWebhookURL:     "https://hook.test/post",
		MinVolume:           "20",
		EdgeProbeURL:        "https://wake.test",
		CFGraphQLUseAEToken: "1",
	}
}

func at(hour, minute int) int64 {
	return time.Date(2026, time.November, 22, hour, minute, 0, 0, time.UTC).UnixMilli()
}

func mergeCounts(base Counts, overrides Counts) Counts {
	out := Counts{}
	for key, value := range base {
		out[key] = value
	}
	for key, value := range overrides {
		out[key] = value
	}
	return out
}

func minutesOf(now, before Counts) map[int]Counts {
	return map[int]Counts{2: mergeCounts(healthy, now), 17: mergeCounts(healthy, before)}
}

type runOptions struct {
	At            int64
	Env           func(*AlertsEnv)
	Minutes       map[int]Counts
	KV            KVStore
	SQLStatus     int
	CFErrors      int
	CFFail        bool
	CFBody        any
	HookStatus    int
	ObjectStatus  int
	UpgradeStatus int
	Wrap          func(http.RoundTripper) http.RoundTripper
}

type runResult struct {
	Fired         []string
	Posts         []string
	GraphQLScript string
	GraphQLVars   map[string]any
	SQL           string
	Logs          string
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func responseJSON(status int, value any) *http.Response {
	raw, _ := json.Marshal(value)
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw))}
}

func responseText(status int, text string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text))}
}

func runAlerts(t *testing.T, now, before Counts, options runOptions) runResult {
	t.Helper()
	env := baseAlertsEnv()
	if options.Env != nil {
		options.Env(env)
	}
	if env.EdgeProbeURL != "" && !strings.HasPrefix(env.EdgeProbeURL, "https://") {
		t.Fatalf("bad probe URL")
	}
	env.AlertState = options.KV
	logs := &bytes.Buffer{}
	env.Logger = log.New(logs, "", 0)
	result := runResult{}
	objectCalls := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		url := request.URL.String()
		if url == env.AlertWebhookURL {
			body, _ := io.ReadAll(request.Body)
			var payload struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(body, &payload)
			result.Posts = append(result.Posts, payload.Text)
			status := options.HookStatus
			if status == 0 {
				status = 200
			}
			return responseText(status, "ok"), nil
		}
		if strings.HasSuffix(url, "/v1/connector/wake") {
			status := options.UpgradeStatus
			if status == 0 {
				status = 401
			}
			return responseText(status, ""), nil
		}
		if strings.HasSuffix(url, "/__health/object") {
			objectCalls++
			status := options.ObjectStatus
			if status == 0 {
				status = 200
			}
			if status == 200 {
				return responseJSON(200, map[string]bool{"ok": true}), nil
			}
			return responseJSON(status, map[string]bool{"ok": false}), nil
		}
		if strings.HasSuffix(url, "/graphql") {
			body, _ := io.ReadAll(request.Body)
			var payload struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			_ = json.Unmarshal(body, &payload)
			result.GraphQLVars = payload.Variables
			result.GraphQLScript, _ = payload.Variables["script"].(string)
			if options.CFFail {
				return responseText(500, "no"), nil
			}
			if options.CFBody != nil {
				return responseJSON(200, options.CFBody), nil
			}
			w0 := []any{}
			if options.CFErrors > 0 {
				w0 = []any{
					map[string]any{"sum": map[string]any{"requests": 1000 - options.CFErrors}, "dimensions": map[string]any{"status": "success"}},
					map[string]any{"sum": map[string]any{"requests": options.CFErrors}, "dimensions": map[string]any{"status": "scriptThrewException"}},
				}
			}
			return responseJSON(200, map[string]any{"data": map[string]any{"viewer": map[string]any{"accounts": []any{
				map[string]any{"w0": w0, "w1": []any{}},
			}}}}), nil
		}
		body, _ := io.ReadAll(request.Body)
		result.SQL = string(body)
		if options.SQLStatus != 0 {
			return responseText(options.SQLStatus, "no"), nil
		}
		byMinute := options.Minutes
		if byMinute == nil {
			byMinute = minutesOf(now, before)
		}
		agos := make([]int, 0, len(byMinute))
		for ago := range byMinute {
			agos = append(agos, ago)
		}
		sort.Ints(agos)
		rows := make([]map[string]any, 0, len(agos))
		for _, ago := range agos {
			row := map[string]any{"ago": strconv.Itoa(ago)}
			for key, value := range byMinute[ago] {
				row[key] = value
			}
			rows = append(rows, row)
		}
		return responseJSON(200, map[string]any{"data": rows}), nil
	})
	var finalTransport http.RoundTripper = transport
	if options.Wrap != nil {
		finalTransport = options.Wrap(transport)
	}
	env.HTTPClient = &http.Client{Transport: finalTransport}
	when := options.At
	if when == 0 {
		when = at(10, 17)
	}
	waitCalls := []int{}
	result.Fired = Evaluate(t.Context(), env, when, func(ms int) { waitCalls = append(waitCalls, ms) })
	_ = waitCalls
	result.Logs = logs.String()
	return result
}

func assertFired(t *testing.T, result runResult, want ...string) {
	t.Helper()
	if len(result.Fired) != len(want) {
		t.Fatalf("fired = %v, want %v", result.Fired, want)
	}
	for i := range want {
		if result.Fired[i] != want[i] {
			t.Fatalf("fired[%d] = %q, want %q", i, result.Fired[i], want[i])
		}
	}
}

func assertPrefix(t *testing.T, result runResult, prefix string) {
	t.Helper()
	if len(result.Fired) == 0 || !strings.HasPrefix(result.Fired[0], prefix) {
		t.Fatalf("fired = %v, want prefix %q", result.Fired, prefix)
	}
}

func TestWakeAlerts(t *testing.T) {
	t.Run("stays quiet when healthy", func(t *testing.T) {
		result := runAlerts(t, Counts{}, Counts{}, runOptions{})
		assertFired(t, result)
		if len(result.Posts) != 0 {
			t.Fatalf("posts = %v", result.Posts)
		}
	})

	t.Run("never counts its own probe refusals, even with cron jitter", func(t *testing.T) {
		assertFired(t, runAlerts(t, Counts{"socket_open": 20, "refuse_401": 4}, Counts{}, runOptions{}))
		assertFired(t, runAlerts(t, Counts{"socket_open": 5, "refuse_401": 8}, Counts{}, runOptions{}))
		result := runAlerts(t, Counts{"socket_open": 5, "refuse_401": 9}, Counts{}, runOptions{})
		assertFired(t, result, "FIRING auth-refusals-low-volume: 401 refusals 5 in 15 min at low volume (14 upgrades)")
		if !strings.HasPrefix(result.Posts[0], "[connector-wake test] FIRING auth-refusals-low-volume") {
			t.Fatalf("post = %q", result.Posts[0])
		}
	})

	t.Run("fires auth-refusals once, hourly, and resolves once", func(t *testing.T) {
		kv := NewMemoryKVStore()
		refused := Counts{"refuse_401": 10}
		assertPrefix(t, runAlerts(t, refused, Counts{}, runOptions{KV: kv, At: at(10, 17)}), "FIRING auth-refusals:")
		assertFired(t, runAlerts(t, refused, refused, runOptions{KV: kv, At: at(10, 22)}))
		assertFired(t, runAlerts(t, refused, refused, runOptions{KV: kv, At: at(11, 12)}))
		assertPrefix(t, runAlerts(t, refused, refused, runOptions{KV: kv, At: at(11, 17)}), "STILL FIRING auth-refusals:")
		assertFired(t, runAlerts(t, refused, refused, runOptions{KV: kv, At: at(11, 22)}))
		assertFired(t, runAlerts(t, Counts{}, refused, runOptions{KV: kv, At: at(11, 27)}), "RESOLVED auth-refusals")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(11, 32)}))
	})

	t.Run("no-socket share", func(t *testing.T) {
		assertPrefix(t, runAlerts(t, Counts{"wake_no_socket": 60}, Counts{}, runOptions{}), "FIRING no-socket-share")
		assertFired(t, runAlerts(t, Counts{"wakes": 40, "wake_no_socket": 40}, Counts{}, runOptions{}))
	})

	t.Run("failed wakes", func(t *testing.T) {
		assertFired(t, runAlerts(t, Counts{"wake_error": 2}, Counts{}, runOptions{}))
		assertFired(t, runAlerts(t, Counts{"wake_error": 3}, Counts{}, runOptions{}), "FIRING wake-errors: 3 wakes failed in 15 min, of 1000 wakes")
	})

	t.Run("failed object forwards", func(t *testing.T) {
		assertFired(t, runAlerts(t, Counts{"object_unavailable": 3}, Counts{}, runOptions{}))
		assertFired(t, runAlerts(t, Counts{"socket_open": 4000, "object_unavailable": 30}, Counts{}, runOptions{}))
		assertFired(t, runAlerts(t, Counts{"object_unavailable": 30}, Counts{}, runOptions{}),
			"FIRING object-unavailable: upgrades whose object forward failed 30 = 6.9% of 433 upgrades in 15 min")
	})

	t.Run("reconnect surge, admin failures and silence", func(t *testing.T) {
		assertPrefix(t, runAlerts(t, Counts{"drops": 600, "reconnects": 200}, Counts{}, runOptions{}), "FIRING reconnect-surge")
		assertPrefix(t, runAlerts(t, Counts{"admin_failures": 3}, Counts{}, runOptions{}), "FIRING admin-failures")
		silent := Counts{"socket_open": 0, "refuse_401": 3, "wakes": 0, "wake_no_socket": 0, "events": 0}
		assertFired(t, runAlerts(t, silent, Counts{}, runOptions{}), "FIRING silent: no wake events in 15 min")
		assertFired(t, runAlerts(t, silent, silent, runOptions{}))
	})

	t.Run("reads Cloudflare errors for the wake Worker", func(t *testing.T) {
		if result := runAlerts(t, Counts{}, Counts{}, runOptions{}); result.GraphQLScript != "orca-connector-wake" {
			t.Fatalf("script = %q", result.GraphQLScript)
		}
		result := runAlerts(t, Counts{}, Counts{}, runOptions{Env: func(env *AlertsEnv) { env.CFScriptName = "orca-connector-wake-staging" }})
		if result.GraphQLScript != "orca-connector-wake-staging" {
			t.Fatalf("script = %q", result.GraphQLScript)
		}
	})

	t.Run("fires cloudflare-errors", func(t *testing.T) {
		result := runAlerts(t, Counts{}, Counts{}, runOptions{CFErrors: 100})
		assertFired(t, result, "FIRING cloudflare-errors: Worker/Durable Object errors 100 = 10.0% of 1000 invocations in 15 min")
	})

	t.Run("skips hibernated socket errors", func(t *testing.T) {
		ns := "c9b66c56"
		doGroup := func(kind, status string, requests int) map[string]any {
			return map[string]any{"sum": map[string]any{"requests": requests}, "dimensions": map[string]any{"namespaceId": ns, "type": kind, "status": status}}
		}
		retirement := []any{doGroup("hibernation", "success", 800), doGroup("hibernation", "scriptThrewException", 200)}
		cfBody := map[string]any{"data": map[string]any{"viewer": map[string]any{"accounts": []any{
			map[string]any{"w0": []any{map[string]any{"sum": map[string]any{"requests": 1000}, "dimensions": map[string]any{"status": "success"}}}, "w1": []any{}, "o0": retirement, "o1": []any{}},
		}}}}
		result := runAlerts(t, Counts{}, Counts{}, runOptions{CFBody: cfBody, Env: func(env *AlertsEnv) { env.CFDoNamespaceIDs = ns }})
		assertFired(t, result)
		namespaces, _ := result.GraphQLVars["ns"].([]any)
		if len(namespaces) != 1 || namespaces[0] != ns {
			t.Fatalf("ns = %v", result.GraphQLVars["ns"])
		}
		storm := append(append([]any{}, retirement...), doGroup("jsrpc", "scriptThrewException", 30), doGroup("http", "internalError", 30))
		cfBody = map[string]any{"data": map[string]any{"viewer": map[string]any{"accounts": []any{
			map[string]any{"w0": []any{map[string]any{"sum": map[string]any{"requests": 1000}, "dimensions": map[string]any{"status": "success"}}}, "w1": []any{}, "o0": storm, "o1": []any{}},
		}}}}
		result = runAlerts(t, Counts{}, Counts{}, runOptions{CFBody: cfBody, Env: func(env *AlertsEnv) { env.CFDoNamespaceIDs = ns }})
		assertFired(t, result, "FIRING cloudflare-errors: Worker/Durable Object errors 60 = 2.9% of 2060 invocations in 15 min")
	})

	t.Run("alerts when metrics are unreadable or the canary fails", func(t *testing.T) {
		result := runAlerts(t, Counts{}, Counts{}, runOptions{SQLStatus: 500, ObjectStatus: 503, Env: func(env *AlertsEnv) {
			env.CFGraphQLUseAEToken = ""
		}})
		assertFired(t, result,
			"FIRING object-probe: object health check got 503, expected 200 (retried after 10 s; first try: object health check got 503, expected 200)",
			"alerts cannot read metrics: analytics query failed: 500")
	})

	t.Run("retries one canary miss after 10 s", func(t *testing.T) {
		calls := 0
		waits := []int{}
		env := baseAlertsEnv()
		env.Logger = log.New(io.Discard, "", 0)
		var posts []string
		transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
			url := request.URL.String()
			if url == env.AlertWebhookURL {
				posts = append(posts, "")
				return responseText(200, "ok"), nil
			}
			if strings.HasSuffix(url, "/v1/connector/wake") {
				return responseText(401, ""), nil
			}
			if strings.HasSuffix(url, "/__health/object") {
				calls++
				if calls == 1 {
					return responseJSON(503, map[string]bool{"ok": false}), nil
				}
				return responseJSON(200, map[string]bool{"ok": true}), nil
			}
			if strings.HasSuffix(url, "/graphql") {
				return responseJSON(200, map[string]any{"data": map[string]any{"viewer": map[string]any{"accounts": []any{}}}}), nil
			}
			byMinute := minutesOf(Counts{}, Counts{})
			rows := []map[string]any{}
			for ago, counts := range byMinute {
				row := map[string]any{"ago": strconv.Itoa(ago)}
				for key, value := range counts {
					row[key] = value
				}
				rows = append(rows, row)
			}
			return responseJSON(200, map[string]any{"data": rows}), nil
		})
		env.HTTPClient = &http.Client{Transport: transport}
		fired := Evaluate(t.Context(), env, at(10, 17), func(ms int) { waits = append(waits, ms) })
		if len(fired) != 0 || len(posts) != 0 {
			t.Fatalf("fired = %v, posts = %v", fired, posts)
		}
		if calls != 2 || len(waits) != 1 || waits[0] != 10_000 {
			t.Fatalf("calls = %d waits = %v", calls, waits)
		}
	})

	t.Run("alerts when the wake upgrade is not refused 401", func(t *testing.T) {
		result := runAlerts(t, Counts{}, Counts{}, runOptions{UpgradeStatus: 404, Env: func(env *AlertsEnv) { env.CFGraphQLUseAEToken = "" }})
		assertFired(t, result, "FIRING edge-probe: unauthenticated wake upgrade got 404, expected 401")
	})

	t.Run("reads both windows from one query anchored to the schedule", func(t *testing.T) {
		atSec := at(10, 17) / 1000
		result := runAlerts(t, Counts{}, Counts{}, runOptions{})
		if !strings.Contains(result.SQL, "GROUP BY ago") ||
			!strings.Contains(result.SQL, fmt.Sprintf("intDiv(%d - toUInt32(timestamp), 60) AS ago", atSec)) ||
			!strings.Contains(result.SQL, fmt.Sprintf("timestamp > toDateTime(%d) AND timestamp <= toDateTime(%d)", atSec-32*60, atSec)) {
			t.Fatalf("sql = %s", result.SQL)
		}
	})

	t.Run("anchors Cloudflare windows to the schedule", func(t *testing.T) {
		result := runAlerts(t, Counts{}, Counts{}, runOptions{At: at(10, 17)})
		if result.GraphQLVars["s0"] != "2026-11-22T10:00:00.000Z" ||
			result.GraphQLVars["e0"] != "2026-11-22T10:15:00.000Z" ||
			result.GraphQLVars["s1"] != "2026-11-22T09:45:00.000Z" ||
			result.GraphQLVars["e1"] != "2026-11-22T10:00:00.000Z" {
			t.Fatalf("vars = %v", result.GraphQLVars)
		}
	})

	t.Run("still fires once when the transition run was skipped", func(t *testing.T) {
		kv := NewMemoryKVStore()
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 12)}))
		assertFired(t, runAlerts(t, Counts{"wake_error": 3}, Counts{"wake_error": 2}, runOptions{KV: kv, At: at(10, 22)}),
			"FIRING wake-errors: 3 wakes failed in 15 min, of 1000 wakes")
		assertFired(t, runAlerts(t, Counts{"wake_error": 3}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 27)}))
	})

	t.Run("keeps state across a failed metrics read", func(t *testing.T) {
		kv := NewMemoryKVStore()
		assertPrefix(t, runAlerts(t, Counts{"wake_error": 3}, Counts{}, runOptions{KV: kv, At: at(10, 17)}), "FIRING wake-errors")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 22), SQLStatus: 500}),
			"alerts cannot read metrics: analytics query failed: 500")
		assertFired(t, runAlerts(t, Counts{"wake_error": 3}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 27)}))
		assertFired(t, runAlerts(t, Counts{"wake_error": 3, "admin_failures": 3}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 32)}),
			"FIRING admin-failures: 3 failed admin calls in 15 min")
	})

	t.Run("empty result is zero counts", func(t *testing.T) {
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{Minutes: map[int]Counts{}}))
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{Minutes: map[int]Counts{20: healthy}}),
			"FIRING silent: no wake events in 15 min")
	})

	t.Run("keeps cloudflare-errors firing while unreadable", func(t *testing.T) {
		kv := NewMemoryKVStore()
		assertPrefix(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 17), CFErrors: 100}), "FIRING cloudflare-errors")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 22), CFFail: true}))
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(11, 2), CFFail: true}),
			"alerts cannot read Cloudflare analytics: cloudflare analytics query failed: 500")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(11, 7), CFErrors: 0}), "RESOLVED cloudflare-errors")
	})

	t.Run("logs and scrubs failed Cloudflare reads", func(t *testing.T) {
		echoed := "account acct rejected key token " + strings.Repeat("x", 1000)
		cfBody := map[string]any{"data": nil, "errors": []any{
			map[string]any{"message": echoed, "path": []any{"viewer", "accounts"}, "extensions": map[string]any{"code": "authz"}},
		}}
		quiet := runAlerts(t, Counts{}, Counts{}, runOptions{At: at(10, 22), CFBody: cfBody})
		if len(quiet.Posts) != 0 {
			t.Fatalf("posts = %v", quiet.Posts)
		}
		line := strings.TrimSpace(quiet.Logs)
		if !strings.HasPrefix(line, "cloudflare analytics read failed {") || strings.Contains(line, "acct") || strings.Contains(line, "token") {
			t.Fatalf("line = %s", line)
		}
		var logged map[string]any
		if err := json.Unmarshal([]byte(line[strings.Index(line, "{"):]), &logged); err != nil {
			t.Fatalf("log JSON: %v (%s)", err, line)
		}
		if logged["reason"] != "cloudflare analytics query returned errors" || logged["script"] != "orca-connector-wake" || logged["status"] != float64(200) {
			t.Fatalf("logged = %v", logged)
		}
		errors := logged["errors"].([]any)
		first := errors[0].(map[string]any)
		message := first["message"].(string)
		if !regexp.MustCompile(`^account \[redacted\] rejected key \[redacted\] x+…$`).MatchString(message) || len([]rune(message)) != 200 {
			t.Fatalf("message = %q (%d)", message, len([]rune(message)))
		}

		hourly := runAlerts(t, Counts{}, Counts{}, runOptions{At: at(11, 2), CFBody: cfBody})
		hourlyPattern := regexp.MustCompile(`^alerts cannot read Cloudflare analytics: cloudflare analytics query returned errors: authz: account \[redacted\] rejected key \[redacted\] x+…$`)
		if len(hourly.Fired) != 1 || !hourlyPattern.MatchString(hourly.Fired[0]) {
			t.Fatalf("hourly = %v", hourly.Fired)
		}
		if strings.Contains(hourly.Posts[0], "acct") || strings.Contains(hourly.Posts[0], "token") {
			t.Fatalf("post = %s", hourly.Posts[0])
		}
		malformed := map[string]any{"data": map[string]any{"viewer": map[string]any{"accounts": []any{}}}, "errors": []any{nil, "x", map[string]any{"extensions": map[string]any{"code": "timeout"}}}}
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{At: at(11, 2), CFBody: malformed}),
			"alerts cannot read Cloudflare analytics: cloudflare analytics query returned errors: timeout")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{At: at(11, 2), CFBody: map[string]any{"errors": map[string]any{"message": "not a list"}}}),
			"alerts cannot read Cloudflare analytics: cloudflare analytics query returned errors")
	})

	t.Run("posts FIRING or RESOLVED again when the webhook rejected it", func(t *testing.T) {
		kv := NewMemoryKVStore()
		assertPrefix(t, runAlerts(t, Counts{"wake_error": 3}, Counts{}, runOptions{KV: kv, At: at(10, 17), HookStatus: 500}), "FIRING wake-errors")
		assertPrefix(t, runAlerts(t, Counts{"wake_error": 3}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 22)}), "FIRING wake-errors")
		assertFired(t, runAlerts(t, Counts{"wake_error": 3}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 27)}))
		assertFired(t, runAlerts(t, Counts{}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 32), HookStatus: 500}), "RESOLVED wake-errors")
		assertFired(t, runAlerts(t, Counts{}, Counts{"wake_error": 3}, runOptions{KV: kv, At: at(10, 37)}), "RESOLVED wake-errors")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 42)}))
	})

	t.Run("keeps silent firing while there are still no events", func(t *testing.T) {
		kv := NewMemoryKVStore()
		quiet := Counts{"socket_open": 0, "refuse_401": 0, "wakes": 0, "wake_no_socket": 0, "events": 0}
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 17), Minutes: map[int]Counts{20: healthy}}),
			"FIRING silent: no wake events in 15 min")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 52), Minutes: map[int]Counts{2: quiet, 17: quiet}}))
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(11, 17), Minutes: map[int]Counts{2: quiet, 17: quiet}}),
			"STILL FIRING silent: no wake events in 15 min")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(11, 22), Minutes: map[int]Counts{2: mergeCounts(quiet, Counts{"socket_open": 10, "events": 30}), 17: quiet}}),
			"RESOLVED silent")
	})

	t.Run("retries a rejected silent start through an outage", func(t *testing.T) {
		kv := NewMemoryKVStore()
		quiet := Counts{"socket_open": 0, "refuse_401": 0, "wakes": 0, "wake_no_socket": 0, "events": 0}
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 17), Minutes: map[int]Counts{31: healthy}, HookStatus: 500}),
			"FIRING silent: no wake events in 15 min")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 22), Minutes: map[int]Counts{2: quiet, 17: quiet}}),
			"FIRING silent: no wake events in 15 min")
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{KV: kv, At: at(10, 27), Minutes: map[int]Counts{2: quiet, 17: quiet}}))
	})

	t.Run("posts every breaching run without ALERT_STATE", func(t *testing.T) {
		assertPrefix(t, runAlerts(t, Counts{"wake_error": 3}, Counts{"wake_error": 3}, runOptions{}), "FIRING wake-errors")
	})

	t.Run("never evaluates rules ALERTS_OFF names", func(t *testing.T) {
		quiet := Counts{"socket_open": 0, "refuse_401": 0, "wakes": 0, "wake_no_socket": 0, "events": 0}
		assertFired(t, runAlerts(t, Counts{}, Counts{}, runOptions{Minutes: map[int]Counts{2: quiet, 20: healthy}, Env: func(env *AlertsEnv) { env.AlertsOff = "silent" }}))
		result := runAlerts(t, Counts{"admin_failures": 3}, Counts{}, runOptions{Env: func(env *AlertsEnv) { env.AlertsOff = " silent , nonesuch" }})
		assertPrefix(t, result, "FIRING admin-failures")
		if !strings.Contains(result.Logs, "connector-wake alerts: ALERTS_OFF names no rule: nonesuch") {
			t.Fatalf("logs = %s", result.Logs)
		}
		off := runAlerts(t, Counts{}, Counts{}, runOptions{Env: func(env *AlertsEnv) { env.AlertsOff = "cloudflare-errors" }})
		if off.GraphQLScript != "" {
			t.Fatalf("GraphQL still ran: %s", off.GraphQLScript)
		}
	})

	// Production windows of 2026-11-24: two object retirement waves.
	waves := map[string][2]Counts{
		"15:40": {{"socket_open": 869, "reconnects": 802, "reconnects_late": 20, "drops": 445, "replaced": 100, "wake_error": 0},
			{"socket_open": 242, "reconnects": 192, "reconnects_late": 8, "drops": 66, "replaced": 108, "wake_error": 0}},
		"21:30": {{"socket_open": 679, "reconnects": 464, "reconnects_late": 9, "drops": 279, "replaced": 56, "wake_error": 0},
			{"socket_open": 173, "reconnects": 151, "reconnects_late": 6, "drops": 34, "replaced": 104, "wake_error": 0}},
	}
	surge := func(result runResult) []string {
		out := []string{}
		for _, text := range result.Fired {
			if strings.Contains(text, "reconnect-surge") {
				out = append(out, text)
			}
		}
		return out
	}
	prod := func(env *AlertsEnv) { env.ReconnectSurgeMin = "50" }

	t.Run("stays quiet on an object retirement wave", func(t *testing.T) {
		for _, wave := range waves {
			if len(surge(runAlerts(t, wave[0], wave[1], runOptions{Env: prod}))) != 0 {
				t.Fatalf("fired on wave")
			}
		}
	})

	t.Run("fires when drops are not followed by reconnects or wakes fail", func(t *testing.T) {
		for _, wave := range waves {
			result := runAlerts(t, mergeCounts(wave[0], Counts{"socket_open": 50, "reconnects": 50}), wave[1], runOptions{Env: prod})
			if len(surge(result)) != 1 || !strings.HasPrefix(surge(result)[0], "FIRING reconnect-surge: drops") {
				t.Fatalf("surge = %v", surge(result))
			}
			if len(surge(runAlerts(t, mergeCounts(wave[0], Counts{"wake_error": 3}), wave[1], runOptions{Env: prod}))) != 1 {
				t.Fatal("wake_error wave quiet")
			}
		}
		wave := waves["15:40"]
		if len(surge(runAlerts(t, mergeCounts(wave[0], Counts{"reconnects": 192 + 189}), wave[1], runOptions{Env: prod}))) != 1 {
			t.Fatal("unrecovered below half quiet")
		}
		if len(surge(runAlerts(t, mergeCounts(wave[0], Counts{"reconnects": 192 + 190}), wave[1], runOptions{Env: prod}))) != 0 {
			t.Fatal("recovered fired")
		}
	})

	t.Run("fires when sockets come back late", func(t *testing.T) {
		wave := waves["21:30"]
		if len(surge(runAlerts(t, mergeCounts(wave[0], Counts{"reconnects_late": 50}), wave[1], runOptions{Env: prod}))) != 1 {
			t.Fatal("late not fired")
		}
		if len(surge(runAlerts(t, mergeCounts(wave[0], Counts{"reconnects_late": 49}), wave[1], runOptions{Env: prod}))) != 0 {
			t.Fatal("late below floor fired")
		}
		if len(surge(runAlerts(t, mergeCounts(wave[0], Counts{"reconnects_late": 60}), mergeCounts(wave[1], Counts{"reconnects_late": 21}), runOptions{Env: prod}))) != 0 {
			t.Fatal("late below 3x fired")
		}
	})

	t.Run("SQL ignores graceful closes and hour-old gaps", func(t *testing.T) {
		result := runAlerts(t, Counts{}, Counts{}, runOptions{})
		for _, want := range []string{
			"blob1 = 'socket_close' AND blob2 NOT IN ('1000', '1001', '1005', '4409')) AS drops",
			"blob1 = 'reconnect_gap' AND double1 > 30000 AND double1 <= 3600000) AS reconnects_late",
			"sumIf(_sample_interval, blob1 = 'reconnect_gap') AS reconnects",
			"sumIf(_sample_interval, blob1 = 'socket_open' AND blob2 = 'replaced') AS replaced",
		} {
			if !strings.Contains(result.SQL, want) {
				t.Fatalf("sql missing %q", want)
			}
		}
	})

	t.Run("switch widening or narrowing is quiet", func(t *testing.T) {
		if len(surge(runAlerts(t, Counts{"socket_open": 64, "reconnects": 6, "reconnects_late": 0, "drops": 6, "replaced": 0},
			Counts{"socket_open": 1, "reconnects": 1, "reconnects_late": 0, "drops": 1, "replaced": 0}, runOptions{Env: prod}))) != 0 {
			t.Fatal("widening fired")
		}
		if len(surge(runAlerts(t, Counts{"socket_open": 317, "reconnects": 315, "reconnects_late": 14, "drops": 69, "replaced": 211},
			Counts{"socket_open": 603, "reconnects": 571, "reconnects_late": 13, "drops": 71, "replaced": 493}, runOptions{Env: prod}))) != 0 {
			t.Fatal("narrowing fired")
		}
	})

	t.Run("fires on a regional loss nobody reconnects from", func(t *testing.T) {
		baselines := []Counts{
			waves["15:40"][1],
			waves["21:30"][1],
			{"socket_open": 603, "reconnects": 571, "reconnects_late": 13, "drops": 71, "replaced": 104, "wake_error": 0},
		}
		for _, baseline := range baselines {
			result := runAlerts(t, mergeCounts(baseline, Counts{"drops": baseline["drops"] + 200}), baseline, runOptions{Env: prod})
			if len(surge(result)) != 1 {
				t.Fatalf("regional loss quiet: %v", result.Fired)
			}
		}
	})

	t.Run("fires on a stuck-but-open socket storm", func(t *testing.T) {
		before := waves["15:40"][1]
		storm := mergeCounts(before, Counts{"socket_open": before["socket_open"] + 600, "reconnects": before["reconnects"] + 600, "replaced": before["replaced"] + 600})
		result := runAlerts(t, storm, before, runOptions{Env: prod})
		if len(surge(result)) != 1 || !strings.Contains(surge(result)[0], "replaced sockets 708,") {
			t.Fatalf("storm = %v", result.Fired)
		}
		result = runAlerts(t, Counts{"socket_open": 583, "reconnects": 543, "reconnects_late": 14, "drops": 71, "replaced": 453, "wake_error": 0},
			Counts{"socket_open": 357, "reconnects": 321, "reconnects_late": 16, "drops": 132, "replaced": 132, "wake_error": 0}, runOptions{Env: prod})
		if len(surge(result)) != 1 {
			t.Fatal("production storm quiet")
		}
	})

	t.Run("never fires on an empty window", func(t *testing.T) {
		empty := Counts{"socket_open": 0, "reconnects": 0, "reconnects_late": 0, "drops": 0, "replaced": 0, "wake_error": 0}
		if len(surge(runAlerts(t, empty, empty, runOptions{Env: func(env *AlertsEnv) { env.ReconnectSurgeMin = "0" }}))) != 0 {
			t.Fatal("empty window fired")
		}
	})

	t.Run("never pages auth-refusals on 2 refusals", func(t *testing.T) {
		two := Counts{"refuse_401": 6}
		assertFired(t, runAlerts(t, mergeCounts(two, Counts{"socket_open": 30}), Counts{}, runOptions{}))
		assertFired(t, runAlerts(t, mergeCounts(two, Counts{"socket_open": 300}), Counts{}, runOptions{}))
		assertFired(t, runAlerts(t, Counts{"refuse_401": 9, "socket_open": 300}, Counts{}, runOptions{}),
			"FIRING auth-refusals: 401 refusals 5 = 1.62% of upgrades")
		assertFired(t, runAlerts(t, Counts{"refuse_401": 9, "socket_open": 100}, Counts{}, runOptions{}),
			"FIRING auth-refusals-low-volume: 401 refusals 5 in 15 min at low volume (109 upgrades)")
	})

	t.Run("takes its upgrade floor from AUTH_MIN_UPGRADES", func(t *testing.T) {
		refused := Counts{"refuse_401": 9, "socket_open": 100}
		assertPrefix(t, runAlerts(t, refused, Counts{}, runOptions{Env: func(env *AlertsEnv) { env.AuthMinUpgrades = "50" }}), "FIRING auth-refusals: ")
		assertPrefix(t, runAlerts(t, refused, Counts{}, runOptions{Env: func(env *AlertsEnv) { env.AuthMinUpgrades = "50"; env.MinVolume = "150" }}), "FIRING auth-refusals-low-volume: ")
	})
}
