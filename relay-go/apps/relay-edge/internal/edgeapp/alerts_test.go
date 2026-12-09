package edgeapp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type alertHarness struct {
	mu     sync.Mutex
	posts  []string
	now    map[string]float64
	before map[string]float64
	broken bool
	server *httptest.Server
}

func newAlertHarness(t *testing.T) *alertHarness {
	t.Helper()
	harness := &alertHarness{}
	harness.server = httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/webhook" {
			var payload struct {
				Text string `json:"text"`
			}
			_ = json.NewDecoder(request.Body).Decode(&payload)
			harness.mu.Lock()
			harness.posts = append(harness.posts, payload.Text)
			harness.mu.Unlock()
			writer.WriteHeader(http.StatusOK)
			return
		}
		if harness.broken {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(request.Body)
		query := string(body)
		harness.mu.Lock()
		row := map[string]float64{}
		for key, value := range harness.now {
			row[key] = value
		}
		if strings.Contains(query, "INTERVAL '32' MINUTE") {
			for key, value := range harness.before {
				row[key] = value
			}
		}
		harness.mu.Unlock()
		data := map[string]any{}
		for key, value := range row {
			data[key] = value
		}
		if strings.Contains(query, "db_p95_ms") && !strings.Contains(query, "sumIf") {
			data = map[string]any{"db_p95_ms": row["db_p95_ms"]}
		}
		writeJSON(writer, http.StatusOK, map[string]any{"data": []any{data}})
	}))
	t.Cleanup(harness.server.Close)
	return harness
}

func alertBase() map[string]float64 {
	return map[string]float64{
		"phone_open": 1000, "control_active": 1000, "refuse_4401": 0, "refuse_busy": 0,
		"control_close": 500, "db_ops": 500, "db_failures": 0, "db_p95_ms": 40, "events": 5000,
	}
}

func (h *alertHarness) run(t *testing.T, now, before map[string]float64, minute int) []string {
	t.Helper()
	h.mu.Lock()
	h.posts = nil
	h.now = alertBase()
	for key, value := range now {
		h.now[key] = value
	}
	h.before = alertBase()
	for key, value := range before {
		h.before[key] = value
	}
	h.mu.Unlock()
	env := AlertsEnv{
		AccountID: "a", Dataset: "d", Environment: "test", AEReadToken: "t",
		AlertWebhookURL: h.server.URL + "/webhook", MinVolume: "200", AnalyticsURL: h.server.URL + "/sql",
	}
	return EvaluateAlerts(context.Background(), env, alertTime(minute))
}

func alertTime(minute int) int64 {
	return time.Date(2026, 11, 6, 10, minute, 0, 0, time.UTC).UnixMilli()
}

func TestAlertsHealthyQuiet(t *testing.T) {
	harness := newAlertHarness(t)
	if fired := harness.run(t, nil, nil, 17); len(fired) != 0 {
		t.Fatalf("healthy fired %v", fired)
	}
}

func TestAlertsAuthRefusals(t *testing.T) {
	harness := newAlertHarness(t)
	fired := harness.run(t, map[string]float64{"refuse_4401": 20}, nil, 17)
	if len(fired) != 1 || !strings.HasPrefix(fired[0], "FIRING auth-refusals") {
		t.Fatalf("fired %v", fired)
	}
	harness.mu.Lock()
	posts := len(harness.posts)
	harness.mu.Unlock()
	if posts != 1 {
		t.Fatalf("posts = %d", posts)
	}
	if fired := harness.run(t, map[string]float64{"refuse_4401": 20}, map[string]float64{"refuse_4401": 20}, 17); len(fired) != 0 {
		t.Fatalf("still breaching fired %v", fired)
	}
	fired = harness.run(t, map[string]float64{"refuse_4401": 20}, map[string]float64{"refuse_4401": 20}, 2)
	if len(fired) == 0 || !strings.HasPrefix(fired[0], "STILL FIRING auth-refusals") {
		t.Fatalf("hourly fired %v", fired)
	}
}

func TestAlertsLowVolumeAndDatabase(t *testing.T) {
	harness := newAlertHarness(t)
	fired := harness.run(t, map[string]float64{"phone_open": 50, "control_active": 50, "refuse_4401": 20}, nil, 17)
	if len(fired) != 1 || !strings.HasPrefix(fired[0], "FIRING auth-refusals-low-volume") {
		t.Fatalf("low volume fired %v", fired)
	}
	fired = harness.run(t, map[string]float64{"db_failures": 10}, nil, 17)
	if !containsText(fired, "database") {
		t.Fatalf("db failures fired %v", fired)
	}
	fired = harness.run(t, map[string]float64{"db_p95_ms": 450}, nil, 17)
	if !containsText(fired, "database") {
		t.Fatalf("db p95 fired %v", fired)
	}
	fired = harness.run(t, map[string]float64{"refuse_busy": 120}, nil, 17)
	if !containsText(fired, "busy-refusals") {
		t.Fatalf("busy fired %v", fired)
	}
}

func TestAlertsMassDropSilenceIdle(t *testing.T) {
	harness := newAlertHarness(t)
	fired := harness.run(t, map[string]float64{"control_close": 4000}, nil, 17)
	if !containsText(fired, "mass-drop") {
		t.Fatalf("mass drop fired %v", fired)
	}
	empty := map[string]float64{"events": 0, "phone_open": 0, "control_active": 0, "control_close": 0, "db_ops": 0}
	fired = harness.run(t, empty, nil, 17)
	if !containsText(fired, "silent") {
		t.Fatalf("silence fired %v", fired)
	}
	fired = harness.run(t, empty, empty, 17)
	if len(fired) != 0 {
		t.Fatalf("idle fired %v", fired)
	}
}

func TestAlertProbeTransportDisablesHTTP2(t *testing.T) {
	transport := alertProbeTransport()
	if transport.ForceAttemptHTTP2 || transport.TLSNextProto == nil {
		t.Fatalf("probe transport still negotiates HTTP/2: %+v", transport)
	}
}

func TestAlertsUnreadableAndUnset(t *testing.T) {
	harness := newAlertHarness(t)
	harness.broken = true
	fired := harness.run(t, nil, nil, 17)
	if len(fired) == 0 || !strings.Contains(fired[0], "cannot read metrics") {
		t.Fatalf("unreadable fired %v", fired)
	}
	env := AlertsEnv{AccountID: "a", Dataset: "d", Environment: "test", AlertWebhookURL: harness.server.URL + "/webhook"}
	if fired := EvaluateAlerts(context.Background(), env, 0); len(fired) != 0 {
		t.Fatalf("unset fired %v", fired)
	}
}

func containsText(values []string, wanted string) bool {
	for _, value := range values {
		if strings.Contains(value, wanted) {
			return true
		}
	}
	return false
}
