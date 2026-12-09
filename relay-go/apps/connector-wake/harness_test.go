package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type testWorker struct {
	Server  *httptest.Server
	Env     *Env
	Metrics *TestMetrics
	Logs    *bytes.Buffer
}

type TestMetrics struct {
	mu     sync.Mutex
	points []MetricsDataPoint
}

func (metrics *TestMetrics) WriteDataPoint(point MetricsDataPoint) {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	metrics.points = append(metrics.points, point)
}

func (metrics *TestMetrics) labels() []string {
	metrics.mu.Lock()
	defer metrics.mu.Unlock()
	out := make([]string, 0, len(metrics.points))
	for _, point := range metrics.points {
		out = append(out, point.Blobs[0]+":"+point.Blobs[1])
	}
	return out
}

func newTestWorker(t *testing.T, env *Env) *testWorker {
	t.Helper()
	if env == nil {
		env = &Env{}
	}
	metrics := &TestMetrics{}
	logs := &bytes.Buffer{}
	if env.Metrics == nil {
		env.Metrics = metrics
	}
	if env.Logger == nil {
		env.Logger = log.New(logs, "", 0)
	}
	server := httptest.NewServer(NewWorker(env))
	t.Cleanup(server.Close)
	return &testWorker{Server: server, Env: env, Metrics: metrics, Logs: logs}
}

func (worker *testWorker) wsURL() string {
	return "ws" + strings.TrimPrefix(worker.Server.URL, "http")
}

func (worker *testWorker) adminToken(t *testing.T, body []byte, overrides map[string]any, key string) string {
	t.Helper()
	now := time.Now().Unix()
	claims := jwt.MapClaims{
		"purpose":    "connector-wake-admin",
		"op":         "wake",
		"bodySha256": AdminBodySHA256(body),
		"iat":        now,
		"exp":        now + 60,
		"aud":        "orca-connector-wake-admin",
		"iss":        testAdminIssuer,
	}
	for name, value := range overrides {
		claims[name] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

type adminResult struct {
	Status int
	JSON   map[string]any
}

func (worker *testWorker) adminWake(t *testing.T, hosts []string, kind string, overrides map[string]any, key string) adminResult {
	t.Helper()
	bodyMap := map[string]any{"hosts": hosts}
	if kind != "" {
		bodyMap["kind"] = kind
	}
	body, _ := json.Marshal(bodyMap)
	token := worker.adminToken(t, body, overrides, key)
	request, _ := http.NewRequest("POST", worker.Server.URL+"/__admin/wake", bytes.NewReader(body))
	request.Header.Set("authorization", "Bearer "+token)
	request.Header.Set("content-type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	result := adminResult{Status: response.StatusCode}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &result.JSON)
	}
	return result
}

func (worker *testWorker) adminWakeRaw(t *testing.T, body []byte, overrides map[string]any, key string) adminResult {
	t.Helper()
	token := worker.adminToken(t, body, overrides, key)
	request, _ := http.NewRequest("POST", worker.Server.URL+"/__admin/wake", bytes.NewReader(body))
	request.Header.Set("authorization", "Bearer "+token)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	result := adminResult{Status: response.StatusCode}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &result.JSON)
	}
	return result
}
