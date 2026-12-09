package main

// Port of cloud/apps/connector-wake/test/forward.test.ts: the upgrade's
// forward to the host's object through the Worker's router, with stub objects
// and no browser runtime.

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/connector-contract"
)

type stubHost struct {
	serve  func(w http.ResponseWriter, request *http.Request) error
	health bool
	place  SpikePlace
}

func (host *stubHost) ServeUpgrade(w http.ResponseWriter, request *http.Request) error {
	return host.serve(w, request)
}
func (host *stubHost) Wake(connectorcontract.ConnectorWakeKind) WakeResult { return WakeNoSocket }
func (host *stubHost) HealthCheck() bool                                   { return host.health }
func (host *stubHost) SpikePlace(context.Context) SpikePlace               { return host.place }

type stubRegistry struct{ host Host }

func (registry *stubRegistry) Get(string) Host { return registry.host }

type forwardError struct {
	message    string
	retryable  bool
	overloaded bool
}

func (err *forwardError) Error() string    { return err.message }
func (err *forwardError) Retryable() bool  { return err.retryable }
func (err *forwardError) Overloaded() bool { return err.overloaded }

func freshForwardEnv(t *testing.T) (*Env, *bytes.Buffer) {
	t.Helper()
	key := newES256Key(t)
	logs := &bytes.Buffer{}
	env := &Env{
		WakeJWKS:        inlineJWKS(t, key),
		WakeAdminKey:    strings.Repeat("k", 40),
		WakeAdminIssuer: testAdminIssuer,
		Logger:          log.New(logs, "", 0),
		Metrics:         &TestMetrics{},
	}
	return env, logs
}

func upgradeRequest(t *testing.T, env *Env, host testHost) *http.Request {
	t.Helper()
	key := newES256Key(t)
	env.WakeJWKS = inlineJWKS(t, key)
	token := mintWake(t, key, host, mintOptions{})
	request := httptest.NewRequest("GET", "https://wake.test/v1/connector/wake", nil)
	request.Header.Set("upgrade", "websocket")
	request.Header.Set("authorization", "Bearer "+token)
	return request
}

func TestUpgradeForward(t *testing.T) {
	t.Run("answers 503 with a 5-30 s Retry-After when the object stub throws", func(t *testing.T) {
		env, logs := freshForwardEnv(t)
		host := newHost(t)
		env.Hosts = &stubRegistry{host: &stubHost{serve: func(http.ResponseWriter, *http.Request) error {
			return &forwardError{message: "internal error; reference = abc", retryable: true}
		}}}
		worker := NewWorker(env)
		recorder := httptest.NewRecorder()
		worker.ServeHTTP(recorder, upgradeRequest(t, env, host))
		if recorder.Code != 503 {
			t.Fatalf("status = %d", recorder.Code)
		}
		retryAfter, err := strconv.Atoi(recorder.Header().Get("retry-after"))
		if err != nil || retryAfter < 5 || retryAfter > 30 {
			t.Fatalf("retry-after = %q", recorder.Header().Get("retry-after"))
		}
		metrics := env.Metrics.(*TestMetrics)
		if got := strings.Join(metrics.labels(), ","); got != "upgrade:object_unavailable" {
			t.Fatalf("metrics = %s", got)
		}
		line := logs.String()
		if !strings.Contains(line, "connector-wake: object forward failed") ||
			!strings.Contains(line, "internal error; reference = abc") ||
			!strings.Contains(line, `"place":"local"`) {
			t.Fatalf("log = %s", line)
		}
	})

	t.Run("passes the object answer through unchanged when the stub answers", func(t *testing.T) {
		env, _ := freshForwardEnv(t)
		host := newHost(t)
		var seen *http.Request
		env.Hosts = &stubRegistry{host: &stubHost{serve: func(w http.ResponseWriter, request *http.Request) error {
			seen = request
			w.WriteHeader(204)
			return nil
		}}}
		worker := NewWorker(env)
		recorder := httptest.NewRecorder()
		worker.ServeHTTP(recorder, upgradeRequest(t, env, host))
		if recorder.Code != 204 {
			t.Fatalf("status = %d", recorder.Code)
		}
		if seen == nil {
			t.Fatal("object not called")
		}
		if seen.Header.Get("authorization") != "" {
			t.Fatal("authorization forwarded")
		}
		if seen.Header.Get(HOST_ID_HEADER) != host.HostID {
			t.Fatalf("host header = %q", seen.Header.Get(HOST_ID_HEADER))
		}
	})

	t.Run("still answers 500 and logs what is not a forward failure", func(t *testing.T) {
		env, logs := freshForwardEnv(t)
		env.WakeAdminKey = "short"
		worker := NewWorker(env)
		recorder := httptest.NewRecorder()
		worker.ServeHTTP(recorder, upgradeRequest(t, env, newHost(t)))
		if recorder.Code != 500 {
			t.Fatalf("status = %d", recorder.Code)
		}
		line := logs.String()
		if !strings.Contains(line, "connector-wake: request threw") || !strings.Contains(line, `"route":"/v1/connector/wake"`) {
			t.Fatalf("log = %s", line)
		}
	})

	t.Run("logs an unknown path as other, never the path itself", func(t *testing.T) {
		env, logs := freshForwardEnv(t)
		env.WakeAdminKey = "short"
		worker := NewWorker(env)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest("GET", "https://wake.test/__spike/object/acct-123:machine-456", nil)
		worker.ServeHTTP(recorder, request)
		line := logs.String()
		if !strings.Contains(line, `"route":"other"`) || strings.Contains(line, "acct-123") {
			t.Fatalf("log = %s", line)
		}
	})
}
