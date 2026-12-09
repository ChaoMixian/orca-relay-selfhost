package main

// Port of cloud/apps/connector-wake/src/health.ts.
//
// GET /__health/object: the alerts Worker's deep probe. Unauthenticated and
// side-effect free: it calls one fixed canary ConnectorHost object, which
// answers without touching storage. 200 {ok:true}, or 503 {ok:false} on any
// failure or after OBJECT_HEALTH_TIMEOUT_MS.

import (
	"encoding/json"
	"net/http"
	"time"
)

// HEALTH_CANARY_OBJECT: 'health' is shorter than any mid (16-64 chars), so
// the canary is never a host.
const HEALTH_CANARY_OBJECT = "canary:health"

// OBJECT_HEALTH_TIMEOUT_MS bounds the canary call.
const OBJECT_HEALTH_TIMEOUT_MS = 3_000

func canaryAnswers(env *Env, registry HostRegistry) bool {
	result := make(chan bool, 1)
	go func() {
		defer func() {
			if recover() != nil {
				result <- false
			}
		}()
		answer := registry.Get(HostObjectName(HEALTH_CANARY_OBJECT)).HealthCheck()
		result <- answer
	}()
	select {
	case ok := <-result:
		return ok
	case <-time.After(OBJECT_HEALTH_TIMEOUT_MS * time.Millisecond):
		return false
	}
}

// ObjectHealth serves GET /__health/object.
func ObjectHealth(env *Env, registry HostRegistry, w http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !AdmitPreAuth(env, request, "health") {
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	ok := canaryAnswers(env, registry)
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("content-type", "application/json")
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(map[string]bool{"ok": ok})
}
