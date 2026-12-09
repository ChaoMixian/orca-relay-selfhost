package main

// Port of cloud/apps/relay-edge/src/alerts-probe.ts.

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// PROBE_TIMEOUT_MS bounds each probe.
const PROBE_TIMEOUT_MS = 5_000

// ProbeUnauthenticatedUpgrade checks that an unauthenticated upgrade is
// refused 401. An empty answer means the surface answered as expected.
func ProbeUnauthenticatedUpgrade(env *AlertsEnv, url, what string, now func() time.Time) string {
	if now == nil {
		now = time.Now
	}
	started := now()
	ctx, cancel := context.WithTimeout(context.Background(), PROBE_TIMEOUT_MS*time.Millisecond)
	defer cancel()
	keyBytes := make([]byte, 16)
	_, _ = rand.Read(keyBytes)
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "unauthenticated " + what + " upgrade failed: " + err.Error()
	}
	request.Header.Set("upgrade", "websocket")
	request.Header.Set("connection", "Upgrade")
	request.Header.Set("sec-websocket-version", "13")
	request.Header.Set("sec-websocket-key", base64.StdEncoding.EncodeToString(keyBytes))
	response, err := env.httpClient().Do(request)
	elapsed := now().Sub(started)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "TimeoutError") {
			return "unauthenticated " + what + " upgrade timed out after 5000 ms"
		}
		return "unauthenticated " + what + " upgrade failed: " + err.Error()
	}
	// Never keep a socket the Worker unexpectedly accepted.
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		return "unauthenticated " + what + " upgrade got " + strconv.Itoa(response.StatusCode) + ", expected 401"
	}
	if elapsed > PROBE_TIMEOUT_MS*time.Millisecond {
		return "unauthenticated " + what + " upgrade took " + strconv.Itoa(int(elapsed.Milliseconds())) + " ms"
	}
	return ""
}

// OBJECT_PROBE_SLOW_MS: slower than this (or not {ok:true} with 200) alerts.
const OBJECT_PROBE_SLOW_MS = 2_000

// ProbeObject checks the canary object. An empty answer means it answered
// 200 {ok:true} within OBJECT_PROBE_SLOW_MS.
func ProbeObject(env *AlertsEnv, baseURL string, now func() time.Time) string {
	if now == nil {
		now = time.Now
	}
	url := strings.TrimRight(baseURL, "/") + "/__health/object"
	started := now()
	ctx, cancel := context.WithTimeout(context.Background(), PROBE_TIMEOUT_MS*time.Millisecond)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "object health check failed: " + err.Error()
	}
	response, err := env.httpClient().Do(request)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "TimeoutError") {
			return "object health check timed out after 5000 ms"
		}
		return "object health check failed: " + err.Error()
	}
	defer response.Body.Close()
	var body struct {
		OK *bool `json:"ok"`
	}
	_ = json.NewDecoder(response.Body).Decode(&body)
	elapsed := now().Sub(started)
	if response.StatusCode != http.StatusOK || body.OK == nil || !*body.OK {
		return "object health check got " + strconv.Itoa(response.StatusCode) + ", expected 200"
	}
	if elapsed > OBJECT_PROBE_SLOW_MS*time.Millisecond {
		return "object health check took " + strconv.Itoa(int(elapsed.Milliseconds())) + " ms"
	}
	return ""
}
