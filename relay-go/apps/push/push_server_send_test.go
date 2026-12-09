package main

// End-to-end route/worker wiring checks.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	contract "github.com/Chaomixian/orca-relay-selfhost/relay-go/packages/push-contract"
)

func TestSendQueuesAndWorkerDeliversToProvider(t *testing.T) {
	harness := CreatePushServerHarness(t)
	defer harness.Close()
	host, err := CreatePushHostKeypair(21)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	token := harness.SignIn(host)
	iosToken := strings.Repeat("ab", 32)
	registration := harness.Post("/v1/devices", map[string]any{
		"v": 1, "deviceId": "phone", "platform": "ios", "token": iosToken,
		"apnsEnvironment": "production",
	}, token)
	if registration.Code != 200 {
		t.Fatalf("register = %d %s", registration.Code, registration.Body.String())
	}
	var registered struct {
		RegistrationID string `json:"registrationId"`
	}
	if err := json.Unmarshal(registration.Body.Bytes(), &registered); err != nil {
		t.Fatalf("decode registration: %v", err)
	}

	send := harness.Post("/v1/send", map[string]any{
		"v":               1,
		"registrationIds": []string{registered.RegistrationID},
		"notification":    NotificationFixture(nil),
	}, token)
	if send.Code != 200 {
		t.Fatalf("send = %d %s", send.Code, send.Body.String())
	}
	var results struct {
		Results []struct {
			RegistrationID string `json:"registrationId"`
			Status         string `json:"status"`
		} `json:"results"`
	}
	if err := json.Unmarshal(send.Body.Bytes(), &results); err != nil {
		t.Fatalf("decode results: %v", err)
	}
	if len(results.Results) != 1 || results.Results[0].Status != "queued" {
		t.Fatalf("results = %+v", results.Results)
	}
	harness.FlushDeliveries()
	if len(harness.ApnsRequests) != 1 {
		t.Fatalf("apns requests = %d", len(harness.ApnsRequests))
	}
	request := harness.ApnsRequests[0]
	if request.Host != "api.push.apple.com" || request.Path != "/3/device/"+iosToken {
		t.Fatalf("request = %+v", request)
	}
	if request.Headers["apns-topic"] != "com.stably.orca.mobile" ||
		request.Headers["apns-push-type"] != "alert" ||
		request.Headers["apns-expiration"] != "1700000300" {
		t.Fatalf("headers = %v", request.Headers)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(request.Body), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	aps := body["aps"].(map[string]any)
	alert := aps["alert"].(map[string]any)
	if alert["title"] != "Agent needs input" || alert["body"] != "Waiting on your answer" {
		t.Fatalf("body = %v", body)
	}
	if aps["thread-id"] != body["orca"].(map[string]any)["hostFingerprint"] {
		t.Fatalf("thread-id = %v", aps["thread-id"])
	}

	list := harness.Authorized("GET", "/v1/devices", token)
	if list.Code != 200 || !strings.Contains(list.Body.String(), registered.RegistrationID) {
		t.Fatalf("list = %d %s", list.Code, list.Body.String())
	}
	deleted := harness.Authorized("DELETE", "/v1/devices/"+registered.RegistrationID, token)
	if deleted.Code != 204 {
		t.Fatalf("delete = %d %s", deleted.Code, deleted.Body.String())
	}
	if pending, err := harness.Server.DeliveryStore.PendingCount(t.Context(), registered.RegistrationID); err != nil || pending != 0 {
		t.Fatalf("pending = %d %v", pending, err)
	}
}

func TestRequestBodyLimitAndInvalidRequests(t *testing.T) {
	harness := CreatePushServerHarness(t)
	defer harness.Close()
	unknown := harness.Post("/v1/host/challenge", map[string]any{
		"v": 1, "hostPublicKeyB64": strings.Repeat("A", 43) + "=", "extra": true,
	}, "")
	if unknown.Code != http.StatusBadRequest {
		t.Fatalf("unknown status = %d", unknown.Code)
	}
	large := harness.request(http.MethodPost, "/v1/host/challenge",
		[]byte(strings.Repeat("x", int(contract.PUSH_LIMITS.MaxHTTPBodyBytes)+1)), "", nil)
	if large.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large status = %d body = %s", large.Code, large.Body.String())
	}
	unauthorized := harness.Authorized("GET", "/v1/devices", "")
	if unauthorized.Code != http.StatusUnauthorized || !strings.Contains(unauthorized.Body.String(), "invalid_token") {
		t.Fatalf("unauthorized = %d %s", unauthorized.Code, unauthorized.Body.String())
	}
	health := harness.Authorized("GET", "/health", "")
	if health.Code != 200 || !strings.Contains(health.Body.String(), `"pushProtocol":1`) {
		t.Fatalf("health = %d %s", health.Code, health.Body.String())
	}
	ready := harness.Authorized("GET", "/ready", "")
	if ready.Code != 200 {
		t.Fatalf("ready = %d %s", ready.Code, ready.Body.String())
	}
}
